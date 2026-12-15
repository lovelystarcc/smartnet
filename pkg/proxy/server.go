package proxy

import (
	"bufio"
	"bytes"
	"context"
	"encoding/binary"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"net"
	"net/http"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"smartnet/pkg/config"
	"smartnet/pkg/fakeip"
	"smartnet/pkg/vless"

	"golang.org/x/net/proxy"
)

type closeWriter interface {
	CloseWrite() error
}

type bufferedConn struct {
	r io.Reader
	net.Conn
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

func (b *bufferedConn) CloseWrite() error {
	if cw, ok := b.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return b.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
}

// DaemonStatus describes the live runtime state reported by the running daemon over local IPC.
type DaemonStatus struct {
	Profile      string `json:"profile"`
	TUNActive    bool   `json:"tun_active"`
	TUNDevice    string `json:"tun_device,omitempty"`
	FakeIPActive bool   `json:"fakeip_active"`
	VPNActive    bool   `json:"vpn_active"`
}

type Server struct {
	cfg            *config.Config
	listener       net.Listener
	stopCh         chan struct{}
	mu             sync.Mutex
	onShutdown     func()
	statusProvider func() DaemonStatus
}

func New(cfg *config.Config) *Server {
	return &Server{
		cfg:    cfg,
		stopCh: make(chan struct{}),
	}
}

// SetShutdownHandler registers a callback invoked when the local /_smartnet/shutdown endpoint is called.
func (s *Server) SetShutdownHandler(fn func()) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.onShutdown = fn
}

// SetStatusProvider registers a callback returning live daemon subsystem status for /_smartnet/status.
func (s *Server) SetStatusProvider(fn func() DaemonStatus) {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.statusProvider = fn
}

func (s *Server) Start() error {
	addr := s.cfg.ProxyAddr
	if addr == "" {
		addr = "127.0.0.1:7890"
	}

	l, err := net.Listen("tcp", addr)
	if err != nil {
		return fmt.Errorf("failed to listen on %s: %w", addr, err)
	}

	s.mu.Lock()
	s.listener = l
	s.mu.Unlock()

	log.Printf("[smartnet] Proxy bridge listening on %s (Mixed HTTP/SOCKS5)", addr)

	go func() {
		for {
			conn, err := l.Accept()
			if err != nil {
				select {
				case <-s.stopCh:
					return
				default:
					continue
				}
			}
			go s.handleConnection(conn)
		}
	}()

	return nil
}

func (s *Server) Stop() {
	s.mu.Lock()
	defer s.mu.Unlock()

	select {
	case <-s.stopCh:
		// already closed
	default:
		close(s.stopCh)
	}

	if s.listener != nil {
		_ = s.listener.Close()
	}
}

// Dial connects to the target address, resolving Fake-IPs to original domains
// and routing through the upstream proxy or VLESS tunnel if configured.
func Dial(cfg *config.Config, network, target string) (net.Conn, error) {
	return DialContext(context.Background(), cfg, network, target)
}

// DialContext connects to target with context cancellation support.
func DialContext(ctx context.Context, cfg *config.Config, network, target string) (net.Conn, error) {
	// If target is in Fake-IP format (e.g. 198.18.0.2:443), restore original domain
	host, port, err := net.SplitHostPort(target)
	if err == nil {
		if ip := net.ParseIP(host); ip != nil && fakeip.DefaultPool.IsFakeIP(ip) {
			realDomain, found := fakeip.DefaultPool.LookupIP(ip)
			if !found {
				return nil, fmt.Errorf("fake-ip %s has no active domain mapping (dropping to prevent routing loop)", host)
			}
			target = net.JoinHostPort(realDomain, port)
		}
	}

	if cfg != nil {
		active := cfg.GetActive()
		if active != nil {
			// If VPN mode is active and VLESS is configured, tunnel through VLESS-Reality!
			if active.VPN && active.VLESS != nil {
				d := vless.NewDialerWithBootstrap(active.VLESS, active.Bootstrap)
				return d.DialContext(ctx, network, target)
			}

			// If proxy upstream is configured, route through SOCKS5
			if network == "tcp" && active.ProxyUpstream != "" {
				u, err := url.Parse(active.ProxyUpstream)
				if err == nil {
					dialer, err := proxy.FromURL(u, proxy.Direct)
					if err == nil {
						if cd, ok := dialer.(proxy.ContextDialer); ok {
							return cd.DialContext(ctx, "tcp", target)
						}
						return dialer.Dial("tcp", target)
					}
				}
			}
		}
	}

	d := &net.Dialer{
		Timeout:   5 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	return d.DialContext(ctx, network, target)
}

func (s *Server) dial(target string) (net.Conn, error) {
	return Dial(s.cfg, "tcp", target)
}

func ensureHostPort(target, defaultPort string) string {
	if target == "" {
		return ""
	}
	if _, _, err := net.SplitHostPort(target); err == nil {
		return target
	}
	host := strings.TrimPrefix(strings.TrimSuffix(target, "]"), "[")
	return net.JoinHostPort(host, defaultPort)
}

func (s *Server) handleConnection(rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(10 * time.Second))
	br := bufio.NewReader(rawConn)
	firstByte, err := br.Peek(1)
	if err != nil {
		_ = rawConn.Close()
		return
	}

	// SOCKS5 starts with byte 0x05
	if firstByte[0] == 0x05 {
		s.handleSOCKS5(rawConn, br)
	} else {
		s.handleHTTP(rawConn, br)
	}
}

func (s *Server) handleSOCKS5(conn net.Conn, br *bufio.Reader) {
	// 1. Handshake: Version (1 byte), NMethods (1 byte), Methods (N bytes)
	ver, err := br.ReadByte()
	if err != nil || ver != 0x05 {
		_ = conn.Close()
		return
	}

	nMethods, err := br.ReadByte()
	if err != nil {
		_ = conn.Close()
		return
	}

	methods := make([]byte, nMethods)
	if _, err := io.ReadFull(br, methods); err != nil {
		_ = conn.Close()
		return
	}

	if !bytes.Contains(methods, []byte{0x00}) {
		_, _ = conn.Write([]byte{0x05, 0xFF})
		_ = conn.Close()
		return
	}

	// Reply NO AUTH (0x05, 0x00)
	if _, err := conn.Write([]byte{0x05, 0x00}); err != nil {
		_ = conn.Close()
		return
	}

	// 2. Request: VER (1), CMD (1), RSV (1), ATYP (1), ADDR (variable), PORT (2)
	header := make([]byte, 4)
	if _, err := io.ReadFull(br, header); err != nil {
		_ = conn.Close()
		return
	}

	if header[1] != 0x01 { // CMD != CONNECT
		_, _ = conn.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	var host string
	switch header[3] {
	case 0x01: // IPv4
		ipv4 := make([]byte, 4)
		if _, err := io.ReadFull(br, ipv4); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ipv4).String()
	case 0x03: // Domain name
		nameLen, err := br.ReadByte()
		if err != nil {
			_ = conn.Close()
			return
		}
		domain := make([]byte, nameLen)
		if _, err := io.ReadFull(br, domain); err != nil {
			_ = conn.Close()
			return
		}
		host = string(domain)
	case 0x04: // IPv6
		ipv6 := make([]byte, 16)
		if _, err := io.ReadFull(br, ipv6); err != nil {
			_ = conn.Close()
			return
		}
		host = net.IP(ipv6).String()
	default:
		_, _ = conn.Write([]byte{0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	portBuf := make([]byte, 2)
	if _, err := io.ReadFull(br, portBuf); err != nil {
		_ = conn.Close()
		return
	}
	port := binary.BigEndian.Uint16(portBuf)
	target := net.JoinHostPort(host, strconv.Itoa(int(port)))

	destConn, err := s.dial(target)
	if err != nil {
		_, _ = conn.Write([]byte{0x05, 0x04, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		_ = conn.Close()
		return
	}

	// Success response: 0x05, 0x00, 0x00, 0x01, bind_addr(0.0.0.0:0)
	if _, err := conn.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = destConn.Close()
		_ = conn.Close()
		return
	}

	_ = conn.SetReadDeadline(time.Time{})
	clientConn := &bufferedConn{r: br, Conn: conn}
	pipe(clientConn, destConn)
}

func (s *Server) handleHTTP(conn net.Conn, br *bufio.Reader) {
	req, err := http.ReadRequest(br)
	if err != nil {
		_ = conn.Close()
		return
	}

	// Internal control endpoints for daemon management (only origin-form requests without a target Host)
	if req.URL.Host == "" && strings.HasPrefix(req.URL.Path, "/_smartnet/") {
		// Enforce local CLI header and reject any browser cross-origin requests
		if req.Header.Get("X-SmartNet-Local") != "1" || req.Header.Get("Origin") != "" || req.Header.Get("Referer") != "" {
			_, _ = conn.Write([]byte("HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n"))
			_ = conn.Close()
			return
		}

		switch req.URL.Path {
		case "/_smartnet/fakeip/stats":
			alloc, total := fakeip.DefaultPool.Stats()
			resp := fmt.Sprintf(`{"allocated":%d,"total":%d}`, alloc, total)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(resp)) + "\r\nConnection: close\r\n\r\n" + resp))
			_ = conn.Close()
			return
		case "/_smartnet/fakeip/clear":
			if req.Method != http.MethodPost {
				_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
				_ = conn.Close()
				return
			}
			fakeip.DefaultPool.Clear()
			resp := `{"status":"ok"}`
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(resp)) + "\r\nConnection: close\r\n\r\n" + resp))
			_ = conn.Close()
			return
		case "/_smartnet/status":
			s.mu.Lock()
			provider := s.statusProvider
			s.mu.Unlock()
			var st DaemonStatus
			if provider != nil {
				st = provider()
			}
			payload, _ := json.Marshal(st)
			resp := string(payload)
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(resp)) + "\r\nConnection: close\r\n\r\n" + resp))
			_ = conn.Close()
			return
		case "/_smartnet/shutdown":
			if req.Method != http.MethodPost {
				_, _ = conn.Write([]byte("HTTP/1.1 405 Method Not Allowed\r\nConnection: close\r\n\r\n"))
				_ = conn.Close()
				return
			}
			resp := `{"status":"shutting_down"}`
			_, _ = conn.Write([]byte("HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: " + strconv.Itoa(len(resp)) + "\r\nConnection: close\r\n\r\n" + resp))
			_ = conn.Close()
			s.mu.Lock()
			fn := s.onShutdown
			s.mu.Unlock()
			if fn != nil {
				go fn()
			}
			return
		default:
			_, _ = conn.Write([]byte("HTTP/1.1 404 Not Found\r\nConnection: close\r\n\r\n"))
			_ = conn.Close()
			return
		}
	}

	if req.Method == http.MethodConnect {
		target := ensureHostPort(req.Host, "443")

		destConn, err := s.dial(target)
		if err != nil {
			_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
			_ = conn.Close()
			return
		}

		if _, err := conn.Write([]byte("HTTP/1.1 200 Connection Established\r\n\r\n")); err != nil {
			_ = destConn.Close()
			_ = conn.Close()
			return
		}

		_ = conn.SetReadDeadline(time.Time{})
		clientConn := &bufferedConn{r: br, Conn: conn}
		pipe(clientConn, destConn)
		return
	}

	// Standard plain HTTP proxy (e.g. GET http://example.com/foo HTTP/1.1)
	target := req.URL.Host
	if target == "" {
		target = req.Host
	}
	target = ensureHostPort(target, "80")

	destConn, err := s.dial(target)
	if err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		_ = conn.Close()
		return
	}

	// Strip hop-by-hop proxy headers and force close so HTTP/1.1 keep-alive doesn't misroute subsequent requests
	for _, h := range []string{"Proxy-Connection", "Proxy-Authorization", "Proxy-Authenticate", "Keep-Alive", "TE", "Trailers", "Upgrade"} {
		req.Header.Del(h)
	}
	req.Header.Set("Connection", "close")
	req.Close = true

	if err := req.Write(destConn); err != nil {
		_, _ = conn.Write([]byte("HTTP/1.1 502 Bad Gateway\r\n\r\n"))
		_ = destConn.Close()
		_ = conn.Close()
		return
	}
	_ = conn.SetReadDeadline(time.Time{})
	clientConn := &bufferedConn{r: br, Conn: conn}
	pipe(clientConn, destConn)
}

func pipe(c1, c2 net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)

	halfClose := func(c net.Conn) {
		if cw, ok := c.(closeWriter); ok {
			if err := cw.CloseWrite(); err == nil {
				return
			}
		}
		_ = c.SetReadDeadline(time.Now().Add(30 * time.Second))
	}

	go func() {
		defer wg.Done()
		_, _ = io.Copy(c2, c1)
		halfClose(c2)
	}()

	go func() {
		defer wg.Done()
		_, _ = io.Copy(c1, c2)
		halfClose(c1)
	}()

	wg.Wait()
	_ = c1.Close()
	_ = c2.Close()
}

// IsListening checks if local proxy port is active
func IsListening(addr string) bool {
	if addr == "" {
		addr = "127.0.0.1:7890"
	}
	conn, err := net.DialTimeout("tcp", addr, 250*time.Millisecond)
	if err == nil {
		_ = conn.Close()
		return true
	}
	return false
}

// RequestDaemonShutdown asks the running daemon over local IPC to perform a graceful shutdown.
func RequestDaemonShutdown(proxyAddr string) error {
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:7890"
	}
	client := &http.Client{
		Timeout:   800 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodPost, "http://"+proxyAddr+"/_smartnet/shutdown", nil)
	if err != nil {
		return err
	}
	req.Header.Set("X-SmartNet-Local", "1")
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	_ = resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("daemon shutdown returned HTTP %d", resp.StatusCode)
	}
	return nil
}

// QueryDaemonStatus fetches live subsystem status from the running daemon via local IPC.
func QueryDaemonStatus(proxyAddr string) (*DaemonStatus, error) {
	if proxyAddr == "" {
		proxyAddr = "127.0.0.1:7890"
	}
	client := &http.Client{
		Timeout:   800 * time.Millisecond,
		Transport: &http.Transport{Proxy: nil},
	}
	req, err := http.NewRequest(http.MethodGet, "http://"+proxyAddr+"/_smartnet/status", nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("X-SmartNet-Local", "1")
	resp, err := client.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("daemon status returned HTTP %d", resp.StatusCode)
	}
	var st DaemonStatus
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		return nil, err
	}
	return &st, nil
}
