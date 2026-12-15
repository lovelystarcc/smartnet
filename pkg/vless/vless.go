package vless

import (
	"bytes"
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"crypto/sha512"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"fmt"
	"io"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/miekg/dns"
	utls "github.com/refraction-networking/utls"
	"golang.org/x/crypto/hkdf"

	"smartnet/pkg/config"
	"smartnet/pkg/fakeip"
	"smartnet/pkg/network"
)

// ParseURL parses a vless:// URI into a VLESSConfig.
// Format: vless://uuid@server:port?encryption=none&security=reality&sni=sni.domain&pbk=public_key&sid=short_id&flow=xtls-rprx-vision#name
func ParseURL(rawURL string) (*config.VLESSConfig, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, fmt.Errorf("invalid VLESS URL: %w", err)
	}

	if u.Scheme != "vless" {
		return nil, fmt.Errorf("unsupported scheme %q (expected vless://)", u.Scheme)
	}

	uuidStr := u.User.Username()
	if uuidStr == "" {
		return nil, fmt.Errorf("missing UUID in VLESS URL")
	}
	if _, err := parseUUID(uuidStr); err != nil {
		return nil, fmt.Errorf("invalid UUID in VLESS URL: %w", err)
	}

	server := u.Hostname()
	if server == "" {
		return nil, fmt.Errorf("missing server host in VLESS URL")
	}

	portStr := u.Port()
	if portStr == "" {
		portStr = "443"
	}
	port, err := strconv.Atoi(portStr)
	if err != nil || port <= 0 || port > 65535 {
		return nil, fmt.Errorf("invalid port %q in VLESS URL", portStr)
	}

	q := u.Query()
	cfg := &config.VLESSConfig{
		Server:     server,
		Port:       port,
		UUID:       uuidStr,
		Flow:       q.Get("flow"),
		ServerName: q.Get("sni"),
		PublicKey:  q.Get("pbk"),
		ShortID:    q.Get("sid"),
		SpiderX:    q.Get("spx"),
	}

	if cfg.Flow != "" && cfg.Flow != "none" {
		return nil, fmt.Errorf("unsupported VLESS flow %q: xtls-rprx-vision is not supported, configure VLESS without flow", cfg.Flow)
	}

	if cfg.ShortID != "" {
		sidBytes, err := hex.DecodeString(cfg.ShortID)
		if err != nil {
			return nil, fmt.Errorf("invalid reality short_id hex %q: %w", cfg.ShortID, err)
		}
		if len(sidBytes) > 8 {
			return nil, fmt.Errorf("invalid reality short_id %q: maximum length is 16 hex characters (8 bytes)", cfg.ShortID)
		}
	}

	if cfg.PublicKey != "" {
		if _, err := decodeRealityPublicKey(cfg.PublicKey); err != nil {
			return nil, err
		}
	}

	if cfg.ServerName == "" {
		cfg.ServerName = server
	}

	return cfg, nil
}

// Dialer establishes outbound connections over VLESS-Reality.
type Dialer struct {
	cfg       *config.VLESSConfig
	rootCAs   *x509.CertPool
	bootstrap []string
}

// NewDialer creates a new VLESS dialer.
func NewDialer(cfg *config.VLESSConfig) *Dialer {
	return &Dialer{cfg: cfg}
}

// NewDialerWithBootstrap creates a VLESS dialer that resolves domain server addresses
// via bootstrap DNS to avoid self-routing loops when system DNS uses Fake-IP.
func NewDialerWithBootstrap(cfg *config.VLESSConfig, bootstrap []string) *Dialer {
	return &Dialer{cfg: cfg, bootstrap: bootstrap}
}

// Dial connects to target (host:port) through the VLESS server.
func (d *Dialer) Dial(networkName, target string) (net.Conn, error) {
	return d.DialContext(context.Background(), networkName, target)
}

// DialContext connects to target through the VLESS server with context.
func (d *Dialer) DialContext(ctx context.Context, networkName, target string) (net.Conn, error) {
	dialHost, err := d.resolveServerHost(ctx)
	if err != nil {
		return nil, err
	}
	serverAddr := net.JoinHostPort(dialHost, strconv.Itoa(d.cfg.Port))

	dialer := net.Dialer{
		Timeout:   10 * time.Second,
		KeepAlive: 30 * time.Second,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", serverAddr)
	if err != nil {
		return nil, fmt.Errorf("failed to connect to VLESS server %s: %w", serverAddr, err)
	}

	var tlsConn net.Conn
	if d.cfg.PublicKey != "" {
		tlsConn, err = realityHandshake(ctx, rawConn, d.cfg)
		if err != nil {
			_ = rawConn.Close()
			return nil, err
		}
	} else {
		tlsConfig := &tls.Config{
			ServerName:         d.cfg.ServerName,
			InsecureSkipVerify: false,
			RootCAs:            d.rootCAs,
		}
		stdConn := tls.Client(rawConn, tlsConfig)
		if err := stdConn.HandshakeContext(ctx); err != nil {
			_ = rawConn.Close()
			return nil, fmt.Errorf("VLESS TLS handshake failed with %s: %w", d.cfg.ServerName, err)
		}
		tlsConn = stdConn
	}

	// Build and send VLESS request header
	isUDP := strings.HasPrefix(networkName, "udp")
	cmd := byte(0x01) // TCP
	if isUDP {
		cmd = byte(0x02) // UDP
	}

	hdr, err := buildRequestHeader(d.cfg.UUID, cmd, target)
	if err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("failed to build VLESS header: %w", err)
	}

	if _, err := tlsConn.Write(hdr); err != nil {
		_ = tlsConn.Close()
		return nil, fmt.Errorf("failed to send VLESS header: %w", err)
	}

	return &vlessConn{Conn: tlsConn, isUDP: isUDP}, nil
}

type closeWriter interface {
	CloseWrite() error
}

type vlessConn struct {
	net.Conn
	readMu       sync.Mutex
	writeMu      sync.Mutex
	headerRead   bool
	isUDP        bool
	closeWritten atomic.Bool
}

func (c *vlessConn) CloseWrite() error {
	c.closeWritten.Store(true)

	if cw, ok := c.Conn.(closeWriter); ok {
		return cw.CloseWrite()
	}
	return c.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
}

func (c *vlessConn) ensureResponseHeader() error {
	c.readMu.Lock()
	defer c.readMu.Unlock()

	if c.headerRead {
		return nil
	}
	respHdr := make([]byte, 2)
	if _, err := io.ReadFull(c.Conn, respHdr); err != nil {
		return fmt.Errorf("failed to read VLESS response header: %w", err)
	}
	if respHdr[0] != 0x00 {
		return fmt.Errorf("unsupported VLESS response version: %d", respHdr[0])
	}
	addonLen := int(respHdr[1])
	if addonLen > 0 {
		addonBuf := make([]byte, addonLen)
		if _, err := io.ReadFull(c.Conn, addonBuf); err != nil {
			return fmt.Errorf("failed to read VLESS addon bytes: %w", err)
		}
	}
	c.headerRead = true
	return nil
}

func (c *vlessConn) Read(b []byte) (int, error) {
	if err := c.ensureResponseHeader(); err != nil {
		return 0, err
	}

	if c.closeWritten.Load() {
		_ = c.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
	}

	if !c.isUDP {
		return c.Conn.Read(b)
	}

	if len(b) == 0 {
		return 0, nil
	}

	c.readMu.Lock()
	defer c.readMu.Unlock()

	for {
		// Read 2-byte datagram length prefix
		var lenBuf [2]byte
		if _, err := io.ReadFull(c.Conn, lenBuf[:]); err != nil {
			return 0, err
		}
		packetLen := int(binary.BigEndian.Uint16(lenBuf[:]))
		if packetLen == 0 {
			continue
		}

		packet := make([]byte, packetLen)
		if _, err := io.ReadFull(c.Conn, packet); err != nil {
			return 0, err
		}

		if c.closeWritten.Load() {
			_ = c.Conn.SetReadDeadline(time.Now().Add(30 * time.Second))
		}
		n := copy(b, packet)
		if n < packetLen {
			return n, io.ErrShortBuffer
		}
		return n, nil
	}
}

func (c *vlessConn) Write(b []byte) (int, error) {
	if !c.isUDP {
		return c.Conn.Write(b)
	}

	if len(b) > 0xFFFF {
		return 0, fmt.Errorf("UDP packet exceeds 65535 bytes: %d", len(b))
	}

	// UDP framing: 2-byte big-endian length prefix followed by datagram payload
	frame := make([]byte, 2+len(b))
	binary.BigEndian.PutUint16(frame[:2], uint16(len(b)))
	copy(frame[2:], b)

	c.writeMu.Lock()
	defer c.writeMu.Unlock()

	var written int
	for written < len(frame) {
		n, err := c.Conn.Write(frame[written:])
		if err != nil {
			return 0, err
		}
		written += n
	}
	return len(b), nil
}

func parseUUID(uuidStr string) ([]byte, error) {
	clean := strings.ReplaceAll(uuidStr, "-", "")
	if len(clean) != 32 {
		return nil, fmt.Errorf("UUID must be 32 hex chars, got %d", len(clean))
	}
	return hex.DecodeString(clean)
}

func buildRequestHeader(uuidStr string, cmd byte, target string) ([]byte, error) {
	uuidBytes, err := parseUUID(uuidStr)
	if err != nil {
		return nil, err
	}

	host, portStr, err := net.SplitHostPort(target)
	if err != nil {
		return nil, fmt.Errorf("invalid target %q: %w", target, err)
	}

	portNum, err := strconv.Atoi(portStr)
	if err != nil || portNum <= 0 || portNum > 65535 {
		return nil, fmt.Errorf("invalid port %q: %w", portStr, err)
	}

	var buf bytes.Buffer
	buf.WriteByte(0x00) // VLESS version 0
	buf.Write(uuidBytes) // 16 bytes UUID
	buf.WriteByte(0x00) // Addon length 0
	buf.WriteByte(cmd)  // 0x01 = TCP, 0x02 = UDP

	// Port (2 bytes BigEndian)
	var portBytes [2]byte
	binary.BigEndian.PutUint16(portBytes[:], uint16(portNum))
	buf.Write(portBytes[:])

	// Address Type & Address
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			buf.WriteByte(0x01) // IPv4
			buf.Write(v4)
		} else {
			buf.WriteByte(0x03) // IPv6
			buf.Write(ip.To16())
		}
	} else {
		// Domain
		if len(host) == 0 || len(host) > 255 {
			return nil, fmt.Errorf("invalid domain length %d for target %q", len(host), host)
		}
		buf.WriteByte(0x02) // Domain
		buf.WriteByte(byte(len(host)))
		buf.WriteString(host)
	}

	return buf.Bytes(), nil
}

func (d *Dialer) resolveServerHost(ctx context.Context) (string, error) {
	host := strings.TrimSpace(d.cfg.Server)
	if host == "" {
		return "", fmt.Errorf("missing VLESS server host")
	}

	if ip := network.ParseIPFromHostname(host); ip != nil {
		if fakeip.DefaultPool.IsFakeIP(ip) {
			return "", fmt.Errorf("refusing to dial VLESS server via Fake-IP %s (routing loop prevented)", ip.String())
		}
		return ip.String(), nil
	}

	if strings.EqualFold(host, "localhost") {
		return host, nil
	}

	if resolvedIP, err := resolveServerViaBootstrap(ctx, host, d.bootstrap); err == nil && resolvedIP != "" {
		return resolvedIP, nil
	}

	ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
	if err != nil {
		return "", fmt.Errorf("failed to resolve VLESS server %s: %w", host, err)
	}
	var sawFakeIP net.IP
	for _, ipAddr := range ips {
		if fakeip.DefaultPool.IsFakeIP(ipAddr.IP) {
			sawFakeIP = ipAddr.IP
			continue
		}
		return ipAddr.IP.String(), nil
	}
	if sawFakeIP != nil {
		return "", fmt.Errorf("refusing to dial VLESS server %s via Fake-IP %s (routing loop prevented)", host, sawFakeIP.String())
	}
	return "", fmt.Errorf("no IP addresses found for VLESS server %s", host)
}

func resolveServerViaBootstrap(ctx context.Context, host string, bootstrap []string) (string, error) {
	var servers []string
	if len(bootstrap) > 0 {
		for _, b := range bootstrap {
			b = strings.TrimSpace(b)
			if b == "" {
				continue
			}
			if _, _, err := net.SplitHostPort(b); err != nil {
				servers = append(servers, net.JoinHostPort(b, "53"))
			} else {
				servers = append(servers, b)
			}
		}
	}
	if len(servers) == 0 {
		servers = []string{"1.1.1.1:53", "8.8.8.8:53", "77.88.8.8:53"}
	}

	raceCtx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()

	m := new(dns.Msg)
	m.SetQuestion(dns.Fqdn(host), dns.TypeA)

	type result struct {
		ip  string
		err error
	}
	ch := make(chan result, len(servers))

	for _, srv := range servers {
		go func(targetSrv string) {
			c := &dns.Client{
				Net:     "udp",
				Timeout: 1500 * time.Millisecond,
			}
			req := m.Copy()
			resp, _, err := c.ExchangeContext(raceCtx, req, targetSrv)
			if err == nil && resp != nil {
				for _, ans := range resp.Answer {
					if a, ok := ans.(*dns.A); ok && !fakeip.DefaultPool.IsFakeIP(a.A) {
						ch <- result{ip: a.A.String()}
						return
					}
				}
				err = fmt.Errorf("no valid A record from %s", targetSrv)
			}
			ch <- result{err: err}
		}(srv)
	}

	var lastErr error
	for i := 0; i < len(servers); i++ {
		select {
		case res := <-ch:
			if res.err == nil && res.ip != "" {
				cancel()
				return res.ip, nil
			}
			lastErr = res.err
		case <-raceCtx.Done():
			if lastErr != nil {
				return "", lastErr
			}
			return "", raceCtx.Err()
		}
	}

	if lastErr != nil {
		return "", lastErr
	}
	return "", fmt.Errorf("bootstrap resolution failed for %s", host)
}

func decodeRealityPublicKey(pbk string) (*ecdh.PublicKey, error) {
	encodings := []*base64.Encoding{
		base64.RawURLEncoding,
		base64.URLEncoding,
		base64.RawStdEncoding,
		base64.StdEncoding,
	}
	var pubKeyBytes []byte
	var decodeErr error
	for _, enc := range encodings {
		pubKeyBytes, decodeErr = enc.DecodeString(pbk)
		if decodeErr == nil {
			break
		}
	}
	if decodeErr != nil {
		return nil, fmt.Errorf("invalid reality public key base64: %w", decodeErr)
	}
	pub, err := ecdh.X25519().NewPublicKey(pubKeyBytes)
	if err != nil {
		return nil, fmt.Errorf("invalid reality x25519 public key: %w", err)
	}
	return pub, nil
}

func realityHandshake(ctx context.Context, rawConn net.Conn, cfg *config.VLESSConfig) (net.Conn, error) {
	publicKey, err := decodeRealityPublicKey(cfg.PublicKey)
	if err != nil {
		return nil, err
	}
	var shortIDBytes []byte
	if cfg.ShortID != "" {
		shortIDBytes, err = hex.DecodeString(cfg.ShortID)
		if err != nil {
			return nil, fmt.Errorf("invalid reality short_id hex: %w", err)
		}
		if len(shortIDBytes) > 8 {
			return nil, fmt.Errorf("reality short_id exceeds 8 bytes (16 hex characters): got %d bytes", len(shortIDBytes))
		}
	}

	var verified bool
	authKey := make([]byte, 32)

	uConn := utls.UClient(rawConn, &utls.Config{
		ServerName:             cfg.ServerName,
		InsecureSkipVerify:     true,
		SessionTicketsDisabled: true,
		VerifyPeerCertificate: func(rawCerts [][]byte, verifiedChains [][]*x509.Certificate) error {
			if len(rawCerts) == 0 {
				return fmt.Errorf("reality: no peer certificate presented")
			}
			cert, err := x509.ParseCertificate(rawCerts[0])
			if err != nil {
				return fmt.Errorf("reality: failed to parse peer certificate: %w", err)
			}
			pub, ok := cert.PublicKey.(ed25519.PublicKey)
			if !ok {
				return fmt.Errorf("reality: server certificate public key is not ed25519; server authentication failed")
			}
			h := hmac.New(sha512.New, authKey)
			h.Write(pub)
			if !hmac.Equal(h.Sum(nil), cert.Signature) {
				return fmt.Errorf("reality: certificate signature mismatch; server authentication failed")
			}
			verified = true
			return nil
		},
	}, utls.HelloChrome_Auto)

	if err := uConn.BuildHandshakeState(); err != nil {
		return nil, fmt.Errorf("failed to build uTLS handshake state: %w", err)
	}

	hello := uConn.HandshakeState.Hello
	if len(hello.Raw) < 39+32 || hello.Raw[38] != 32 {
		return nil, fmt.Errorf("reality: unexpected ClientHello layout (len=%d)", len(hello.Raw))
	}
	hello.SessionId = make([]byte, 32)
	copy(hello.Raw[39:], hello.SessionId) // Clear AAD in raw ClientHello

	hello.SessionId[0] = 1
	hello.SessionId[1] = 8
	hello.SessionId[2] = 0
	hello.SessionId[3] = 0
	binary.BigEndian.PutUint32(hello.SessionId[4:], uint32(time.Now().Unix()))
	if len(shortIDBytes) > 0 {
		copy(hello.SessionId[8:16], shortIDBytes)
	}

	ecdhe := uConn.HandshakeState.State13.KeyShareKeys.Ecdhe
	if ecdhe == nil {
		ecdhe = uConn.HandshakeState.State13.KeyShareKeys.MlkemEcdhe
	}
	if ecdhe == nil {
		return nil, fmt.Errorf("ecdhe keys not found in TLS 1.3 ClientHello")
	}

	sharedKey, err := ecdhe.ECDH(publicKey)
	if err != nil {
		return nil, fmt.Errorf("reality ECDH exchange failed: %w", err)
	}

	if _, err := hkdf.New(sha256.New, sharedKey, hello.Random[:20], []byte("REALITY")).Read(authKey); err != nil {
		return nil, fmt.Errorf("reality HKDF key derivation failed: %w", err)
	}

	block, err := aes.NewCipher(authKey)
	if err != nil {
		return nil, fmt.Errorf("reality AES cipher init failed: %w", err)
	}

	aead, err := cipher.NewGCM(block)
	if err != nil {
		return nil, fmt.Errorf("reality GCM init failed: %w", err)
	}

	aead.Seal(hello.SessionId[:0], hello.Random[20:], hello.SessionId[:16], hello.Raw)
	copy(hello.Raw[39:], hello.SessionId)

	if err := uConn.HandshakeContext(ctx); err != nil {
		return nil, fmt.Errorf("reality TLS handshake failed with %s: %w", cfg.ServerName, err)
	}
	if !verified {
		return nil, fmt.Errorf("reality: server authentication failed")
	}
	return uConn, nil
}
