package proxy

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"testing"
	"time"

	"smartnet/pkg/config"
	"smartnet/pkg/fakeip"
	"strings"

	xproxy "golang.org/x/net/proxy"
)

func getFreePort(t *testing.T) int {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	return l.Addr().(*net.TCPAddr).Port
}

func TestProxyServerHTTPAndSOCKS5(t *testing.T) {
	// 1. Target HTTP test server
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("hello from target"))
	}))
	defer ts.Close()

	// 2. Start proxy server on random free port
	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr

	srv := New(cfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start proxy server: %v", err)
	}
	defer srv.Stop()

	// Give it a brief moment to start listening
	time.Sleep(50 * time.Millisecond)

	if !IsListening(proxyAddr) {
		t.Fatalf("expected proxy to be listening on %s", proxyAddr)
	}

	// 3. Test HTTP proxy client
	proxyURL, _ := url.Parse("http://" + proxyAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(proxyURL),
		},
		Timeout: 2 * time.Second,
	}

	resp, err := httpClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP GET via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if string(body) != "hello from target" {
		t.Errorf("expected body 'hello from target', got %q", string(body))
	}

	// 4. Test SOCKS5 client
	dialer, err := xproxy.SOCKS5("tcp", proxyAddr, nil, xproxy.Direct)
	if err != nil {
		t.Fatalf("failed to create SOCKS5 dialer: %v", err)
	}

	socksHTTPClient := &http.Client{
		Transport: &http.Transport{
			Dial: dialer.Dial,
		},
		Timeout: 2 * time.Second,
	}

	socksResp, err := socksHTTPClient.Get(ts.URL)
	if err != nil {
		t.Fatalf("HTTP GET via SOCKS5 proxy failed: %v", err)
	}
	socksBody, _ := io.ReadAll(socksResp.Body)
	socksResp.Body.Close()

	if string(socksBody) != "hello from target" {
		t.Errorf("expected socks5 body 'hello from target', got %q", string(socksBody))
	}
}

func TestProxyFakeIPTranslation(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("fakeip-ok"))
	}))
	defer ts.Close()

	u, _ := url.Parse(ts.URL)
	targetHost, targetPort, _ := net.SplitHostPort(u.Host)

	fakeIP := fakeip.DefaultPool.Allocate(targetHost)

	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr

	srv := New(cfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start proxy server: %v", err)
	}
	defer srv.Stop()

	time.Sleep(50 * time.Millisecond)

	conn, err := srv.dial(net.JoinHostPort(fakeIP.String(), targetPort))
	if err != nil {
		t.Fatalf("dial via Fake-IP failed: %v", err)
	}
	defer conn.Close()

	fmt.Fprintf(conn, "GET / HTTP/1.1\r\nHost: %s\r\nConnection: close\r\n\r\n", targetHost)
	respBytes, err := io.ReadAll(conn)
	if err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !strings.Contains(string(respBytes), "fakeip-ok") {
		t.Errorf("expected response to contain 'fakeip-ok', got %s", string(respBytes))
	}
}

func TestProxyControlEndpoints(t *testing.T) {
	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr

	srv := New(cfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start proxy server: %v", err)
	}
	defer srv.Stop()

	time.Sleep(50 * time.Millisecond)

	// Allocate a Fake-IP
	fakeip.DefaultPool.Allocate("control-test.example.com")

	alloc, total, err := fakeip.QueryDaemonStats(proxyAddr)
	if err != nil {
		t.Fatalf("QueryDaemonStats failed: %v", err)
	}
	if alloc == 0 || total == 0 {
		t.Fatalf("expected non-zero allocation stats, got %d / %d", alloc, total)
	}

	// Clear daemon pool via IPC endpoint
	if err := fakeip.ClearDaemon(proxyAddr); err != nil {
		t.Fatalf("ClearDaemon failed: %v", err)
	}

	allocAfter, _, err := fakeip.QueryDaemonStats(proxyAddr)
	if err != nil {
		t.Fatalf("QueryDaemonStats after clear failed: %v", err)
	}
	if allocAfter != 0 {
		t.Fatalf("expected 0 allocations after clear, got %d", allocAfter)
	}

	// Verify CSRF rejection: requests bearing browser Origin or missing X-SmartNet-Local must get 403 Forbidden
	client := &http.Client{Timeout: 1 * time.Second}
	csrfReq, _ := http.NewRequest(http.MethodPost, "http://"+proxyAddr+"/_smartnet/fakeip/clear", nil)
	csrfReq.Header.Set("Origin", "https://malicious-website.com")
	csrfResp, err := client.Do(csrfReq)
	if err != nil {
		t.Fatalf("CSRF test request failed: %v", err)
	}
	defer csrfResp.Body.Close()
	if csrfResp.StatusCode != http.StatusForbidden {
		t.Errorf("expected CSRF request to return HTTP 403 Forbidden, got %d", csrfResp.StatusCode)
	}
}

func TestDialRejectsUnmappedFakeIP(t *testing.T) {
	cfg := config.DefaultConfig()
	_, err := Dial(cfg, "tcp", "198.19.251.251:443")
	if err == nil {
		t.Fatal("expected Dial to reject unmapped Fake-IP 198.19.251.251:443")
	}
}

func TestProxyShutdownEndpoint(t *testing.T) {
	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)

	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr

	srv := New(cfg)
	triggered := make(chan struct{}, 1)
	srv.SetShutdownHandler(func() {
		select {
		case triggered <- struct{}{}:
		default:
		}
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("failed to start proxy server: %v", err)
	}
	defer srv.Stop()

	time.Sleep(50 * time.Millisecond)

	client := &http.Client{Timeout: 1 * time.Second}

	// GET must return 405 Method Not Allowed
	getReq, _ := http.NewRequest(http.MethodGet, "http://"+proxyAddr+"/_smartnet/shutdown", nil)
	getReq.Header.Set("X-SmartNet-Local", "1")
	getResp, err := client.Do(getReq)
	if err != nil {
		t.Fatalf("GET shutdown failed: %v", err)
	}
	_ = getResp.Body.Close()
	if getResp.StatusCode != http.StatusMethodNotAllowed {
		t.Errorf("expected 405 for GET /_smartnet/shutdown, got %d", getResp.StatusCode)
	}

	// Missing X-SmartNet-Local or browser Origin must return 403
	noHdrReq, _ := http.NewRequest(http.MethodPost, "http://"+proxyAddr+"/_smartnet/shutdown", nil)
	noHdrResp, err := client.Do(noHdrReq)
	if err != nil {
		t.Fatalf("POST without header failed: %v", err)
	}
	_ = noHdrResp.Body.Close()
	if noHdrResp.StatusCode != http.StatusForbidden {
		t.Errorf("expected 403 without X-SmartNet-Local, got %d", noHdrResp.StatusCode)
	}

	// Valid RequestDaemonShutdown triggers callback
	if err := RequestDaemonShutdown(proxyAddr); err != nil {
		t.Fatalf("RequestDaemonShutdown failed: %v", err)
	}
	select {
	case <-triggered:
	case <-time.After(1 * time.Second):
		t.Fatal("shutdown handler was not invoked")
	}
}

func TestEnsureHostPortIPv6(t *testing.T) {
	tests := []struct {
		target string
		def    string
		want   string
	}{
		{"[::1]", "443", "[::1]:443"},
		{"[::1]:8443", "443", "[::1]:8443"},
		{"example.com", "80", "example.com:80"},
		{"example.com:8080", "80", "example.com:8080"},
		{"127.0.0.1", "443", "127.0.0.1:443"},
	}
	for _, tc := range tests {
		if got := ensureHostPort(tc.target, tc.def); got != tc.want {
			t.Errorf("ensureHostPort(%q, %q) = %q; want %q", tc.target, tc.def, got, tc.want)
		}
	}
}

func TestExternalSmartNetPathNotIntercepted(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("upstream-ok:" + r.URL.Path))
	}))
	defer ts.Close()

	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr
	srv := New(cfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()
	time.Sleep(50 * time.Millisecond)

	proxyURL, _ := url.Parse("http://" + proxyAddr)
	httpClient := &http.Client{
		Transport: &http.Transport{Proxy: http.ProxyURL(proxyURL)},
		Timeout:   2 * time.Second,
	}

	resp, err := httpClient.Get(ts.URL + "/_smartnet/fakeip/stats")
	if err != nil {
		t.Fatalf("GET external /_smartnet path via proxy failed: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()

	if resp.StatusCode != http.StatusOK || string(body) != "upstream-ok:/_smartnet/fakeip/stats" {
		t.Fatalf("expected external /_smartnet path to pass through to upstream, got status=%d body=%q", resp.StatusCode, string(body))
	}
}

func TestProxyStatusEndpoint(t *testing.T) {
	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr
	srv := New(cfg)
	srv.SetStatusProvider(func() DaemonStatus {
		return DaemonStatus{
			Profile:      "work",
			TUNActive:    true,
			TUNDevice:    "utun7",
			FakeIPActive: true,
			VPNActive:    true,
		}
	})
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()
	time.Sleep(50 * time.Millisecond)

	st, err := QueryDaemonStatus(proxyAddr)
	if err != nil {
		t.Fatalf("QueryDaemonStatus failed: %v", err)
	}
	if !st.TUNActive || st.TUNDevice != "utun7" || !st.FakeIPActive || !st.VPNActive || st.Profile != "work" {
		t.Fatalf("unexpected DaemonStatus: %+v", st)
	}
}

func TestSOCKS5RejectsUnsupportedAuthMethod(t *testing.T) {
	port := getFreePort(t)
	proxyAddr := fmt.Sprintf("127.0.0.1:%d", port)
	cfg := config.DefaultConfig()
	cfg.ProxyAddr = proxyAddr
	srv := New(cfg)
	if err := srv.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}
	defer srv.Stop()
	time.Sleep(50 * time.Millisecond)

	conn, err := net.DialTimeout("tcp", proxyAddr, time.Second)
	if err != nil {
		t.Fatalf("Dial proxy failed: %v", err)
	}
	defer conn.Close()

	// Offer only username/password auth (0x02), not NO AUTH (0x00)
	_, _ = conn.Write([]byte{0x05, 0x01, 0x02})
	reply := make([]byte, 2)
	if _, err := io.ReadFull(conn, reply); err != nil {
		t.Fatalf("Read reply failed: %v", err)
	}
	if reply[0] != 0x05 || reply[1] != 0xFF {
		t.Fatalf("expected {0x05, 0xFF} rejection, got %v", reply)
	}
}
