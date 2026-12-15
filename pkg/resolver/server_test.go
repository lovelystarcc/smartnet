package resolver

import (
	"context"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
	"smartnet/pkg/config"
	"smartnet/pkg/fakeip"
	"smartnet/pkg/rules"
)

func TestIsLocalOrCaptive(t *testing.T) {
	testCases := []struct {
		domain   string
		expected bool
	}{
		{"captive.apple.com.", true},
		{"sub.captive.apple.com.", true},
		{"connectivitycheck.gstatic.com.", true},
		{"myrouter.local.", true},
		{"home.lan.", true},
		{"service.internal.", true},
		{"localhost.", true},
		{"google.com.", false},
		{"chatgpt.com.", false},
		{"spotify.com.", false},
	}

	for _, tc := range testCases {
		got := rules.IsLocalOrCaptive(tc.domain)
		if got != tc.expected {
			t.Errorf("rules.IsLocalOrCaptive(%q) = %v; want %v", tc.domain, got, tc.expected)
		}
	}
}

func TestCircuitBreaker(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	if s.state != StateHealthy {
		t.Fatalf("expected initial state to be StateHealthy, got %v", s.state)
	}

	// 1st failure
	s.recordFailure("https://example.com/dns-query")
	if s.state != StateHealthy {
		t.Errorf("expected state to remain StateHealthy after 1 failure, got %v", s.state)
	}

	// 2nd failure
	s.recordFailure("https://example.com/dns-query")
	if s.state != StateHealthy {
		t.Errorf("expected state to remain StateHealthy after 2 failures, got %v", s.state)
	}

	// 3rd failure: should trip to StateDegraded
	s.recordFailure("https://example.com/dns-query")
	if s.state != StateDegraded {
		t.Errorf("expected state to transition to StateDegraded after 3 failures, got %v", s.state)
	}

	// Recovery
	s.recordSuccess("https://example.com/dns-query")
	if s.state != StateHealthy {
		t.Errorf("expected state to recover to StateHealthy, got %v", s.state)
	}
	if s.consecutiveFails != 0 {
		t.Errorf("expected consecutiveFails to reset to 0, got %d", s.consecutiveFails)
	}
}

func TestQueryFallback(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	req := new(dns.Msg)
	req.SetQuestion("google.com.", dns.TypeA)

	resp, err := s.queryFallback(req)
	if err != nil {
		t.Fatalf("queryFallback failed: %v", err)
	}
	if resp == nil || len(resp.Answer) == 0 {
		t.Fatalf("expected non-empty DNS answer from fallback, got %v", resp)
	}
}

func TestCacheLimit(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Answer = append(msg.Answer, &dns.A{
		Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
		A:   []byte{93, 184, 216, 34},
	})

	// Pre-fill cache with MaxCacheEntries items
	s.cacheMu.Lock()
	for i := 0; i < MaxCacheEntries; i++ {
		s.cache[string(rune(i))] = cacheItem{
			msg:     msg.Copy(),
			expires: time.Now().Add(10 * time.Minute),
		}
	}
	s.cacheMu.Unlock()

	// Cache one more item, which triggers eviction
	s.cacheResponse("new_item", msg, false)

	s.cacheMu.RLock()
	cacheLen := len(s.cache)
	s.cacheMu.RUnlock()

	if cacheLen > MaxCacheEntries {
		t.Errorf("cache size %d exceeded maximum %d", cacheLen, MaxCacheEntries)
	}
}

func TestResolveViaBootstrap(t *testing.T) {
	ip, err := resolveViaBootstrap(context.Background(), "google.com", []string{"1.1.1.1:53", "8.8.8.8:53"})
	if err != nil {
		t.Fatalf("resolveViaBootstrap failed: %v", err)
	}
	if ip == "" {
		t.Fatal("expected non-empty IP from bootstrap resolution")
	}
}

func TestBackupUpstreamFailover(t *testing.T) {
	// Start mock backup DoH server
	backupServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		reqMsg := new(dns.Msg)
		_ = reqMsg.Unpack(body)

		resp := new(dns.Msg)
		resp.SetReply(reqMsg)
		resp.Answer = []dns.RR{
			&dns.A{
				Hdr: dns.RR_Header{Name: reqMsg.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
				A:   net.ParseIP("93.184.216.34"),
			},
		}
		wire, _ := resp.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(wire)
	}))
	defer backupServer.Close()

	cfg := config.DefaultConfig()
	_ = cfg.AddProfile(&config.Profile{
		Name:           "with-backup",
		Upstream:       "http://127.0.0.1:59999/dns-query",
		BackupUpstream: backupServer.URL,
	})
	_ = cfg.SetActive("with-backup")

	s := New(cfg)

	req := new(dns.Msg)
	req.SetQuestion("google.com.", dns.TypeA)

	w := &mockDNSWriter{}
	s.handleDNS(w, req)

	if w.msg == nil || len(w.msg.Answer) == 0 {
		t.Fatalf("expected non-empty response from backup DoH, got %v", w.msg)
	}
	aRecord, ok := w.msg.Answer[0].(*dns.A)
	if !ok || !aRecord.A.Equal(net.ParseIP("93.184.216.34")) {
		t.Fatalf("expected answer 93.184.216.34, got %v", w.msg.Answer)
	}
}

type mockDNSWriter struct {
	msg *dns.Msg
}

func (m *mockDNSWriter) LocalAddr() net.Addr       { return nil }
func (m *mockDNSWriter) RemoteAddr() net.Addr      { return nil }
func (m *mockDNSWriter) WriteMsg(msg *dns.Msg) error {
	m.msg = msg
	return nil
}
func (m *mockDNSWriter) Write(b []byte) (int, error) { return len(b), nil }
func (m *mockDNSWriter) Close() error               { return nil }
func (m *mockDNSWriter) TsigStatus() error          { return nil }
func (m *mockDNSWriter) TsigTimersOnly(bool)        {}
func (m *mockDNSWriter) Hijack()                    {}

func TestFakeIPResolution(t *testing.T) {
	cfg := config.DefaultConfig()
	_ = cfg.AddProfile(&config.Profile{
		Name:     "fakeip-test",
		Upstream: "https://1.1.1.1/dns-query",
		FakeIP:   true,
	})
	_ = cfg.SetActive("fakeip-test")

	s := New(cfg)

	req := new(dns.Msg)
	req.SetQuestion("chatgpt.com.", dns.TypeA)

	w := &mockDNSWriter{}
	s.handleDNS(w, req)

	if w.msg == nil || len(w.msg.Answer) == 0 {
		t.Fatal("expected Fake-IP answer in response")
	}

	aRecord, ok := w.msg.Answer[0].(*dns.A)
	if !ok {
		t.Fatalf("expected *dns.A record, got %T", w.msg.Answer[0])
	}

	if !fakeip.DefaultPool.IsFakeIP(aRecord.A) {
		t.Fatalf("expected Fake-IP from 198.18.0.0/15, got %s", aRecord.A)
	}

	dom, ok := fakeip.DefaultPool.LookupIP(aRecord.A)
	if !ok || dom != "chatgpt.com" {
		t.Fatalf("expected reverse lookup chatgpt.com, got %s (ok=%v)", dom, ok)
	}
}

func TestCacheTTLDecrementAndMinTTL(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	// Create a response with two records: TTL 300 and TTL 60
	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
			A:   net.ParseIP("93.184.216.34"),
		},
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
			A:   net.ParseIP("93.184.216.35"),
		},
	}

	cacheKey := "example.com.:1:1"
	s.cacheResponse(cacheKey, msg, false)

	// Verify that item in cache was stored with min TTL = 60
	s.cacheMu.RLock()
	item, found := s.cache[cacheKey]
	s.cacheMu.RUnlock()

	if !found {
		t.Fatal("expected item in cache")
	}

	remaining := time.Until(item.expires)
	if remaining > 61*time.Second || remaining < 58*time.Second {
		t.Errorf("expected cache expiry based on min TTL (60s), got %v", remaining)
	}

	// Manually advance expiry to simulate time elapsed (2s remaining)
	s.cacheMu.Lock()
	item.expires = time.Now().Add(2 * time.Second)
	s.cache[cacheKey] = item
	s.cacheMu.Unlock()

	// Query via handleDNS (which hits cache)
	w := &mockDNSWriter{}
	req := new(dns.Msg)
	req.SetQuestion("example.com.", dns.TypeA)
	s.handleDNS(w, req)

	if w.msg == nil || len(w.msg.Answer) == 0 {
		t.Fatal("expected response from cache")
	}

	for i, rr := range w.msg.Answer {
		ttl := rr.Header().Ttl
		if ttl > 2 {
			t.Errorf("record %d TTL should be decremented to <= 2, got %d", i, ttl)
		}
	}
}

func TestStopIdempotent(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	// Calling Stop multiple times must not panic
	s.Stop()
	s.Stop()
}

func TestQueryFallbackIgnoresServfail(t *testing.T) {
	// Listener 1: returns SERVFAIL immediately
	pc1, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket 1 failed: %v", err)
	}
	defer pc1.Close()

	srv1 := &dns.Server{
		PacketConn: pc1,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeServerFailure)
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv1.ActivateAndServe() }()
	defer func() { _ = srv1.Shutdown() }()

	// Listener 2: returns NOERROR with an A record after a slight delay
	pc2, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket 2 failed: %v", err)
	}
	defer pc2.Close()

	srv2 := &dns.Server{
		PacketConn: pc2,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(30 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 300},
					A:   net.ParseIP("1.2.3.4"),
				},
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = srv2.ActivateAndServe() }()
	defer func() { _ = srv2.Shutdown() }()

	cfg := config.DefaultConfig()
	s := New(cfg)
	s.fallbackServers = []string{pc1.LocalAddr().String(), pc2.LocalAddr().String()}

	req := new(dns.Msg)
	req.SetQuestion("example.test.", dns.TypeA)

	resp, err := s.queryFallback(req)
	if err != nil {
		t.Fatalf("expected queryFallback to succeed despite first server SERVFAIL, got error: %v", err)
	}
	if resp.Rcode != dns.RcodeSuccess {
		t.Fatalf("expected RcodeSuccess from second server, got rcode: %d", resp.Rcode)
	}
	if len(resp.Answer) == 0 {
		t.Fatalf("expected non-empty answers in response")
	}
}

func TestQueryDoHOverlongBodyRejected(t *testing.T) {
	// Start an HTTP server that returns > 65535 bytes
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("failed to listen: %v", err)
	}
	defer ln.Close()

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				buf := make([]byte, 1024)
				_, _ = c.Read(buf)
				// Write HTTP OK response with 70,000 bytes
				body := make([]byte, 70000)
				respHdr := fmt.Sprintf("HTTP/1.1 200 OK\r\nContent-Type: application/dns-message\r\nContent-Length: %d\r\n\r\n", len(body))
				_, _ = c.Write([]byte(respHdr))
				_, _ = c.Write(body)
			}(conn)
		}
	}()

	cfg := config.DefaultConfig()
	s := New(cfg)

	req := new(dns.Msg)
	req.SetQuestion("example.test.", dns.TypeA)

	dohURL := "http://" + ln.Addr().String() + "/dns-query"
	_, err = s.queryDoHWithTimeout(req, dohURL, 2*time.Second)
	if err == nil {
		t.Fatal("expected error for DoH response exceeding 65535 bytes, got nil")
	}
}

func TestFakeIPBypassesVLESSAndProxyServerHosts(t *testing.T) {
	// Start local UDP fallback DNS server returning real IP 203.0.113.10
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket failed: %v", err)
	}
	defer pc.Close()

	fbSrv := &dns.Server{
		PacketConn: pc,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("203.0.113.10"),
				},
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = fbSrv.ActivateAndServe() }()
	defer func() { _ = fbSrv.Shutdown() }()

	cfg := config.DefaultConfig()
	_ = cfg.AddProfile(&config.Profile{
		Name:          "vpn-fakeip",
		Upstream:      "https://doh.example.com/dns-query",
		ProxyUpstream: "socks5://my-proxy.example.com:1080",
		FakeIP:        true,
		VLESS: &config.VLESSConfig{
			Server: "my-vless.example.com",
			Port:   443,
			UUID:   "a1b2c3d4-e5f6-7a8b-9c0d-1e2f3a4b5c6d",
		},
	})
	_ = cfg.SetActive("vpn-fakeip")

	s := New(cfg)
	s.fallbackServers = []string{pc.LocalAddr().String()}

	// 1. VLESS server host must resolve via fallback (NOT Fake-IP)
	reqVLESS := new(dns.Msg)
	reqVLESS.SetQuestion("my-vless.example.com.", dns.TypeA)
	wVLESS := &mockDNSWriter{}
	s.handleDNS(wVLESS, reqVLESS)
	if wVLESS.msg == nil || len(wVLESS.msg.Answer) == 0 {
		t.Fatalf("expected real A record for VLESS host, got %v", wVLESS.msg)
	}
	vlessIP := wVLESS.msg.Answer[0].(*dns.A).A
	if fakeip.DefaultPool.IsFakeIP(vlessIP) || !vlessIP.Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("VLESS server host must not receive Fake-IP; got %s", vlessIP)
	}

	// 2. ProxyUpstream host must resolve via fallback (NOT Fake-IP)
	reqProxy := new(dns.Msg)
	reqProxy.SetQuestion("my-proxy.example.com.", dns.TypeA)
	wProxy := &mockDNSWriter{}
	s.handleDNS(wProxy, reqProxy)
	if wProxy.msg == nil || len(wProxy.msg.Answer) == 0 {
		t.Fatalf("expected real A record for ProxyUpstream host, got %v", wProxy.msg)
	}
	proxyIP := wProxy.msg.Answer[0].(*dns.A).A
	if fakeip.DefaultPool.IsFakeIP(proxyIP) || !proxyIP.Equal(net.ParseIP("203.0.113.10")) {
		t.Fatalf("ProxyUpstream host must not receive Fake-IP; got %s", proxyIP)
	}

	// 3. Regular non-bypassed domain must still receive Fake-IP
	reqChat := new(dns.Msg)
	reqChat.SetQuestion("chatgpt.com.", dns.TypeA)
	wChat := &mockDNSWriter{}
	s.handleDNS(wChat, reqChat)
	if wChat.msg == nil || len(wChat.msg.Answer) == 0 {
		t.Fatal("expected Fake-IP answer for chatgpt.com")
	}
	if !fakeip.DefaultPool.IsFakeIP(wChat.msg.Answer[0].(*dns.A).A) {
		t.Fatalf("expected Fake-IP for chatgpt.com, got %v", wChat.msg.Answer[0])
	}

	// 4. If fallback fails for an infra/bypassed host while FakeIP is enabled, must return SERVFAIL (never Fake-IP)
	_ = fbSrv.Shutdown()
	_ = pc.Close()

	// Use an unreachable port on localhost for fast failure
	failPC, _ := net.ListenPacket("udp", "127.0.0.1:0")
	failAddr := failPC.LocalAddr().String()
	_ = failPC.Close()
	s.fallbackServers = []string{failAddr}

	wFail := &mockDNSWriter{}
	s.handleDNS(wFail, reqVLESS)
	if wFail.msg == nil || wFail.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL when fallback fails for VLESS host in Fake-IP mode, got %v", wFail.msg)
	}
}

func TestLocalDomainNeverQueriesPublicFallback(t *testing.T) {
	// 1. Local gateway server responds with 192.168.1.50 after 40ms
	localPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket local failed: %v", err)
	}
	defer localPC.Close()

	localSrv := &dns.Server{
		PacketConn: localPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			time.Sleep(40 * time.Millisecond)
			m := new(dns.Msg)
			m.SetReply(r)
			m.Answer = []dns.RR{
				&dns.A{
					Hdr: dns.RR_Header{Name: r.Question[0].Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP("192.168.1.50"),
				},
			}
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = localSrv.ActivateAndServe() }()
	defer func() { _ = localSrv.Shutdown() }()

	// 2. Public fallback server responds immediately with NXDOMAIN and tracks calls
	publicPC, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("ListenPacket public failed: %v", err)
	}
	defer publicPC.Close()

	var publicQueried atomic.Bool
	publicSrv := &dns.Server{
		PacketConn: publicPC,
		Handler: dns.HandlerFunc(func(w dns.ResponseWriter, r *dns.Msg) {
			publicQueried.Store(true)
			m := new(dns.Msg)
			m.SetRcode(r, dns.RcodeNameError)
			_ = w.WriteMsg(m)
		}),
	}
	go func() { _ = publicSrv.ActivateAndServe() }()
	defer func() { _ = publicSrv.Shutdown() }()

	cfg := config.DefaultConfig()
	s := New(cfg)
	s.localServers = []string{localPC.LocalAddr().String()}
	s.fallbackServers = []string{publicPC.LocalAddr().String()}

	req := new(dns.Msg)
	req.SetQuestion("printer.lan.", dns.TypeA)
	w := &mockDNSWriter{}
	s.handleDNS(w, req)

	if w.msg == nil || w.msg.Rcode != dns.RcodeSuccess || len(w.msg.Answer) == 0 {
		t.Fatalf("expected successful local answer for printer.lan, got %v", w.msg)
	}
	gotIP := w.msg.Answer[0].(*dns.A).A
	if !gotIP.Equal(net.ParseIP("192.168.1.50")) {
		t.Fatalf("expected 192.168.1.50, got %s", gotIP)
	}
	if publicQueried.Load() {
		t.Fatal("public fallback DNS was queried for local .lan domain (leak!)")
	}
}

func TestBypassFailureDoesNotFallThroughToDoH(t *testing.T) {
	var dohCalled atomic.Bool
	dohServer := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		dohCalled.Store(true)
		w.WriteHeader(http.StatusInternalServerError)
	}))
	defer dohServer.Close()

	failPC, _ := net.ListenPacket("udp", "127.0.0.1:0")
	failAddr := failPC.LocalAddr().String()
	_ = failPC.Close()

	cfg := config.DefaultConfig()
	_ = cfg.AddProfile(&config.Profile{
		Name:     "bypass-test",
		Upstream: dohServer.URL,
		FakeIP:   false,
	})
	_ = cfg.SetActive("bypass-test")

	s := New(cfg)
	s.fallbackServers = []string{failAddr}

	req := new(dns.Msg)
	req.SetQuestion("yandex.ru.", dns.TypeA)
	w := &mockDNSWriter{}
	s.handleDNS(w, req)

	if w.msg == nil || w.msg.Rcode != dns.RcodeServerFailure {
		t.Fatalf("expected SERVFAIL when domestic bypass fails, got %v", w.msg)
	}
	if dohCalled.Load() {
		t.Fatal("bypass failure must not fall through to DoH")
	}
}

func TestCacheCaseInsensitive(t *testing.T) {
	cfg := config.DefaultConfig()
	s := New(cfg)

	msg := new(dns.Msg)
	msg.SetQuestion("example.com.", dns.TypeA)
	msg.Answer = []dns.RR{
		&dns.A{
			Hdr: dns.RR_Header{Name: "example.com.", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 120},
			A:   net.ParseIP("93.184.216.34"),
		},
	}
	s.cacheResponse("example.com.:1:1", msg, false)

	req := new(dns.Msg)
	req.SetQuestion("ExAmPlE.CoM.", dns.TypeA)
	w := &mockDNSWriter{}
	s.handleDNS(w, req)

	if w.msg == nil || len(w.msg.Answer) == 0 {
		t.Fatalf("expected cache hit for mixed-case query ExAmPlE.CoM.")
	}
	if w.msg.Question[0].Name != "ExAmPlE.CoM." {
		t.Errorf("expected preserved question name ExAmPlE.CoM., got %q", w.msg.Question[0].Name)
	}
}

func TestFakeIPBlocksHTTPSAndSVCB(t *testing.T) {
	cfg := config.DefaultConfig()
	_ = cfg.AddProfile(&config.Profile{
		Name:     "fakeip-https",
		Upstream: "https://1.1.1.1/dns-query",
		FakeIP:   true,
	})
	_ = cfg.SetActive("fakeip-https")
	s := New(cfg)

	for _, qtype := range []uint16{dns.TypeAAAA, dns.TypeHTTPS, dns.TypeSVCB} {
		req := new(dns.Msg)
		req.SetQuestion("chatgpt.com.", qtype)
		w := &mockDNSWriter{}
		s.handleDNS(w, req)

		if w.msg == nil {
			t.Fatalf("expected response for qtype %d, got nil", qtype)
		}
		if w.msg.Rcode != dns.RcodeSuccess || len(w.msg.Answer) != 0 {
			t.Fatalf("expected NODATA (NOERROR, 0 answers) for qtype %d in Fake-IP mode, got rcode=%d answers=%d",
				qtype, w.msg.Rcode, len(w.msg.Answer))
		}
	}
}


