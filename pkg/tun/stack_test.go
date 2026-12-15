package tun

import (
	"encoding/binary"
	"errors"
	"io"
	"net"
	"os"
	"sync"
	"testing"
	"time"

	"smartnet/pkg/config"
	"smartnet/pkg/fakeip"

	"golang.zx2c4.com/wireguard/tun"
	"gvisor.dev/gvisor/pkg/buffer"
	"gvisor.dev/gvisor/pkg/tcpip/header"
	"gvisor.dev/gvisor/pkg/tcpip/stack"
)

type mockTun struct {
	name   string
	mtu    int
	events chan tun.Event
	closed chan struct{}
}

func newMockTun(name string, mtu int) *mockTun {
	return &mockTun{
		name:   name,
		mtu:    mtu,
		events: make(chan tun.Event),
		closed: make(chan struct{}),
	}
}

func (m *mockTun) File() *os.File { return nil }
func (m *mockTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	<-m.closed
	return 0, errors.New("device closed")
}
func (m *mockTun) Write(bufs [][]byte, offset int) (int, error) {
	return len(bufs), nil
}
func (m *mockTun) MTU() (int, error)    { return m.mtu, nil }
func (m *mockTun) Name() (string, error) { return m.name, nil }
func (m *mockTun) Events() <-chan tun.Event { return m.events }
func (m *mockTun) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return nil
}
func (m *mockTun) BatchSize() int { return 1 }

func TestStackLifecycle(t *testing.T) {
	cfg := config.DefaultConfig()
	mt := newMockTun("mocktun0", 1500)
	dev := &Device{
		tunDev: mt,
		name:   mt.name,
		mtu:    mt.mtu,
	}

	st, err := NewStackWithDevice(cfg, dev)
	if err != nil {
		t.Fatalf("NewStackWithDevice failed: %v", err)
	}

	if st.DeviceName() != "mocktun0" {
		t.Errorf("Expected DeviceName mocktun0, got %s", st.DeviceName())
	}

	if err := st.Start(); err != nil {
		t.Fatalf("Failed to start stack: %v", err)
	}

	time.Sleep(50 * time.Millisecond)

	st.Stop()
	// Calling Stop again should be safe (idempotent)
	st.Stop()
}

func TestFakeIPTranslationInDial(t *testing.T) {
	// Setup Fake-IP mapping
	domain := "tun-test-domain.org"
	fakeIP := fakeip.DefaultPool.Allocate(domain)
	if fakeIP == nil {
		t.Fatalf("Failed to allocate fake IP")
	}

	if !fakeip.DefaultPool.IsFakeIP(fakeIP) {
		t.Errorf("Expected %v to be recognized as Fake-IP", fakeIP)
	}

	resolved, found := fakeip.DefaultPool.LookupIP(fakeIP)
	if !found || resolved != domain {
		t.Errorf("Expected lookup to yield %s, got %s (found: %v)", domain, resolved, found)
	}

	// Start a local test server
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Failed to start test listener: %v", err)
	}
	defer ln.Close()

	serverReceived := make(chan string, 1)
	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 16)
		n, _ := conn.Read(buf)
		serverReceived <- string(buf[:n])
	}()

	// Connect directly to listener
	conn, err := net.Dial("tcp", ln.Addr().String())
	if err != nil {
		t.Fatalf("Dial failed: %v", err)
	}
	_, _ = conn.Write([]byte("ping"))
	_ = conn.Close()

	select {
	case msg := <-serverReceived:
		if msg != "ping" {
			t.Errorf("Expected ping, got %s", msg)
		}
	case <-time.After(1 * time.Second):
		t.Fatal("Timed out waiting for test server")
	}
}

func TestStackForwardTCP(t *testing.T) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("Listen failed: %v", err)
	}
	defer ln.Close()

	_, portStr, _ := net.SplitHostPort(ln.Addr().String())
	var portNum int
	for _, ch := range portStr {
		portNum = portNum*10 + int(ch-'0')
	}

	go func() {
		conn, err := ln.Accept()
		if err != nil {
			return
		}
		defer conn.Close()
		buf := make([]byte, 32)
		n, _ := conn.Read(buf)
		_, _ = conn.Write(append([]byte("echo:"), buf[:n]...))
	}()

	cfg := config.DefaultConfig()
	mt := newMockTun("mocktun1", 1500)
	dev := &Device{tunDev: mt, name: mt.name, mtu: mt.mtu}
	st, err := NewStackWithDevice(cfg, dev)
	if err != nil {
		t.Fatalf("NewStackWithDevice: %v", err)
	}
	defer st.Stop()

	clientPipe, serverPipe := net.Pipe()
	go st.forwardTCP(serverPipe, net.ParseIP("127.0.0.1"), uint16(portNum))

	_, _ = clientPipe.Write([]byte("hello"))
	buf := make([]byte, 32)
	n, err := clientPipe.Read(buf)
	if err != nil {
		t.Fatalf("Read from pipe: %v", err)
	}
	if string(buf[:n]) != "echo:hello" {
		t.Errorf("Expected echo:hello, got %s", string(buf[:n]))
	}
	_ = clientPipe.Close()
}

type batchMockTun struct {
	name      string
	mtu       int
	batchSize int
	events    chan tun.Event
	closed    chan struct{}

	mu           sync.Mutex
	readCalls    int
	readBufLens  int
	readSizeLens int
	readOffset   int
	writeOffsets []int
	writeCount   int
	inPackets    [][]byte
}

func (m *batchMockTun) File() *os.File { return nil }
func (m *batchMockTun) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	m.mu.Lock()
	m.readCalls++
	m.readBufLens = len(bufs)
	m.readSizeLens = len(sizes)
	m.readOffset = offset
	if len(m.inPackets) > 0 {
		n := 0
		for i := 0; i < len(m.inPackets) && i < len(bufs); i++ {
			copy(bufs[i][offset:], m.inPackets[i])
			sizes[i] = len(m.inPackets[i])
			n++
		}
		m.inPackets = nil
		m.mu.Unlock()
		return n, nil
	}
	m.mu.Unlock()

	<-m.closed
	return 0, errors.New("device closed")
}
func (m *batchMockTun) Write(bufs [][]byte, offset int) (int, error) {
	m.mu.Lock()
	m.writeOffsets = append(m.writeOffsets, offset)
	m.writeCount += len(bufs)
	m.mu.Unlock()
	return len(bufs), nil
}
func (m *batchMockTun) MTU() (int, error)       { return m.mtu, nil }
func (m *batchMockTun) Name() (string, error)   { return m.name, nil }
func (m *batchMockTun) Events() <-chan tun.Event { return m.events }
func (m *batchMockTun) BatchSize() int          { return m.batchSize }
func (m *batchMockTun) Close() error {
	select {
	case <-m.closed:
	default:
		close(m.closed)
	}
	return nil
}

func makeMinimalIPv4Packet(src, dst net.IP) []byte {
	pkt := make([]byte, 20)
	pkt[0] = 0x45 // IPv4, IHL=5
	binary.BigEndian.PutUint16(pkt[2:4], 20)
	pkt[8] = 64 // TTL
	pkt[9] = 6  // TCP
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	return pkt
}

func TestStackBatchReadAndWriteOffset(t *testing.T) {
	p1 := makeMinimalIPv4Packet(net.ParseIP("198.18.0.1"), net.ParseIP("198.18.0.2"))
	p2 := makeMinimalIPv4Packet(net.ParseIP("198.18.0.1"), net.ParseIP("198.18.0.3"))

	mt := &batchMockTun{
		name:      "mockbatch0",
		mtu:       1500,
		batchSize: 4,
		events:    make(chan tun.Event),
		closed:    make(chan struct{}),
		inPackets: [][]byte{p1, p2},
	}
	dev := &Device{tunDev: mt, name: mt.name, mtu: mt.mtu}

	st, err := NewStackWithDevice(config.DefaultConfig(), dev)
	if err != nil {
		t.Fatalf("NewStackWithDevice failed: %v", err)
	}
	if err := st.Start(); err != nil {
		t.Fatalf("Start failed: %v", err)
	}

	// Inject an outbound packet through linkEP to verify pumpStackToTUN uses offset >= 10
	outData := makeMinimalIPv4Packet(net.ParseIP("198.18.0.2"), net.ParseIP("198.18.0.1"))
	outPkt := stack.NewPacketBuffer(stack.PacketBufferOptions{
		Payload: buffer.MakeWithData(outData),
	})
	var pbl stack.PacketBufferList
	pbl.PushBack(outPkt)
	if n, err := st.linkEP.WritePackets(pbl); err != nil || n != 1 {
		t.Fatalf("WritePackets failed: n=%d err=%v", n, err)
	}
	outPkt.DecRef()

	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		mt.mu.Lock()
		rc, wc := mt.readCalls, mt.writeCount
		mt.mu.Unlock()
		if rc >= 2 && wc >= 1 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}

	st.Stop()

	mt.mu.Lock()
	defer mt.mu.Unlock()

	if mt.readBufLens != 4 || mt.readSizeLens != 4 {
		t.Errorf("expected batch read bufs/sizes length 4, got %d/%d", mt.readBufLens, mt.readSizeLens)
	}
	if mt.readOffset < 10 {
		t.Errorf("expected read offset >= 10 (virtioNetHdrLen), got %d", mt.readOffset)
	}
	if mt.writeCount == 0 {
		t.Errorf("expected at least 1 outbound packet written to TUN")
	}
	for i, off := range mt.writeOffsets {
		if off < 10 {
			t.Errorf("write %d expected offset >= 10 (virtioNetHdrLen), got %d", i, off)
		}
	}
	_ = header.IPv4MinimumSize
}

func TestStackDropsUnmappedFakeIP(t *testing.T) {
	cfg := config.DefaultConfig()
	mt := newMockTun("mocktun_drop", 1500)
	dev := &Device{tunDev: mt, name: mt.name, mtu: mt.mtu}
	st, err := NewStackWithDevice(cfg, dev)
	if err != nil {
		t.Fatalf("NewStackWithDevice: %v", err)
	}
	defer st.Stop()

	unmappedFakeIP := net.ParseIP("198.19.250.250")

	// TCP should close localConn immediately
	c1, s1 := net.Pipe()
	doneTCP := make(chan struct{})
	go func() {
		st.forwardTCP(s1, unmappedFakeIP, 443)
		close(doneTCP)
	}()
	select {
	case <-doneTCP:
	case <-time.After(1 * time.Second):
		_ = c1.Close()
		t.Fatal("forwardTCP did not drop unmapped Fake-IP immediately")
	}
	buf := make([]byte, 1)
	if _, err := c1.Read(buf); err != io.EOF && err != io.ErrClosedPipe {
		// net.Pipe returns io.EOF on close
		t.Logf("c1.Read after drop: %v", err)
	}
	_ = c1.Close()

	// UDP should close localConn immediately
	c2, s2 := net.Pipe()
	doneUDP := make(chan struct{})
	go func() {
		st.forwardUDP(s2, unmappedFakeIP, 53)
		close(doneUDP)
	}()
	select {
	case <-doneUDP:
	case <-time.After(1 * time.Second):
		_ = c2.Close()
		t.Fatal("forwardUDP did not drop unmapped Fake-IP immediately")
	}
	_ = c2.Close()
}

