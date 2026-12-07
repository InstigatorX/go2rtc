package baichuan

import (
	"bytes"
	"encoding/binary"
	"net"
	"reflect"
	"sync/atomic"
	"testing"
	"time"
)

func TestContiguousPayloads(t *testing.T) {
	store := make(map[uint32][]byte)
	var consumedID uint32
	var hasConsumed bool

	// Packet 1 overtakes packet 0: nothing may be delivered yet.
	store[1] = []byte("pkt1")
	chunks := contiguousPayloads(store, &consumedID, &hasConsumed)
	if len(chunks) != 0 || hasConsumed {
		t.Fatalf("delivered %v before packet 0 arrived", chunks)
	}

	store[0] = []byte("pkt0")
	chunks = contiguousPayloads(store, &consumedID, &hasConsumed)
	if len(chunks) != 2 || !bytes.Equal(chunks[0], []byte("pkt0")) || !bytes.Equal(chunks[1], []byte("pkt1")) {
		t.Fatalf("unexpected chunks: %q", chunks)
	}
	if consumedID != 1 || !hasConsumed {
		t.Fatalf("expected consumedID 1, got %d (hasConsumed: %v)", consumedID, hasConsumed)
	}

	// Out of order: 3 and 4 arrive before 2
	store[3] = []byte("pkt3")
	store[4] = []byte("pkt4")
	chunks = contiguousPayloads(store, &consumedID, &hasConsumed)
	if len(chunks) != 0 {
		t.Fatalf("expected 0 chunks while waiting for pkt2, got %d", len(chunks))
	}

	store[2] = []byte("pkt2")
	chunks = contiguousPayloads(store, &consumedID, &hasConsumed)
	if len(chunks) != 3 {
		t.Fatalf("expected 3 chunks, got %d", len(chunks))
	}
	if consumedID != 4 {
		t.Fatalf("expected consumedID 4, got %d", consumedID)
	}
	if len(store) != 0 {
		t.Fatalf("expected store to be empty, got %d items", len(store))
	}
}

func TestAckWindow(t *testing.T) {
	store := make(map[uint32][]byte)

	// Nothing received yet: the ack says so instead of naming packet 0.
	start, payload := ackWindow(store, 0, false)
	if start != udpAckNone || len(payload) != 0 {
		t.Fatalf("expected (none, nil), got (%#x, %v)", start, payload)
	}

	// Packet 1 is held while packet 0 is still missing.
	store[1] = []byte("pkt1")
	start, payload = ackWindow(store, 0, false)
	if start != udpAckNone || !reflect.DeepEqual(payload, []byte{0, 1}) {
		t.Fatalf("expected (none, [0 1]), got (%#x, %v)", start, payload)
	}
	delete(store, 1)

	// Nothing missing, no future packets
	start, payload = ackWindow(store, 10, true)
	if start != 10 || len(payload) != 0 {
		t.Fatalf("expected (10, nil), got (%d, %v)", start, payload)
	}

	// Gap: have 12 and 14, missing 11 and 13
	store[12] = []byte("pkt12")
	store[14] = []byte("pkt14")
	start, payload = ackWindow(store, 10, true)
	if start != 10 {
		t.Fatalf("expected start 10, got %d", start)
	}
	if expected := []byte{0, 1, 0, 1}; !reflect.DeepEqual(payload, expected) {
		t.Fatalf("expected payload %v, got %v", expected, payload)
	}
}

func TestAckWindowIgnoresPacketsOutsideWindow(t *testing.T) {
	store := make(map[uint32][]byte)
	store[5] = []byte("stale retransmit")
	store[0x40000000] = []byte("far ahead")
	store[12] = []byte("pkt12")

	start, payload := ackWindow(store, 10, true)
	if start != 10 {
		t.Fatalf("expected start 10, got %d", start)
	}
	// Neither stray packet may size the bitmap: one far-ahead id used to
	// allocate a gigabyte here.
	if expected := []byte{0, 1}; !reflect.DeepEqual(payload, expected) {
		t.Fatalf("expected payload %v, got %v", expected, payload)
	}
	if len(store) != 1 {
		t.Fatalf("expected only packet 12 to remain, got %d packets", len(store))
	}
}

// The receive window is wider than one ack can describe. Packets past the
// bitmap are kept and simply not named yet.
func TestAckWindowCapsBitmap(t *testing.T) {
	store := map[uint32][]byte{
		12:                    []byte("near"),
		11 + udpAckBitmap:     []byte("past the bitmap"),
		11 + udpRecvWindow:    []byte("past the window"),
		10 + udpRecvWindow:    []byte("last one inside the window"),
		11 + udpAckBitmap - 1: []byte("last one inside the bitmap"),
	}

	start, payload := ackWindow(store, 10, true)
	if start != 10 || len(payload) != udpAckBitmap {
		t.Fatalf("ackWindow() = (%d, %d bytes), want (10, %d bytes)", start, len(payload), udpAckBitmap)
	}
	if payload[1] != 1 || payload[udpAckBitmap-1] != 1 || payload[0] != 0 {
		t.Fatalf("bitmap does not name the held packets: [0]=%d [1]=%d [last]=%d", payload[0], payload[1], payload[udpAckBitmap-1])
	}
	if len(store) != 4 {
		t.Fatalf("store holds %d packets, want 4 (only the one past the window removed)", len(store))
	}
}

// A length field larger than the datagram must be an error on every platform;
// with 32-bit ints it used to slice out of range.
func TestParseUDPPacketRejectsHugeLengths(t *testing.T) {
	discovery := make([]byte, 24)
	binary.LittleEndian.PutUint32(discovery[0:], udpMagicDiscovery)
	binary.LittleEndian.PutUint32(discovery[4:], 0xFFFFFFFF)

	ack := make([]byte, 32)
	binary.LittleEndian.PutUint32(ack[0:], udpMagicAck)
	binary.LittleEndian.PutUint32(ack[24:], 0xFFFFFFFF)

	data := make([]byte, 24)
	binary.LittleEndian.PutUint32(data[0:], udpMagicData)
	binary.LittleEndian.PutUint32(data[16:], 0xFFFFFFFF)

	for name, raw := range map[string][]byte{"discovery": discovery, "ack": ack, "data": data} {
		if packet, err := parseUDPPacket(raw); err == nil {
			t.Errorf("%s: parseUDPPacket() = %+v, want an error", name, packet)
		}
	}
}

// "Nothing received yet" sets the group id as well as the packet id.
func TestAckNoneLayout(t *testing.T) {
	raw, err := marshalUDPPacket(udpAckPacket{ConnectionID: 7, PacketID: udpAckNone})
	if err != nil {
		t.Fatal(err)
	}
	if group := binary.LittleEndian.Uint32(raw[12:16]); group != 0xFFFFFFFF {
		t.Fatalf("group id of an empty ack = %#x, want 0xFFFFFFFF", group)
	}

	// with or without packets held behind a gap, every other ack has group 0
	for _, pkt := range []udpAckPacket{
		{ConnectionID: 7, PacketID: 3},
		{ConnectionID: 7, PacketID: udpAckNone, Payload: []byte{0, 1}},
	} {
		raw, err = marshalUDPPacket(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if group := binary.LittleEndian.Uint32(raw[12:16]); group != 0 {
			t.Fatalf("group id of ack %+v = %#x, want 0", pkt, group)
		}
	}
}

func TestAckWindowAcrossWrap(t *testing.T) {
	store := map[uint32][]byte{1: []byte("after wrap")}

	start, payload := ackWindow(store, 0xFFFFFFFE, true)
	if start != 0xFFFFFFFE {
		t.Fatalf("expected start 0xFFFFFFFE, got %#x", start)
	}
	// missing 0xFFFFFFFF and 0, holding 1
	if expected := []byte{0, 0, 1}; !reflect.DeepEqual(payload, expected) {
		t.Fatalf("expected payload %v, got %v", expected, payload)
	}
}

func newTestSession(t *testing.T, remote *net.UDPAddr) *uidSession {
	t.Helper()

	conn, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	s := &uidSession{
		conn:        conn,
		remoteAddr:  remote,
		mtu:         int(defaultUIDMTU),
		clientID:    111,
		cameraID:    222,
		readQueue:   make(chan []byte, 128),
		writeQueue:  make(chan []byte, 128),
		closeCh:     make(chan struct{}),
		sentPackets: make(map[uint32]*udpSent),
		recvPackets: make(map[uint32][]byte),
	}
	s.wg.Add(2)
	go s.readLoop()
	go s.writeLoop()
	return s
}

// A camera that has received nothing acks with the "none" id. That must not
// be read as "everything up to 0xFFFFFFFF arrived".
func TestUIDSessionAckNoneKeepsUnackedPackets(t *testing.T) {
	camera, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer camera.Close()

	s := newTestSession(t, camera.LocalAddr().(*net.UDPAddr))
	defer s.Close()

	if _, err := s.Write([]byte("login")); err != nil {
		t.Fatal(err)
	}
	waitFor(t, "packet to be sent", func() bool { return s.unacked() == 1 })

	send := func(pkt udpAckPacket) {
		t.Helper()
		raw, err := marshalUDPPacket(pkt)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := camera.WriteToUDP(raw, s.conn.LocalAddr().(*net.UDPAddr)); err != nil {
			t.Fatal(err)
		}
	}

	send(udpAckPacket{ConnectionID: s.clientID, PacketID: udpAckNone})
	time.Sleep(100 * time.Millisecond)
	if got := s.unacked(); got != 1 {
		t.Fatalf("unacked packets after a \"none\" ack = %d, want 1", got)
	}

	send(udpAckPacket{ConnectionID: s.clientID, PacketID: 0})
	waitFor(t, "packet to be acknowledged", func() bool { return s.unacked() == 0 })
}

// The session has to resend at the pace of the official client and say
// goodbye, rather than repeat every unacknowledged packet ten times a second.
func TestUIDSessionResendHeartbeatAndDisconnect(t *testing.T) {
	camera, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	defer camera.Close()

	var data, heartbeats, disconnects atomic.Int64
	go func() {
		buf := make([]byte, udpReadBuffer)
		for {
			n, _, err := camera.ReadFromUDP(buf)
			if err != nil {
				return
			}
			packet, err := parseUDPPacket(buf[:n])
			if err != nil {
				continue
			}
			switch pkt := packet.(type) {
			case udpDataPacket:
				data.Add(1)
			case udpDiscoveryPacket:
				xmlText := string(UDPXOR(pkt.TID, pkt.Payload))
				switch {
				case bytes.Contains([]byte(xmlText), []byte("<C2D_HB>")):
					heartbeats.Add(1)
				case bytes.Contains([]byte(xmlText), []byte("<C2D_DISC>")):
					disconnects.Add(1)
				}
			}
		}
	}()

	s := newTestSession(t, camera.LocalAddr().(*net.UDPAddr))

	for i := 0; i < 10; i++ {
		if _, err := s.Write([]byte("keepalive")); err != nil {
			t.Fatal(err)
		}
	}
	time.Sleep(1200 * time.Millisecond)

	// 10 packets, never acknowledged: sent once and repeated at 500 ms and
	// 1 s. The bounds leave room for a slow machine; resending on every tick
	// would be several hundred.
	if got := data.Load(); got < 20 || got > 60 {
		t.Fatalf("data packets in 1.2s = %d, want about 30 (10 sent, repeated twice)", got)
	}
	if got := heartbeats.Load(); got < 1 || got > 4 {
		t.Fatalf("heartbeats in 1.2s = %d, want about 2", got)
	}

	_ = s.Close()
	waitFor(t, "disconnect notice", func() bool { return disconnects.Load() > 0 })
}

func (s *uidSession) unacked() int {
	s.sentMu.Lock()
	defer s.sentMu.Unlock()
	return len(s.sentPackets)
}

func waitFor(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(3 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// Only the camera's heartbeat for this session shows that it is alive. A
// camera that has restarted still answers from the same address, with packets
// that name another session or none.
func TestUIDSessionSilenceLimit(t *testing.T) {
	old := udpSilenceLimit
	udpSilenceLimit = 700 * time.Millisecond
	t.Cleanup(func() { udpSilenceLimit = old })

	for name, tc := range map[string]struct {
		envelope func(s *uidSession) udpP2PEnvelope
		alive    bool
	}{
		"heartbeat of this session": {
			envelope: func(s *uidSession) udpP2PEnvelope {
				return udpP2PEnvelope{D2CHB: &udpDisconnect{CID: s.clientID, DID: s.cameraID}}
			},
			alive: true,
		},
		"heartbeat of another session": {
			envelope: func(s *uidSession) udpP2PEnvelope {
				return udpP2PEnvelope{D2CHB: &udpDisconnect{CID: s.clientID + 1, DID: s.cameraID}}
			},
		},
		"connect reply": {
			envelope: func(s *uidSession) udpP2PEnvelope {
				return udpP2PEnvelope{D2CCR: &udpD2CCR{CID: s.clientID, DID: s.cameraID}}
			},
		},
	} {
		t.Run(name, func(t *testing.T) {
			camera, err := net.ListenUDP("udp4", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
			if err != nil {
				t.Fatal(err)
			}
			defer camera.Close()

			s := newTestSession(t, camera.LocalAddr().(*net.UDPAddr))
			defer s.Close()

			body, err := marshalUDPXML(tc.envelope(s))
			if err != nil {
				t.Fatal(err)
			}
			packet, err := marshalUDPPacket(udpDiscoveryPacket{TID: 77, Payload: UDPXOR(77, body)})
			if err != nil {
				t.Fatal(err)
			}

			closed := func() bool {
				select {
				case <-s.closeCh:
					return true
				default:
					return false
				}
			}

			// three times the limit, with a packet every 50 ms
			for i := 0; i < 42 && !closed(); i++ {
				_, _ = camera.WriteToUDP(packet, s.conn.LocalAddr().(*net.UDPAddr))
				time.Sleep(50 * time.Millisecond)
			}
			if closed() == tc.alive {
				t.Fatalf("session closed = %v, want %v", closed(), !tc.alive)
			}
		})
	}
}
