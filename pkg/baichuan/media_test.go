package baichuan

import (
	"bytes"
	"encoding/binary"
	"testing"
	"time"
)

func TestMediaParserIFrame(t *testing.T) {
	t.Parallel()

	raw := new(bytes.Buffer)
	writeU32 := func(v uint32) {
		if err := binary.Write(raw, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write(): %v", err)
		}
	}

	writeU32(bcmediaIFrameMin)
	raw.WriteString("H264")
	writeU32(3)
	writeU32(4)
	writeU32(123)
	writeU32(0)
	writeU32(1700000000)
	raw.Write([]byte{0x01, 0x02, 0x03})
	raw.Write(make([]byte, 5))

	var parser MediaParser

	if packets, err := parser.Append(raw.Bytes()[:10]); err != nil || len(packets) != 0 {
		t.Fatalf("partial append = (%d packets, %v), want (0, nil)", len(packets), err)
	}

	packets, err := parser.Append(raw.Bytes()[10:])
	if err != nil {
		t.Fatalf("Append() error = %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("Append() packets = %d, want 1", len(packets))
	}

	packet := packets[0]
	if packet.Kind != MediaPacketIFrame {
		t.Fatalf("packet.Kind = %v, want %v", packet.Kind, MediaPacketIFrame)
	}
	if packet.Codec != "H264" {
		t.Fatalf("packet.Codec = %q, want %q", packet.Codec, "H264")
	}
	if packet.TimestampMicrosecs != 123 {
		t.Fatalf("packet.TimestampMicrosecs = %d, want 123", packet.TimestampMicrosecs)
	}
	if !packet.HasTimestamp {
		t.Fatalf("packet.HasTimestamp = false, want true")
	}
	if !bytes.Equal(packet.Data, []byte{0x01, 0x02, 0x03}) {
		t.Fatalf("packet.Data = %v, want %v", packet.Data, []byte{0x01, 0x02, 0x03})
	}
	if packet.UnixTime == nil {
		t.Fatalf("packet.UnixTime is nil")
	}
	if got, want := packet.UnixTime.UTC(), time.Unix(1700000000, 0).UTC(); !got.Equal(want) {
		t.Fatalf("packet.UnixTime = %v, want %v", got, want)
	}
}

func TestMediaParserAACVariants(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name  string
		magic uint32
	}{
		{name: "bw50", magic: bcmediaAAC},
		{name: "bw51", magic: bcmediaAAC + 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			payload := []byte{0xff, 0xf9, 0x60, 0x40, 0x01}
			raw := new(bytes.Buffer)
			writeU32 := func(v uint32) {
				if err := binary.Write(raw, binary.LittleEndian, v); err != nil {
					t.Fatalf("binary.Write(): %v", err)
				}
			}
			writeU16 := func(v uint16) {
				if err := binary.Write(raw, binary.LittleEndian, v); err != nil {
					t.Fatalf("binary.Write(): %v", err)
				}
			}

			writeU32(tc.magic)
			writeU16(uint16(len(payload)))
			writeU16(uint16(len(payload)))
			raw.Write(payload)
			raw.Write(make([]byte, padLen(len(payload))))

			var parser MediaParser
			packets, err := parser.Append(raw.Bytes())
			if err != nil {
				t.Fatalf("Append() error = %v", err)
			}
			if len(packets) != 1 {
				t.Fatalf("Append() packets = %d, want 1", len(packets))
			}
			if packets[0].Kind != MediaPacketAAC {
				t.Fatalf("packet.Kind = %v, want %v", packets[0].Kind, MediaPacketAAC)
			}
			if packets[0].HasTimestamp {
				t.Fatalf("packet.HasTimestamp = true, want false")
			}
			if !bytes.Equal(packets[0].Data, payload) {
				t.Fatalf("packet.Data = %v, want %v", packets[0].Data, payload)
			}
		})
	}
}

func TestMediaParserADPCMNoTimestamp(t *testing.T) {
	t.Parallel()

	payload := []byte{0x01, 0x02, 0x03, 0x04}
	payloadSize := 4 + len(payload)
	raw := new(bytes.Buffer)
	writeU32 := func(v uint32) {
		if err := binary.Write(raw, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write(): %v", err)
		}
	}
	writeU16 := func(v uint16) {
		if err := binary.Write(raw, binary.LittleEndian, v); err != nil {
			t.Fatalf("binary.Write(): %v", err)
		}
	}

	writeU32(bcmediaADPCM)
	writeU16(uint16(payloadSize))
	writeU16(uint16(payloadSize))
	writeU16(bcmediaADPCMHeader)
	writeU16(2)
	raw.Write(payload)

	var parser MediaParser
	packets, err := parser.Append(raw.Bytes())
	if err != nil {
		t.Fatalf("Append() error = %v", err)
	}
	if len(packets) != 1 {
		t.Fatalf("Append() packets = %d, want 1", len(packets))
	}
	if packets[0].Kind != MediaPacketADPCM {
		t.Fatalf("packet.Kind = %v, want %v", packets[0].Kind, MediaPacketADPCM)
	}
	if packets[0].HasTimestamp {
		t.Fatalf("packet.HasTimestamp = true, want false")
	}
	if !bytes.Equal(packets[0].Data, payload) {
		t.Fatalf("packet.Data = %v, want %v", packets[0].Data, payload)
	}
}

func testVideoPacket(iframe bool, extra []byte, nal []byte) []byte {
	magic := uint32(bcmediaPFrameMin)
	if iframe {
		magic = bcmediaIFrameMin
	}
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:], magic)
	copy(b[4:], "H264")
	binary.LittleEndian.PutUint32(b[8:], uint32(len(nal)))
	binary.LittleEndian.PutUint32(b[12:], uint32(len(extra)))
	binary.LittleEndian.PutUint32(b[16:], 1234)
	b = append(b, extra...)
	return append(b, nal...)
}

func testAudioPacket(magic uint32, data []byte) []byte {
	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:], magic)
	binary.LittleEndian.PutUint16(b[4:], uint16(len(data)))
	binary.LittleEndian.PutUint16(b[6:], uint16(len(data)))
	return append(b, data...)
}

func padTo8(b []byte, fill byte) []byte {
	for len(b)%8 != 0 {
		b = append(b, fill)
	}
	return b
}

// Length fields come off the wire. None of them may crash or stall the parser.
func TestMediaParserRejectsBadLengths(t *testing.T) {
	shortADPCM := testAudioPacket(bcmediaADPCM, []byte{0x00, 0x01})
	shortADPCM = append(shortADPCM, make([]byte, 8)...)

	hugeVideo := testVideoPacket(false, nil, nil)
	binary.LittleEndian.PutUint32(hugeVideo[8:], 0xFFFFFFF0)

	hugeHeader := testVideoPacket(true, nil, nil)
	binary.LittleEndian.PutUint32(hugeHeader[12:], 0xFFFFFFF0)

	for name, raw := range map[string][]byte{
		"adpcm shorter than its own header": shortADPCM,
		"video payload of 4 GB":             hugeVideo,
		"video header of 4 GB":              hugeHeader,
	} {
		var parser MediaParser
		packets, err := parser.Append(raw)
		if err == nil || len(packets) != 0 {
			t.Errorf("%s: Append() = (%d packets, %v), want an error", name, len(packets), err)
		}
		if len(parser.buf) != 0 {
			t.Errorf("%s: parser kept %d bytes", name, len(parser.buf))
		}
	}
}

// Older firmware packs packets back to back, each padded to 8 bytes.
func TestMediaParserPackedPackets(t *testing.T) {
	nal := []byte{0, 0, 0, 1, 0x41, 1, 2} // 7 bytes, so padding is needed
	var raw []byte
	raw = append(raw, padTo8(testVideoPacket(false, nil, nal), 0)...)
	raw = append(raw, padTo8(testAudioPacket(bcmediaAAC, []byte{1, 2, 3}), 0xEE)...) // padding need not be zero
	raw = append(raw, padTo8(testVideoPacket(false, nil, nal), 0)...)

	// fed in pieces, to cross every boundary
	for _, step := range []int{1, 5, 13, len(raw)} {
		var parser MediaParser
		var kinds []MediaPacketKind
		for pos := 0; pos < len(raw); pos += step {
			packets, err := parser.Append(raw[pos:min(pos+step, len(raw))])
			if err != nil {
				t.Fatalf("step %d: Append() error = %v", step, err)
			}
			for _, packet := range packets {
				kinds = append(kinds, packet.Kind)
			}
		}
		want := []MediaPacketKind{MediaPacketPFrame, MediaPacketAAC, MediaPacketPFrame}
		if len(kinds) != len(want) || kinds[0] != want[0] || kinds[1] != want[1] || kinds[2] != want[2] {
			t.Fatalf("step %d: packets = %v, want %v", step, kinds, want)
		}
	}
}

// Newer cameras start every packet in its own message and leave filler behind
// it. The filler is not an error and must not cost the next packet.
func TestMediaParserFillerAfterPacket(t *testing.T) {
	nal := []byte{0, 0, 0, 1, 0x41, 1, 2}
	filler := []byte{0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD, 0xBE, 0xEF, 0xDE, 0xAD}

	var parser MediaParser
	for i := 0; i < 4; i++ {
		// 0, 4, 8 and 12 bytes: none, too little to judge, and plainly filler
		message := append(testVideoPacket(false, nil, nal), filler[:i*4]...)
		packets, err := parser.AppendMessage(message, true)
		if err != nil {
			t.Fatalf("message %d: AppendMessage() error = %v", i, err)
		}
		if len(packets) != 1 {
			t.Fatalf("message %d: packets = %d, want 1", i, len(packets))
		}
	}
}

// A packet that lost one of its messages must be dropped, not completed with
// the bytes of the packet that follows it.
func TestMediaParserDropsIncompletePacket(t *testing.T) {
	keyframe := testVideoPacket(true, make([]byte, 8), bytes.Repeat([]byte{0x65}, 300))
	next := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 9, 9, 9})

	var parser MediaParser
	if packets, err := parser.AppendMessage(keyframe[:100], true); err != nil || len(packets) != 0 {
		t.Fatalf("first message = (%d packets, %v), want (0, nil)", len(packets), err)
	}
	// the continuation never arrives; the next packet starts

	packets, err := parser.AppendMessage(next, true)
	if err == nil {
		t.Fatal("the lost packet was not reported")
	}
	if len(packets) != 1 || packets[0].Kind != MediaPacketPFrame || !bytes.Equal(packets[0].Data, next[24:]) {
		t.Fatalf("packets after the loss = %+v, want the intact P frame", packets)
	}
}

// After bytes that are no packet, parsing resumes at the next message that
// begins with one, and nothing in between is mistaken for data.
func TestMediaParserResumesAtNextPacket(t *testing.T) {
	good := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 1, 2, 3})

	var parser MediaParser
	if _, err := parser.AppendMessage([]byte("this is not a media packet"), false); err == nil {
		t.Fatal("garbage at the start of the stream was not reported")
	}
	if packets, err := parser.AppendMessage([]byte("neither is this"), false); err != nil || len(packets) != 0 {
		t.Fatalf("while waiting for a packet = (%d packets, %v), want (0, nil)", len(packets), err)
	}
	packets, err := parser.AppendMessage(good, false)
	if err != nil || len(packets) != 1 {
		t.Fatalf("next packet = (%d packets, %v), want (1, nil)", len(packets), err)
	}
}

// The first digit of a magic is the channel: a second lens sends "11wb".
func TestMediaParserChannelDigitAndInfoLength(t *testing.T) {
	adpcm := testAudioPacket(bcmediaADPCM+1, []byte{0x00, 0x01, 0x02, 0x00, 1, 2, 3, 4, 5, 6, 7, 8})

	info := make([]byte, 40) // longer than the 32 bytes of the usual header
	binary.LittleEndian.PutUint32(info[0:], bcmediaInfoV1)
	binary.LittleEndian.PutUint32(info[4:], 40)
	binary.LittleEndian.PutUint32(info[8:], 1920)
	binary.LittleEndian.PutUint32(info[12:], 1080)
	info[17] = 25

	var parser MediaParser
	packets, err := parser.Append(append(info, adpcm...))
	if err != nil || len(packets) != 2 {
		t.Fatalf("Append() = (%d packets, %v), want (2, nil)", len(packets), err)
	}
	if packets[0].Width != 1920 || packets[0].Height != 1080 || packets[0].FPS != 25 {
		t.Fatalf("info = %+v", packets[0])
	}
	if packets[1].Kind != MediaPacketADPCM || len(packets[1].Data) != 8 {
		t.Fatalf("adpcm = %+v", packets[1])
	}
}

// A few bytes of filler are too short to tell from padding. The next packet
// must survive them even when its message is not flagged as a packet start.
func TestMediaParserShortFillerBeforeUnflaggedPacket(t *testing.T) {
	nal := []byte{0, 0, 0, 1, 0x41, 1, 2, 3}
	first := append(testVideoPacket(false, nil, nal), 0xDE, 0xAD, 0xBE, 0xEF, 0xDE)

	var parser MediaParser
	if packets, err := parser.AppendMessage(first, false); err != nil || len(packets) != 1 {
		t.Fatalf("first message = (%d packets, %v), want (1, nil)", len(packets), err)
	}
	packets, err := parser.AppendMessage(testVideoPacket(false, nil, nal), false)
	if err != nil || len(packets) != 1 {
		t.Fatalf("packet after short filler = (%d packets, %v), want (1, nil)", len(packets), err)
	}
}

// When messages were lost, the rest of a packet whose start is missing must
// not complete the packet that was being read before the loss.
func TestMediaParserGap(t *testing.T) {
	keyframe := testVideoPacket(true, make([]byte, 8), bytes.Repeat([]byte{0x65}, 300))
	// long enough that its tail would complete the keyframe
	lostStart := testVideoPacket(false, nil, bytes.Repeat([]byte{0x41}, 400))
	next := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 9, 9, 9})

	var parser MediaParser
	if packets, err := parser.AppendMessage(keyframe[:100], true); err != nil || len(packets) != 0 {
		t.Fatalf("first message = (%d packets, %v), want (0, nil)", len(packets), err)
	}

	// the rest of the keyframe and the start of the next packet are lost
	parser.Gap()
	if packets, err := parser.AppendMessage(lostStart[100:], false); err != nil || len(packets) != 0 {
		t.Fatalf("continuation after a gap = (%d packets, %v), want (0, nil)", len(packets), err)
	}

	packets, err := parser.AppendMessage(next, true)
	if err != nil || len(packets) != 1 || !bytes.Equal(packets[0].Data, next[24:]) {
		t.Fatalf("packet after the gap = (%+v, %v), want the intact P frame", packets, err)
	}
}

// Cameras that pack packets back to back begin them anywhere in a message.
// After a loss the stream has to come back at the next video frame, wherever
// in a message it starts.
func TestMediaParserResyncsInsideMessage(t *testing.T) {
	frame := func(n byte) []byte {
		return padTo8(testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, n, n, n, n}), 0)
	}
	var stream []byte
	for n := byte(1); n <= 6; n++ {
		stream = append(stream, frame(n)...)
	}
	size := len(frame(1))

	// several packets in one message show the parser how this camera works
	var parser MediaParser
	var packed []byte
	for i := 0; i <= packedAfter; i++ {
		packed = append(packed, frame(9)...)
	}
	if packets, err := parser.AppendMessage(packed, false); err != nil || len(packets) != packedAfter+1 {
		t.Fatalf("packed message = (%d packets, %v), want (%d, nil)", len(packets), err, packedAfter+1)
	}
	parser.Gap()

	// the first message starts in the middle of frame 1
	var got []byte
	for _, message := range [][]byte{stream[10 : 2*size+7], stream[2*size+7 : 4*size+3], stream[4*size+3:]} {
		packets, err := parser.AppendMessage(message, false)
		if err != nil {
			t.Fatalf("AppendMessage() error = %v", err)
		}
		for _, packet := range packets {
			got = append(got, packet.Data[5])
		}
	}
	if !bytes.Equal(got, []byte{2, 3, 4, 5, 6}) {
		t.Fatalf("frames after the loss = %v, want 2 to 6", got)
	}
}

// Cameras that start every packet in its own message leave old buffer content
// behind it, which can hold the header of an old frame. After a loss the
// parser must not take that for the stream.
func TestMediaParserIgnoresFrameHeaderInFiller(t *testing.T) {
	stale := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 0xEE, 0xEE, 0xEE})
	filler := append(bytes.Repeat([]byte{0xAA}, 16), stale...)
	big := testVideoPacket(true, make([]byte, 8), bytes.Repeat([]byte{0x65}, 300))
	next := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 1, 2, 3})

	// more packets than it takes to judge a camera, each in its own message
	var parser MediaParser
	for i := 0; i < 2*packedAfter; i++ {
		if packets, err := parser.AppendMessage(append(append([]byte(nil), next...), filler...), true); err != nil || len(packets) != 1 {
			t.Fatalf("packet with filler = (%d packets, %v), want (1, nil)", len(packets), err)
		}
	}

	// the start of the big frame is lost; its last message ends in filler
	parser.Gap()
	tail := append(append([]byte(nil), big[200:]...), filler...)
	if packets, err := parser.AppendMessage(tail, false); err != nil || len(packets) != 0 {
		t.Fatalf("message with a frame header in its filler = (%d packets, %v), want (0, nil)", len(packets), err)
	}

	packets, err := parser.AppendMessage(next, true)
	if err != nil || len(packets) != 1 || !bytes.Equal(packets[0].Data, next[24:]) {
		t.Fatalf("packet after the loss = (%+v, %v), want the intact P frame", packets, err)
	}
}

// A camera that packs packets may lose a message before the parser has seen
// how it works. The stream must still come back, a little later.
func TestMediaParserResyncsOnUnknownCameraEventually(t *testing.T) {
	frame := padTo8(testVideoPacket(false, nil, bytes.Repeat([]byte{0x41}, 1000)), 0)

	var parser MediaParser
	parser.Gap()

	// every message starts in the middle of a frame
	message := append(append([]byte(nil), frame[500:]...), frame[:500]...)
	var fed, got int
	for fed = 0; fed < 2*searchAfter && got == 0; fed += len(message) {
		packets, err := parser.AppendMessage(message, false)
		if err != nil {
			t.Fatalf("AppendMessage() error = %v", err)
		}
		got += len(packets)
	}
	if got == 0 {
		t.Fatalf("no packet after %d bytes", fed)
	}
	if fed < searchAfter {
		t.Fatalf("searched inside messages after only %d bytes", fed)
	}
}

// One message with two packets does not make a camera one that packs them.
func TestMediaParserSinglePackedMessageIsNotEnough(t *testing.T) {
	small := padTo8(testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 1, 2, 3}), 0)
	stale := testVideoPacket(false, nil, []byte{0, 0, 0, 1, 0x41, 0xEE, 0xEE, 0xEE})

	var parser MediaParser
	if packets, err := parser.AppendMessage(append(append([]byte(nil), small...), small...), true); err != nil || len(packets) != 2 {
		t.Fatalf("two packets in a message = (%d packets, %v), want (2, nil)", len(packets), err)
	}

	parser.Gap()
	tail := append(bytes.Repeat([]byte{0xAA}, 64), stale...)
	if packets, err := parser.AppendMessage(tail, false); err != nil || len(packets) != 0 {
		t.Fatalf("message with a frame header in its filler = (%d packets, %v), want (0, nil)", len(packets), err)
	}
}

// What was dropped after one loss does not count towards the next.
func TestMediaParserCountsDroppedBytesPerLoss(t *testing.T) {
	frame := padTo8(testVideoPacket(false, nil, bytes.Repeat([]byte{0x41}, 1000)), 0)
	inside := append(append([]byte(nil), frame[500:]...), frame[:500]...)

	var parser MediaParser
	for loss := 0; loss < 3; loss++ {
		parser.Gap()
		// well over half of what it takes to start searching
		for fed := 0; fed < searchAfter*3/4; fed += len(inside) {
			if packets, _ := parser.AppendMessage(inside, false); len(packets) != 0 {
				t.Fatalf("loss %d: searched inside messages after %d bytes", loss, fed)
			}
		}
		// a message that begins with a packet ends the loss
		if packets, err := parser.AppendMessage(frame, false); err != nil || len(packets) != 1 {
			t.Fatalf("loss %d: packet at a message start = (%d packets, %v), want (1, nil)", loss, len(packets), err)
		}
	}
}
