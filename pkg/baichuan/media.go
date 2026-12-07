package baichuan

import (
	"bytes"
	"encoding/binary"
	"fmt"
	"time"
)

const (
	bcmediaInfoV1      = 0x31303031
	bcmediaInfoV2      = 0x32303031
	bcmediaIFrameMin   = 0x63643030
	bcmediaIFrameMax   = 0x63643039
	bcmediaPFrameMin   = 0x63643130
	bcmediaPFrameMax   = 0x63643139
	bcmediaAAC         = 0x62773530
	bcmediaADPCM       = 0x62773130
	bcmediaADPCMHeader = 0x0100
	bcmediaPadSize     = 8

	// Sanity limits for length fields that come straight off the wire. They are
	// far above anything a camera sends (a 4K keyframe is about 1 MB) and only
	// exist so a corrupt header cannot make the parser buffer the whole stream.
	maxVideoPayload   = 32 << 20
	maxVideoExtHeader = 1 << 20
	maxInfoHeader     = 1 << 16

	// packedAfter is how many packets have to begin in the middle of a
	// message before a camera counts as one that packs packets; a camera
	// that does not may still put two in a message now and then.
	packedAfter = 3
	// searchAfter is how much a lost parser drops before it searches inside
	// messages even on a camera not known to pack. One that starts packets
	// with a message has begun a new one long before that.
	searchAfter = 4 << 20
)

// MediaParser incrementally parses the bcmedia byte stream carried by msg_id=3.
//
// A media packet may span several Baichuan messages. Cameras either pad every
// packet to 8 bytes and pack them back to back, or start every packet in a
// new message and leave filler after it, so the parser accepts both.
type MediaParser struct {
	buf []byte
	// after is set while the parser sits right behind a packet it returned,
	// where padding or filler may follow; pad is the padding that would align
	// that packet to 8 bytes.
	after bool
	pad   int
	// lost is set after undecodable bytes: everything is dropped until a
	// message begins with a packet or, for a camera that packs packets,
	// holds the start of a video frame.
	lost bool
	// skipped counts the bytes dropped since the parser got lost.
	skipped int
	// aligned is set while buf begins where a message began. A packet found
	// anywhere else shows that this camera packs packets back to back.
	aligned   bool
	midStarts int
}

// Append adds bytes to the parser and returns every complete media packet found.
func (p *MediaParser) Append(data []byte) ([]MediaPacket, error) {
	return p.AppendMessage(data, false)
}

// AppendMessage adds the payload of one Baichuan message. startsPacket must be
// true when the message extension declared binaryData, which is how a camera
// marks the first message of a media packet.
//
// A returned error is not fatal: it reports bytes that had to be dropped, and
// the parser has already moved on to wait for the next packet start.
func (p *MediaParser) AppendMessage(data []byte, startsPacket bool) ([]MediaPacket, error) {
	var dropErr error

	beginsPacket := isMediaMagic(data)
	switch {
	case !beginsPacket || len(p.buf) == 0:
	case startsPacket:
		// A new packet starts here, so whatever is still buffered is either
		// trailing filler or a packet that lost one of its messages.
		if isMediaMagic(p.buf) {
			dropErr = fmt.Errorf("incomplete bcmedia packet dropped (%d bytes)", len(p.buf))
		}
		p.reset()
	case p.after:
		// A few bytes behind the last packet that were neither padding nor
		// the start of a packet: filler too short to tell until now.
		p.reset()
	}

	var trimmed bool
	if p.lost {
		if !beginsPacket {
			// Cameras that pack packets back to back start them anywhere
			// in a message, so look for the next video frame inside. Not
			// for the others: the filler they leave behind a packet is
			// old buffer content, which may hold the header of an old
			// frame.
			if p.midStarts < packedAfter && p.skipped < searchAfter {
				p.skipped += len(data)
				return nil, nil
			}
			start := findVideoFrame(data)
			if start < 0 {
				return nil, nil
			}
			data, trimmed = data[start:], start > 0
		}
		p.reset()
	}

	if len(p.buf) == 0 {
		p.aligned = !trimmed
	}
	p.buf = append(p.buf, data...)

	var out []MediaPacket
	for {
		held := len(p.buf)
		if p.skipPadding() {
			return out, dropErr // need more bytes to tell padding from a packet
		}
		if len(p.buf) != held {
			p.aligned = false
		}

		packet, consumed, pad, ok, err := parseMediaPacket(p.buf)
		if err != nil {
			// Bytes behind a complete packet that are neither padding nor a
			// new packet are the filler some cameras leave up to the end of
			// the message. Anywhere else they are a real problem.
			filler := p.after
			p.reset()
			p.lost = true
			if filler {
				return out, dropErr
			}
			return out, err
		}
		if !ok {
			return out, dropErr
		}

		if !p.aligned && p.midStarts < packedAfter {
			p.midStarts++
		}
		p.buf = p.buf[consumed:]
		p.aligned = false
		p.after, p.pad = true, pad
		if len(p.buf) == 0 {
			p.buf = nil // let the backing array of a finished frame go
		}
		out = append(out, packet)
	}
}

// Gap tells the parser that messages were lost before the next one. It drops
// what it holds and waits for the next packet start, instead of completing a
// packet with the bytes of another.
func (p *MediaParser) Gap() {
	p.reset()
	p.lost = true
}

func (p *MediaParser) reset() {
	p.buf = nil
	p.after, p.pad = false, 0
	p.lost = false
	p.skipped = 0
}

// skipPadding steps over the padding between two packed packets: either the
// amount that aligns the previous packet to 8 bytes, or up to 7 zero bytes.
// It reports true when more bytes are needed to decide.
func (p *MediaParser) skipPadding() (needMore bool) {
	if !p.after {
		return false
	}
	if len(p.buf) == 0 {
		return true
	}
	if isMediaMagic(p.buf) {
		p.after = false
		return false
	}
	if p.pad > 0 && isMediaMagic(p.buf[min(p.pad, len(p.buf)):]) {
		p.buf = p.buf[p.pad:]
		p.after = false
		return false
	}
	for n := 1; n < bcmediaPadSize && n <= len(p.buf) && p.buf[n-1] == 0; n++ {
		if isMediaMagic(p.buf[n:]) {
			p.buf = p.buf[n:]
			p.after = false
			return false
		}
	}
	// Still undecided while a packet could begin within the next 7 bytes.
	// Past that these bytes are filler, which the caller drops.
	return len(p.buf) < bcmediaPadSize-1+4
}

// findVideoFrame returns where the header of a video frame begins in data, or
// -1. Magic and codec name together are eight fixed bytes, enough not to be
// found in the middle of a picture by accident. Filler is another matter, see
// AppendMessage.
func findVideoFrame(data []byte) int {
	for from := 0; ; {
		i := bytes.Index(data[from:], []byte("dcH26"))
		if i < 0 {
			return -1
		}
		i += from
		if i >= 2 && i+5 < len(data) && (data[i+5] == '4' || data[i+5] == '5') {
			magic := binary.LittleEndian.Uint32(data[i-2:])
			if (magic >= bcmediaIFrameMin && magic <= bcmediaIFrameMax) || (magic >= bcmediaPFrameMin && magic <= bcmediaPFrameMax) {
				return i - 2
			}
		}
		from = i + 1
	}
}

// audioMagic strips the channel digit, so "05wb" and "15wb" compare equal.
func audioMagic(magic uint32) uint32 {
	if b := byte(magic); b >= '0' && b <= '9' {
		return magic&^0xFF | '0'
	}
	return magic
}

func isMediaMagic(buf []byte) bool {
	if len(buf) < 4 {
		return false
	}
	magic := binary.LittleEndian.Uint32(buf)
	switch {
	case magic == bcmediaInfoV1, magic == bcmediaInfoV2:
		return true
	case magic >= bcmediaIFrameMin && magic <= bcmediaIFrameMax:
		return true
	case magic >= bcmediaPFrameMin && magic <= bcmediaPFrameMax:
		return true
	}
	switch audioMagic(magic) {
	case bcmediaAAC, bcmediaADPCM:
		return true
	}
	return false
}

// parseMediaPacket returns the packet at the start of buf, the bytes it
// occupies and the padding that aligns it to 8 bytes when packets are packed.
func parseMediaPacket(buf []byte) (MediaPacket, int, int, bool, error) {
	if len(buf) < 4 {
		return MediaPacket{}, 0, 0, false, nil
	}

	magic := binary.LittleEndian.Uint32(buf[0:4])
	switch {
	case magic == bcmediaInfoV1 || magic == bcmediaInfoV2:
		if len(buf) < 8 {
			return MediaPacket{}, 0, 0, false, nil
		}
		headerSize := int(binary.LittleEndian.Uint32(buf[4:8]))
		if headerSize < 18 || headerSize > maxInfoHeader {
			return MediaPacket{}, 0, 0, false, fmt.Errorf("unexpected bcmedia info header size %d", headerSize)
		}
		if len(buf) < headerSize {
			return MediaPacket{}, 0, 0, false, nil
		}

		packet := MediaPacket{
			Kind:   MediaPacketInfoV1,
			Width:  binary.LittleEndian.Uint32(buf[8:12]),
			Height: binary.LittleEndian.Uint32(buf[12:16]),
			FPS:    buf[17],
		}
		if magic == bcmediaInfoV2 {
			packet.Kind = MediaPacketInfoV2
		}
		return packet, headerSize, 0, true, nil

	case magic >= bcmediaIFrameMin && magic <= bcmediaIFrameMax:
		return parseVideoFrame(buf, true)

	case magic >= bcmediaPFrameMin && magic <= bcmediaPFrameMax:
		return parseVideoFrame(buf, false)
	}

	switch audioMagic(magic) {
	case bcmediaAAC:
		if len(buf) < 8 {
			return MediaPacket{}, 0, 0, false, nil
		}
		payloadSize := int(binary.LittleEndian.Uint16(buf[4:6]))
		total := 8 + payloadSize
		if len(buf) < total {
			return MediaPacket{}, 0, 0, false, nil
		}

		packet := MediaPacket{
			Kind: MediaPacketAAC,
			Data: append([]byte(nil), buf[8:total]...),
		}
		return packet, total, padLen(payloadSize), true, nil

	case bcmediaADPCM:
		if len(buf) < 12 {
			return MediaPacket{}, 0, 0, false, nil
		}
		payloadSize := int(binary.LittleEndian.Uint16(buf[4:6]))
		if payloadSize < 4 {
			return MediaPacket{}, 0, 0, false, fmt.Errorf("adpcm payload too short: %d", payloadSize)
		}
		if binary.LittleEndian.Uint16(buf[8:10]) != bcmediaADPCMHeader {
			return MediaPacket{}, 0, 0, false, fmt.Errorf("unexpected adpcm marker %#x", binary.LittleEndian.Uint16(buf[8:10]))
		}
		total := 8 + payloadSize
		if len(buf) < total {
			return MediaPacket{}, 0, 0, false, nil
		}

		packet := MediaPacket{
			Kind: MediaPacketADPCM,
			Data: append([]byte(nil), buf[12:total]...),
		}
		return packet, total, padLen(payloadSize), true, nil
	}

	return MediaPacket{}, 0, 0, false, fmt.Errorf("unknown bcmedia magic %#x", magic)
}

func parseVideoFrame(buf []byte, iframe bool) (MediaPacket, int, int, bool, error) {
	if len(buf) < 24 {
		return MediaPacket{}, 0, 0, false, nil
	}

	codec := string(buf[4:8])
	if codec != "H264" && codec != "H265" {
		return MediaPacket{}, 0, 0, false, fmt.Errorf("unsupported video codec %q", codec)
	}

	// uint64 so a hostile size cannot wrap int on 32-bit platforms
	payloadSize := uint64(binary.LittleEndian.Uint32(buf[8:12]))
	// counted from the end of the 24 byte header: the keyframe's time fields
	// and, on some cameras, a block of metadata before the first NAL
	additionalHeaderSize := uint64(binary.LittleEndian.Uint32(buf[12:16]))
	microseconds := binary.LittleEndian.Uint32(buf[16:20])

	if payloadSize > maxVideoPayload || additionalHeaderSize > maxVideoExtHeader {
		return MediaPacket{}, 0, 0, false, fmt.Errorf(
			"implausible video frame sizes: payload=%d header=%d", payloadSize, additionalHeaderSize,
		)
	}

	pos := 24 + int(additionalHeaderSize)
	total := pos + int(payloadSize)
	if len(buf) < total {
		return MediaPacket{}, 0, 0, false, nil
	}

	var unixTime *time.Time
	if iframe && additionalHeaderSize >= 4 {
		ts := int64(binary.LittleEndian.Uint32(buf[24:28]))
		t := time.Unix(ts, 0).UTC()
		unixTime = &t
	}

	packet := MediaPacket{
		Kind:               MediaPacketPFrame,
		Codec:              codec,
		Data:               append([]byte(nil), buf[pos:total]...),
		TimestampMicrosecs: microseconds,
		HasTimestamp:       true,
		UnixTime:           unixTime,
	}
	if iframe {
		packet.Kind = MediaPacketIFrame
	}

	return packet, total, padLen(int(payloadSize)), true, nil
}

func padLen(size int) int {
	if size%bcmediaPadSize == 0 {
		return 0
	}
	return bcmediaPadSize - (size % bcmediaPadSize)
}
