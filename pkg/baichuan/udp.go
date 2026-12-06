package baichuan

import (
	"encoding/binary"
	"encoding/xml"
	"fmt"
)

const (
	udpMagicDiscovery = 0x2A87CF3A
	udpMagicAck       = 0x2A87CF20
	udpMagicData      = 0x2A87CF10

	// udpAckNone is the packet id of an ack sent before anything arrived.
	udpAckNone = 0xFFFFFFFF
	// udpRecvWindow is how far ahead of the next expected packet a data
	// packet may be and still be kept. A lost packet takes the camera up to a
	// second to resend, and a high bitrate stream sends several hundred
	// packets in that time, all of which have to wait here.
	udpRecvWindow = 4096
	// udpAckBitmap is how many packets past the gap one ack can name, so the
	// ack fits into a single datagram. Packets held beyond it are named once
	// the gap moves on.
	udpAckBitmap = 1024
	// udpSendWindow is how many unacknowledged packets may pile up before
	// the camera is considered gone.
	udpSendWindow = 1024
)

type udpPacket interface {
	packetType() uint32
}

type udpDiscoveryPacket struct {
	TID     uint32
	Payload []byte
}

func (udpDiscoveryPacket) packetType() uint32 { return udpMagicDiscovery }

type udpAckPacket struct {
	ConnectionID int32
	PacketID     uint32
	Payload      []byte
}

func (udpAckPacket) packetType() uint32 { return udpMagicAck }

type udpDataPacket struct {
	ConnectionID int32
	PacketID     uint32
	Payload      []byte
}

func (udpDataPacket) packetType() uint32 { return udpMagicData }

type udpP2PEnvelope struct {
	XMLName xml.Name       `xml:"P2P"`
	C2DC    *udpC2DC       `xml:"C2D_C,omitempty"`
	D2CCR   *udpD2CCR      `xml:"D2C_C_R,omitempty"`
	C2DDisc *udpDisconnect `xml:"C2D_DISC,omitempty"`
	C2DHB   *udpDisconnect `xml:"C2D_HB,omitempty"`
	D2CHB   *udpDisconnect `xml:"D2C_HB,omitempty"`
	D2CDisc *udpDisconnect `xml:"D2C_DISC,omitempty"`
}

type udpC2DC struct {
	UID    string      `xml:"uid"`
	Client udpPortList `xml:"cli"`
	CID    int32       `xml:"cid"`
	MTU    uint32      `xml:"mtu"`
	Debug  int         `xml:"debug"`
	OS     string      `xml:"p"`
}

type udpPortList struct {
	Port int `xml:"port"`
}

type udpD2CCR struct {
	CID int32 `xml:"cid"`
	DID int32 `xml:"did"`
}

// udpDisconnect names a session. Heartbeats carry the same two ids.
type udpDisconnect struct {
	CID int32 `xml:"cid"`
	DID int32 `xml:"did"`
}

func marshalUDPXML(v any) ([]byte, error) {
	body, err := xml.Marshal(v)
	if err != nil {
		return nil, err
	}

	return append([]byte(xml.Header), body...), nil
}

func marshalUDPPacket(packet udpPacket) ([]byte, error) {
	switch pkt := packet.(type) {
	case udpDiscoveryPacket:
		checksum := udpCRC32(pkt.Payload)
		buf := make([]byte, 20+len(pkt.Payload))
		binary.LittleEndian.PutUint32(buf[0:4], udpMagicDiscovery)
		binary.LittleEndian.PutUint32(buf[4:8], uint32(len(pkt.Payload))) //#nosec G115
		binary.LittleEndian.PutUint32(buf[8:12], 1)
		binary.LittleEndian.PutUint32(buf[12:16], pkt.TID)
		binary.LittleEndian.PutUint32(buf[16:20], checksum)
		copy(buf[20:], pkt.Payload)
		return buf, nil

	case udpAckPacket:
		buf := make([]byte, 28+len(pkt.Payload))
		binary.LittleEndian.PutUint32(buf[0:4], udpMagicAck)
		binary.LittleEndian.PutUint32(buf[4:8], uint32(pkt.ConnectionID)) //#nosec G115
		binary.LittleEndian.PutUint32(buf[8:12], 0)
		// group id: 0, except that "nothing received yet" sets it like
		// the packet id
		if pkt.PacketID == udpAckNone && len(pkt.Payload) == 0 {
			binary.LittleEndian.PutUint32(buf[12:16], udpAckNone)
		}
		binary.LittleEndian.PutUint32(buf[16:20], pkt.PacketID)
		binary.LittleEndian.PutUint32(buf[20:24], 0)
		binary.LittleEndian.PutUint32(buf[24:28], uint32(len(pkt.Payload))) //#nosec G115
		copy(buf[28:], pkt.Payload)
		return buf, nil

	case udpDataPacket:
		buf := make([]byte, 20+len(pkt.Payload))
		binary.LittleEndian.PutUint32(buf[0:4], udpMagicData)
		binary.LittleEndian.PutUint32(buf[4:8], uint32(pkt.ConnectionID)) //#nosec G115
		binary.LittleEndian.PutUint32(buf[8:12], 0)
		binary.LittleEndian.PutUint32(buf[12:16], pkt.PacketID)
		binary.LittleEndian.PutUint32(buf[16:20], uint32(len(pkt.Payload))) //#nosec G115
		copy(buf[20:], pkt.Payload)
		return buf, nil
	default:
		return nil, fmt.Errorf("unsupported udp packet %T", packet)
	}
}

func parseUDPPacket(buf []byte) (udpPacket, error) {
	if len(buf) < 4 {
		return nil, fmt.Errorf("short udp packet")
	}

	switch binary.LittleEndian.Uint32(buf[0:4]) {
	case udpMagicDiscovery:
		if len(buf) < 20 {
			return nil, fmt.Errorf("short udp discovery packet")
		}
		payloadLen := binary.LittleEndian.Uint32(buf[4:8])
		tid := binary.LittleEndian.Uint32(buf[12:16])
		checksum := binary.LittleEndian.Uint32(buf[16:20])
		if uint64(len(buf)) < 20+uint64(payloadLen) {
			return nil, fmt.Errorf("short udp discovery payload")
		}
		payload := append([]byte(nil), buf[20:20+payloadLen]...)
		if udpCRC32(payload) != checksum {
			return nil, fmt.Errorf("udp discovery checksum mismatch")
		}
		return udpDiscoveryPacket{
			TID:     tid,
			Payload: payload,
		}, nil

	case udpMagicAck:
		if len(buf) < 28 {
			return nil, fmt.Errorf("short udp ack packet")
		}
		payloadLen := binary.LittleEndian.Uint32(buf[24:28])
		if uint64(len(buf)) < 28+uint64(payloadLen) {
			return nil, fmt.Errorf("short udp ack payload")
		}
		return udpAckPacket{
			ConnectionID: int32(binary.LittleEndian.Uint32(buf[4:8])), //#nosec G115
			PacketID:     binary.LittleEndian.Uint32(buf[16:20]),
			Payload:      append([]byte(nil), buf[28:28+payloadLen]...),
		}, nil

	case udpMagicData:
		if len(buf) < 20 {
			return nil, fmt.Errorf("short udp data packet")
		}
		payloadLen := binary.LittleEndian.Uint32(buf[16:20])
		if uint64(len(buf)) < 20+uint64(payloadLen) {
			return nil, fmt.Errorf("short udp data payload")
		}
		return udpDataPacket{
			ConnectionID: int32(binary.LittleEndian.Uint32(buf[4:8])), //#nosec G115
			PacketID:     binary.LittleEndian.Uint32(buf[12:16]),
			Payload:      append([]byte(nil), buf[20:20+payloadLen]...),
		}, nil

	default:
		return nil, fmt.Errorf("unknown udp packet magic %#x", binary.LittleEndian.Uint32(buf[0:4]))
	}
}

func udpCRC32(buf []byte) uint32 {
	const poly = 0xEDB88320

	var crc uint32
	for _, b := range buf {
		crc ^= uint32(b)
		for i := 0; i < 8; i++ {
			if crc&1 != 0 {
				crc = (crc >> 1) ^ poly
			} else {
				crc >>= 1
			}
		}
	}
	return crc
}

// contiguousPayloads removes and returns the payloads that continue the
// stream. A session starts at packet 0, whichever packet arrives first.
func contiguousPayloads(store map[uint32][]byte, consumed *uint32, hasConsumed *bool) [][]byte {
	results := make([][]byte, 0)

	next := uint32(0)
	if *hasConsumed {
		next = *consumed + 1
	}

	for {
		payload, ok := store[next]
		if !ok {
			break
		}
		delete(store, next)
		results = append(results, payload)
		*consumed = next
		*hasConsumed = true
		next++
	}

	return results
}

// ackWindow describes what has arrived: the id of the last packet delivered in
// order (udpAckNone before the first one) and one byte for each packet after
// it, 1 when that packet is already held, for at most udpAckBitmap packets.
// Packets outside the receive window are removed from the store.
func ackWindow(store map[uint32][]byte, consumed uint32, hasConsumed bool) (uint32, []byte) {
	next := uint32(0)
	if hasConsumed {
		next = consumed + 1
	}

	var span uint32
	for id := range store {
		// distance in sequence space, so the comparison survives a wrap
		d := id - next
		if d >= udpRecvWindow {
			delete(store, id)
			continue
		}
		if d < udpAckBitmap && d+1 > span {
			span = d + 1
		}
	}
	if span == 0 {
		return next - 1, nil
	}

	payload := make([]byte, span)
	for id := range store {
		if d := id - next; d < span {
			payload[d] = 1
		}
	}
	return next - 1, payload
}
