package reolink

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/baichuan"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/pion/rtp"
)

// These tests run the client against a small Baichuan server on localhost.
// It speaks just enough of the protocol to log in, stream and open a talk
// session, and records what the client sent.

const (
	fakeNonce    = "0123456789abcdef"
	fakePassword = "secret"

	fakeTalkAbility = `<?xml version="1.0" encoding="UTF-8" ?>
<body>
<TalkAbility version="1.1">
<duplexList>
<duplex>FDX</duplex>
</duplexList>
<audioStreamModeList>
<audioStreamMode>mixAudioStream</audioStreamMode>
<audioStreamMode>followVideoStream</audioStreamMode>
</audioStreamModeList>
<audioConfigList>
<audioConfig>
<priority>0</priority>
<audioType>adpcm</audioType>
<sampleRate>16000</sampleRate>
<samplePrecision>16</samplePrecision>
<lengthPerEncoder>1024</lengthPerEncoder>
<soundTrack>mono</soundTrack>
</audioConfig>
</audioConfigList>
</TalkAbility>
</body>
`
)

type fakeRequest struct {
	msgID  uint32
	msgNum uint16
	code   uint16
	ext    []byte
	body   []byte
}

type fakeCamera struct {
	t  *testing.T
	ln net.Listener

	// negotiated is the low byte of the nonce reply: 0x01 XOR only, 0x12 AES
	negotiated byte
	// talkStatus answers TalkAbility; 200 also sends the ability document
	talkStatus uint16
	// keepAlive makes the camera ask message 234 once after login
	keepAlive bool

	mu       sync.Mutex
	requests []fakeRequest
	conns    []net.Conn
	writeMu  sync.Mutex
}

func newFakeCamera(t *testing.T) *fakeCamera {
	t.Helper()

	ln, err := net.Listen("tcp4", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	f := &fakeCamera{t: t, ln: ln, negotiated: 0x12, talkStatus: 400}
	t.Cleanup(f.close)

	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			f.mu.Lock()
			f.conns = append(f.conns, conn)
			f.mu.Unlock()
			go f.serve(conn)
		}
	}()
	return f
}

func (f *fakeCamera) close() {
	_ = f.ln.Close()
	f.dropConnections()
}

func (f *fakeCamera) dropConnections() {
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, conn := range f.conns {
		_ = conn.Close()
	}
	f.conns = nil
}

func (f *fakeCamera) url(pathAndQuery string) string {
	return fmt.Sprintf("reolink://admin:%s@%s/%s", fakePassword, f.ln.Addr(), pathAndQuery)
}

func (f *fakeCamera) received(msgID uint32) []fakeRequest {
	f.mu.Lock()
	defer f.mu.Unlock()
	var out []fakeRequest
	for _, req := range f.requests {
		if req.msgID == msgID {
			out = append(out, req)
		}
	}
	return out
}

func fakeAES(encrypt bool, b []byte) []byte {
	key := baichuan.DeriveAESKey(fakeNonce, fakePassword)
	block, _ := aes.NewCipher(key[:])
	out := append([]byte(nil), b...)
	iv := []byte("0123456789abcdef")
	if encrypt {
		cipher.NewCFBEncrypter(block, iv).XORKeyStream(out, out) //nolint:staticcheck
	} else {
		cipher.NewCFBDecrypter(block, iv).XORKeyStream(out, out) //nolint:staticcheck
	}
	return out
}

// seal encrypts the way the camera does after login.
func (f *fakeCamera) seal(b []byte) []byte {
	if f.negotiated == 0x01 {
		return baichuan.BCXOR(0, b)
	}
	return fakeAES(true, b)
}

func (f *fakeCamera) write(conn net.Conn, msgID uint32, msgNum uint16, code uint16, class uint16, ext, body []byte) error {
	hdr := make([]byte, 20, 24)
	binary.LittleEndian.PutUint32(hdr[0:], 0x0ABCDEF0)
	binary.LittleEndian.PutUint32(hdr[4:], msgID)
	binary.LittleEndian.PutUint32(hdr[8:], uint32(len(ext)+len(body)))
	binary.LittleEndian.PutUint16(hdr[14:], msgNum)
	binary.LittleEndian.PutUint16(hdr[16:], code)
	binary.LittleEndian.PutUint16(hdr[18:], class)
	if class == 0x6414 || class == 0 {
		hdr = binary.LittleEndian.AppendUint32(hdr, uint32(len(ext)))
	}

	f.writeMu.Lock()
	defer f.writeMu.Unlock()
	_, err := conn.Write(append(append(hdr, ext...), body...))
	return err
}

func fakeVideoFrame(iframe bool, micros uint32) []byte {
	var nal []byte
	magic := uint32(0x63643130) // "01dc"
	if iframe {
		magic = 0x63643030 // "00dc"
		nal = append(nal, 0, 0, 0, 1, 0x67, 0x42, 0x00, 0x1f, 0x96, 0x54, 0x05, 0x01, 0xed, 0x00, 0xf3, 0x9e, 0xa0)
		nal = append(nal, 0, 0, 0, 1, 0x68, 0xce, 0x38, 0x80)
		nal = append(nal, 0, 0, 0, 1, 0x65)
	} else {
		nal = append(nal, 0, 0, 0, 1, 0x41)
	}
	nal = append(nal, bytes.Repeat([]byte{0xAB}, 500)...)

	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:], magic)
	copy(b[4:], "H264")
	binary.LittleEndian.PutUint32(b[8:], uint32(len(nal)))
	binary.LittleEndian.PutUint32(b[16:], micros)
	b = append(b, nal...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

func (f *fakeCamera) serve(conn net.Conn) {
	defer conn.Close()

	stop := make(chan struct{})
	defer close(stop)

	for {
		hdr := make([]byte, 20)
		if _, err := io.ReadFull(conn, hdr); err != nil {
			return
		}
		req := fakeRequest{
			msgID:  binary.LittleEndian.Uint32(hdr[4:]),
			msgNum: binary.LittleEndian.Uint16(hdr[14:]),
			code:   binary.LittleEndian.Uint16(hdr[16:]),
		}
		bodyLen := binary.LittleEndian.Uint32(hdr[8:])
		class := binary.LittleEndian.Uint16(hdr[18:])

		var extLen uint32
		if class == 0x6414 || class == 0 {
			offset := make([]byte, 4)
			if _, err := io.ReadFull(conn, offset); err != nil {
				return
			}
			extLen = binary.LittleEndian.Uint32(offset)
		}
		body := make([]byte, bodyLen)
		if _, err := io.ReadFull(conn, body); err != nil {
			return
		}
		req.ext, req.body = body[:extLen], body[extLen:]

		f.mu.Lock()
		f.requests = append(f.requests, req)
		f.mu.Unlock()

		switch {
		case req.msgID == 1 && class == 0x6514: // nonce request
			xml := `<?xml version="1.0" encoding="UTF-8" ?><body><Encryption version="1.1"><type>md5</type><nonce>` +
				fakeNonce + `</nonce></Encryption></body>`
			_ = f.write(conn, 1, req.msgNum, 0xDD00|uint16(f.negotiated), 0x6614, nil, baichuan.BCXOR(0, []byte(xml)))

		case req.msgID == 1: // login
			_ = f.write(conn, 1, req.msgNum, 200, 0, nil, nil)
			if f.keepAlive {
				_ = f.write(conn, 234, 4242, 0, 0x6414, nil, nil)
			}

		case req.msgID == 3: // preview
			ext := f.seal([]byte(`<?xml version="1.0" encoding="UTF-8" ?><Extension version="1.1"><binaryData>1</binaryData></Extension>`))
			_ = f.write(conn, 3, req.msgNum, 200, 0, ext, nil)
			go func() {
				tick := time.NewTicker(20 * time.Millisecond)
				defer tick.Stop()
				start := time.Now()
				for n := 0; ; n++ {
					select {
					case <-stop:
						return
					case <-tick.C:
					}
					frame := fakeVideoFrame(n%25 == 0, uint32(time.Since(start).Microseconds()))
					if err := f.write(conn, 3, req.msgNum, 200, 0, ext, frame); err != nil {
						return
					}
				}
			}()

		case req.msgID == 10: // talk ability
			var body []byte
			if f.talkStatus == 200 {
				body = f.seal([]byte(fakeTalkAbility))
			}
			_ = f.write(conn, 10, req.msgNum, f.talkStatus, 0, nil, body)

		case req.msgID == 202, req.msgID == 93, req.msgID == 234:
			// talk audio, ping and keep-alive answers get no reply

		default:
			_ = f.write(conn, req.msgID, req.msgNum, 200, 0, nil, nil)
		}
	}
}

func dialFake(t *testing.T, cam *fakeCamera, pathAndQuery string) *Client {
	t.Helper()
	c, err := Dial(cam.url(pathAndQuery))
	if err != nil {
		t.Fatalf("Dial() error = %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

func eventually(t *testing.T, what string, cond func() bool) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !cond() {
		if time.Now().After(deadline) {
			t.Fatalf("timed out waiting for %s", what)
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// A camera that negotiates the XOR cipher must keep getting it after login.
func TestCameraNegotiatingXORIsNotSentAES(t *testing.T) {
	cam := newFakeCamera(t)
	cam.negotiated = 0x01

	c := dialFake(t, cam, "main")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}

	previews := cam.received(3)
	if len(previews) != 1 {
		t.Fatalf("preview requests = %d, want 1", len(previews))
	}
	if xml := string(baichuan.BCXOR(0, previews[0].body)); !strings.HasPrefix(xml, "<?xml") {
		t.Fatalf("preview request is not XOR encrypted, decodes to %q", xml[:min(len(xml), 24)])
	}
}

func TestCameraNegotiatingAESGetsAESAfterLogin(t *testing.T) {
	cam := newFakeCamera(t)

	c := dialFake(t, cam, "main")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}

	logins := cam.received(1)
	if len(logins) != 2 {
		t.Fatalf("login messages = %d, want 2", len(logins))
	}
	// the key does not exist on both sides yet, so login itself stays on XOR
	if xml := string(baichuan.BCXOR(0, logins[1].body)); !strings.Contains(xml, "<LoginUser") {
		t.Fatalf("login request is not XOR encrypted, decodes to %q", xml[:min(len(xml), 24)])
	}
	if xml := string(fakeAES(false, cam.received(3)[0].body)); !strings.HasPrefix(xml, "<?xml") {
		t.Fatalf("preview request is not AES encrypted, decodes to %q", xml[:min(len(xml), 24)])
	}
}

// A camera with its microphone off sends no audio at all. Probe used to wait
// its full ten seconds for it on every connect.
func TestProbeDoesNotWaitLongForMissingAudio(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main")

	start := time.Now()
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("Probe() took %s without audio, want about %s", took.Round(100*time.Millisecond), probeAudioGrace)
	}

	// video and the talkback track, no audio
	if got := len(c.GetMedias()); got != 2 {
		t.Fatalf("medias = %d, want 2", got)
	}
	// everything since the keyframe is kept, so playback has no hole
	if len(c.probeBuf) < 10 || c.probeBuf[0].Kind != baichuan.MediaPacketIFrame {
		t.Fatalf("probe kept %d packets, want the keyframe and what followed", len(c.probeBuf))
	}
}

func TestTalkbackOnlySourceDoesNotRequestVideo(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main?video=false&audio=false")

	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if got := len(cam.received(3)); got != 0 {
		t.Fatalf("preview requests = %d, want 0", got)
	}
	if got := len(c.GetMedias()); got != 1 {
		t.Fatalf("medias = %d, want only the talkback track", got)
	}
}

// When only the talkback track of a source is used, the preview that Probe
// started has no reader. It has to be stopped, not left running.
func TestStartWithoutReceiversStopsPreview(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main")

	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- c.Start() }()

	eventually(t, "preview to be stopped", func() bool { return len(cam.received(4)) == 1 })

	_ = c.Close()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("Start() after Close() = %v, want nil", err)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() did not return after Close()")
	}

	// a second Close must be harmless
	_ = c.Close()
}

func TestStartWithoutReceiversReportsDisconnect(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main?video=false&audio=false")

	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}

	done := make(chan error, 1)
	go func() { done <- c.Start() }()

	time.Sleep(100 * time.Millisecond)
	cam.dropConnections()

	select {
	case err := <-done:
		if err == nil {
			t.Fatal("Start() = nil after the camera went away, want an error so the stream reconnects")
		}
	case <-time.After(2 * time.Second):
		t.Fatal("Start() did not notice the camera going away")
	}
}

func addTalkTrack(t *testing.T, c *Client) *core.Receiver {
	t.Helper()
	for _, media := range c.GetMedias() {
		if media.Direction != core.DirectionSendonly {
			continue
		}
		codec := media.Codecs[0] // PCMA/8000
		track := core.NewReceiver(media, codec)
		if err := c.AddTrack(media, codec, track); err != nil {
			t.Fatalf("AddTrack() error = %v", err)
		}
		return track
	}
	t.Fatal("no talkback media")
	return nil
}

// Microphone audio arrives at 50 packets a second. A camera that refuses
// talkback must not be asked again for each of them.
func TestTalkSetupFailureIsNotRetriedPerPacket(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main?video=false&audio=false")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	track := addTalkTrack(t, c)

	for i := 0; i < 50; i++ {
		track.WriteRTP(&rtp.Packet{Payload: make([]byte, 160)})
		time.Sleep(10 * time.Millisecond)
	}

	if got := len(cam.received(10)); got != 1 {
		t.Fatalf("talk ability requests = %d, want 1", got)
	}
}

func TestTalkSession(t *testing.T) {
	cam := newFakeCamera(t)
	cam.talkStatus = 200

	c := dialFake(t, cam, "main?video=false&audio=false")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	track := addTalkTrack(t, c)

	// the session opens in the background; audio is dropped until it is up
	eventually(t, "talk audio to reach the camera", func() bool {
		track.WriteRTP(&rtp.Packet{Payload: make([]byte, 160)})
		return len(cam.received(202)) >= 3
	})

	configs := cam.received(201)
	if len(configs) != 1 {
		t.Fatalf("talk config requests = %d, want 1", len(configs))
	}
	config := string(fakeAES(false, configs[0].body))
	// the layout the cameras use themselves; some refuse any other
	if !strings.HasPrefix(config, "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n<body>\n<TalkConfig version=\"1.1\">\n") ||
		!strings.HasSuffix(config, "</body>\n") {
		t.Fatalf("talk config layout:\n%s", config)
	}
	if !strings.Contains(config, "<audioStreamMode>followVideoStream</audioStreamMode>") {
		t.Fatalf("talk config did not pick followVideoStream:\n%s", config)
	}

	blocks := cam.received(202)
	for _, block := range blocks {
		if block.msgNum != blocks[0].msgNum {
			t.Fatalf("talk audio used msg_num %d and %d, want one per session", blocks[0].msgNum, block.msgNum)
		}
	}

	// 1024 samples: 4 bytes of predictor state and 512 bytes of nibbles
	payload := blocks[0].body
	if len(payload) != 528 {
		t.Fatalf("talk packet = %d bytes, want 528", len(payload))
	}
	if got := binary.LittleEndian.Uint16(payload[4:]); got != 520 {
		t.Fatalf("payload size = %d, want 520", got)
	}
	if got := binary.LittleEndian.Uint16(payload[10:]); got != 256 {
		t.Fatalf("half block size = %d, want 256", got)
	}
}

// Battery cameras ask message 234 and hang up when it goes unanswered.
func TestCameraKeepAliveIsAnswered(t *testing.T) {
	cam := newFakeCamera(t)
	cam.keepAlive = true

	dialFake(t, cam, "main")

	eventually(t, "keep-alive answer", func() bool { return len(cam.received(234)) > 0 })

	answer := cam.received(234)[0]
	if answer.msgNum != 4242 || answer.code != 200 {
		t.Fatalf("keep-alive answer msg_num=%d status=%d, want 4242 and 200", answer.msgNum, answer.code)
	}
}

func TestIsUID(t *testing.T) {
	tests := map[string]bool{
		"9527000000000000":       true,
		"95270000ABCDEFGH":       true,
		"192.168.1.123":          false,
		"camera.local":           false,
		"localhost":              false,
		"reolink-doorbell-front": false, // long, but not a UID
		"2001:db8::1234:5678":    false, // IPv6
		"frontdoorcamera":        false,
		"abcdefghijklmnop":       false, // 16 letters without a digit
	}
	for host, want := range tests {
		if got := isUID(host); got != want {
			t.Errorf("isUID(%q) = %v, want %v", host, got, want)
		}
	}
}
