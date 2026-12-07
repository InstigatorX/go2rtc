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
	ln net.Listener

	// negotiated is the low byte of the nonce reply: 0x01 XOR only, 0x12 AES
	negotiated byte
	// talkStatus answers TalkAbility; 200 also sends the ability document
	talkStatus uint16
	// talkAbility replaces the ability document sent with status 200
	talkAbility string
	// keepAlive makes the camera ask message 234 once after login
	keepAlive bool
	// audio makes the preview carry AAC: "adts" with headers, "raw" without.
	// audioDelay is how long after the first frame the audio starts.
	audio      string
	audioDelay time.Duration
	// gop is the distance between keyframes, 25 frames (half a second)
	// when not set; interval the time between frames, 20 ms when not set
	gop      int
	interval time.Duration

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
	f := &fakeCamera{ln: ln, negotiated: 0x12, talkStatus: 400, talkAbility: fakeTalkAbility}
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

// fakeAACFrame is the audio payload the fake camera sends, without header.
var fakeAACFrame = []byte{0x21, 0x10, 0x04, 0x60, 0x8c, 0x1c, 0x00, 0x11, 0x22, 0x33}

func fakeAudioPacket(mode string) []byte {
	payload := fakeAACFrame
	if mode == "adts" {
		// AAC-LC, 16 kHz, mono
		n := 7 + len(fakeAACFrame)
		header := []byte{0xFF, 0xF1, 0x60, 0x40 | byte(n>>11), byte(n >> 3), byte(n<<5) | 0x1F, 0xFC}
		payload = append(header, fakeAACFrame...)
	}

	b := make([]byte, 8)
	binary.LittleEndian.PutUint32(b[0:], 0x62773530) // "05wb"
	binary.LittleEndian.PutUint16(b[4:], uint16(len(payload)))
	binary.LittleEndian.PutUint16(b[6:], uint16(len(payload)))
	b = append(b, payload...)
	for len(b)%8 != 0 {
		b = append(b, 0)
	}
	return b
}

// fakeVideoFrame builds frame number n of a preview. The number is written
// behind the slice header, where frameNumber finds it again.
func fakeVideoFrame(iframe bool, micros uint32, n int) []byte {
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
	// 7 bits to a byte with the top bit set, so no start code can appear
	nal = append(nal, 0x80|byte(n>>21), 0x80|byte(n>>14), 0x80|byte(n>>7), 0x80|byte(n))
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

// frameNumber reads what fakeVideoFrame wrote from the AVCC payload of a
// video packet, and whether the packet is a keyframe.
func frameNumber(avcc []byte) (n int, keyframe bool, ok bool) {
	for len(avcc) > 4 {
		size := int(binary.BigEndian.Uint32(avcc))
		if size == 0 || size > len(avcc)-4 {
			return 0, false, false
		}
		nal := avcc[4 : 4+size]
		if t := nal[0] & 0x1F; (t == 5 || t == 1) && len(nal) >= 5 {
			return decodeFrameNumber(nal[1:5]), t == 5, true
		}
		avcc = avcc[4+size:]
	}
	return 0, false, false
}

func decodeFrameNumber(b []byte) int {
	return int(b[0]&0x7F)<<21 | int(b[1]&0x7F)<<14 | int(b[2]&0x7F)<<7 | int(b[3]&0x7F)
}

func (f *fakeCamera) serve(conn net.Conn) {
	defer conn.Close()

	// closed to end the running preview
	var stop chan struct{}
	defer func() {
		if stop != nil {
			close(stop)
		}
	}()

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
			if stop != nil {
				close(stop)
			}
			stop = make(chan struct{})
			go func(stop chan struct{}) {
				gop, interval := f.gop, f.interval
				if gop == 0 {
					gop = 25
				}
				if interval == 0 {
					interval = 20 * time.Millisecond
				}
				tick := time.NewTicker(interval)
				defer tick.Stop()
				start := time.Now()
				for n := 0; ; n++ {
					select {
					case <-stop:
						return
					case <-tick.C:
					}
					frame := fakeVideoFrame(n%gop == 0, uint32(time.Since(start).Microseconds()), n)
					if err := f.write(conn, 3, req.msgNum, 200, 0, ext, frame); err != nil {
						return
					}
					// one audio frame for every three of video is close
					// enough to the 64 ms of a camera
					if f.audio != "" && n%3 == 0 && time.Since(start) >= f.audioDelay {
						if err := f.write(conn, 3, req.msgNum, 200, 0, ext, fakeAudioPacket(f.audio)); err != nil {
							return
						}
					}
				}
			}(stop)

		case req.msgID == 4: // preview stop
			if stop != nil {
				close(stop)
				stop = nil
			}
			_ = f.write(conn, 4, req.msgNum, 200, 0, nil, nil)

		case req.msgID == 10: // talk ability
			var body []byte
			if f.talkStatus == 200 {
				body = f.seal([]byte(f.talkAbility))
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
	// What follows the latest keyframe is kept, so playback has no hole. It
	// is handed out in one burst, which has to fit a consumer's queue.
	if len(c.probeBuf) == 0 || c.probeBuf[0].Kind != baichuan.MediaPacketIFrame {
		t.Fatalf("probe kept %d packets, want a keyframe and what followed", len(c.probeBuf))
	}
	if len(c.probeBuf) > probeBufferFrames {
		t.Fatalf("probe kept %d frames, want at most %d", len(c.probeBuf), probeBufferFrames)
	}
}

// receive attaches a consumer to the first media of a kind and returns what
// it gets.
func receive(t *testing.T, c *Client, kind string) <-chan *core.Packet {
	t.Helper()
	for _, media := range c.GetMedias() {
		if media.Kind != kind || media.Direction != core.DirectionRecvonly {
			continue
		}
		codec := media.Codecs[0]
		track, err := c.GetTrack(media, codec)
		if err != nil {
			t.Fatalf("GetTrack() error = %v", err)
		}
		out := make(chan *core.Packet, 1024)
		sender := core.NewSender(media, codec)
		sender.Handler = func(packet *core.Packet) {
			select {
			case out <- packet:
			default:
			}
		}
		sender.HandleRTP(track)
		t.Cleanup(sender.Close)
		// pkg/core attaches a consumer to a receiver without a lock. When
		// the stream is already running, taking the lock that Start takes
		// for every packet orders the two for the race detector.
		c.tracks()
		return out
	}
	t.Fatalf("no %s media", kind)
	return nil
}

func next(t *testing.T, packets <-chan *core.Packet) *core.Packet {
	t.Helper()
	select {
	case packet := <-packets:
		return packet
	case <-time.After(3 * time.Second):
		t.Fatal("no packet from the camera")
		return nil
	}
}

func startInBackground(t *testing.T, c *Client) {
	t.Helper()
	done := make(chan struct{})
	go func() {
		defer close(done)
		_ = c.Start()
	}()
	t.Cleanup(func() {
		_ = c.Close()
		<-done
	})
}

// expectUnbrokenVideo reads frames and fails on the first one that does not
// follow its predecessor. It returns the number of the first frame and
// whether it was a keyframe.
func expectUnbrokenVideo(t *testing.T, video <-chan *core.Packet, count int) (first int, keyframe bool) {
	t.Helper()
	prev := -1
	for i := 0; i < count; i++ {
		n, key, ok := frameNumber(next(t, video).Payload)
		if !ok {
			t.Fatalf("packet %d is not a frame of the fake camera", i)
		}
		if i == 0 {
			first, keyframe = n, key
		} else if n != prev+1 {
			t.Fatalf("packet %d is frame %d after frame %d: the stream has a hole", i, n, prev)
		}
		prev = n
	}
	return first, keyframe
}

// Start has to hand out what Probe read: the stream begins with a keyframe
// and goes on from there without a hole, with and without the second of
// waiting that a camera without audio costs.
func TestStartReplaysWhatProbeRead(t *testing.T) {
	for _, audio := range []string{"adts", ""} {
		t.Run("audio="+audio, func(t *testing.T) {
			cam := newFakeCamera(t)
			cam.audio = audio

			c := dialFake(t, cam, "main")
			if err := c.Probe(); err != nil {
				t.Fatalf("Probe() error = %v", err)
			}
			if len(c.probeBuf) == 0 {
				t.Fatal("Probe() kept nothing")
			}
			annexb := c.probeBuf[0].Data
			kept := decodeFrameNumber(annexb[len(annexb)-504:])

			video := receive(t, c, core.KindVideo)
			startInBackground(t, c)

			first, keyframe := expectUnbrokenVideo(t, video, 80)
			if !keyframe {
				t.Fatalf("the stream starts with frame %d, which is no keyframe", first)
			}
			// the keyframe Probe kept, or a newer one that came since
			if first < kept || first > kept+25 {
				t.Fatalf("the stream starts with frame %d, Probe kept frame %d", first, kept)
			}
		})
	}
}

// Other sources of a stream can take seconds to connect, and Start runs only
// after that. What has piled up by then must not overrun a consumer.
func TestStartAfterDelayHasNoHole(t *testing.T) {
	for name, gop := range map[string]int{"short gop": 25, "one keyframe": 1 << 20} {
		t.Run(name, func(t *testing.T) {
			cam := newFakeCamera(t)
			cam.audio = "adts"
			cam.gop = gop

			c := dialFake(t, cam, "main")
			if err := c.Probe(); err != nil {
				t.Fatalf("Probe() error = %v", err)
			}
			time.Sleep(1500 * time.Millisecond) // 75 frames

			video := receive(t, c, core.KindVideo)
			startInBackground(t, c)

			first, keyframe := expectUnbrokenVideo(t, video, 100)
			if gop == 25 && !keyframe {
				t.Fatalf("the stream starts with frame %d, which is no keyframe", first)
			}
			if first < 25 {
				t.Fatalf("the stream starts with frame %d: everything since Probe was handed out", first)
			}
		})
	}
}

// A camera without audio and with a high frame rate fills the buffer before
// the wait for audio is over. The frame that fills it must not get lost, and
// the few that arrive before Start must not void the burst.
func TestProbeStopsWhenBufferIsFull(t *testing.T) {
	cam := newFakeCamera(t)
	cam.gop = 1 << 20
	cam.interval = 10 * time.Millisecond

	// only the full buffer ends this probe
	old := probeAudioGrace
	probeAudioGrace = probeTimeout
	t.Cleanup(func() { probeAudioGrace = old })

	c := dialFake(t, cam, "main")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if len(c.probeBuf) != probeBufferFrames {
		t.Fatalf("Probe() kept %d frames, want %d", len(c.probeBuf), probeBufferFrames)
	}
	time.Sleep(60 * time.Millisecond) // 6 more frames arrive

	video := receive(t, c, core.KindVideo)
	startInBackground(t, c)

	if first, _ := expectUnbrokenVideo(t, video, 100); first != 0 {
		t.Fatalf("the stream starts with frame %d, want the keyframe", first)
	}
}

// For a source that is known to have audio, the track matters more than a
// clean start: Probe goes on waiting when the buffer is full.
func TestKnownAudioSourceWaitsPastFullBuffer(t *testing.T) {
	cam := newFakeCamera(t)
	cam.audio = "adts"
	cam.audioDelay = 1500 * time.Millisecond
	cam.gop = 1 << 20

	c := dialFake(t, cam, "main")
	audioSeen.Store(c.audioKey(), struct{}{})
	t.Cleanup(func() { audioSeen.Delete(c.audioKey()) })

	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if got := len(c.GetMedias()); got != 3 {
		t.Fatalf("medias = %d, want video, audio and talkback", got)
	}

	video := receive(t, c, core.KindVideo)
	startInBackground(t, c)
	expectUnbrokenVideo(t, video, 100)
}

// With video switched off there is no keyframe to start the wait for audio,
// and no later connection that could find audio which came late: the wait
// starts with the stream and is the long one.
func TestAudioOnlySource(t *testing.T) {
	t.Run("no audio", func(t *testing.T) {
		cam := newFakeCamera(t)
		c := dialFake(t, cam, "main?video=0")

		start := time.Now()
		if err := c.Probe(); err != nil {
			t.Fatalf("Probe() error = %v", err)
		}
		if took := time.Since(start); took > probeAudioGraceKnown+3*time.Second {
			t.Fatalf("Probe() took %s without audio, want about %s", took.Round(100*time.Millisecond), probeAudioGraceKnown)
		}
		if got := len(c.GetMedias()); got != 1 {
			t.Fatalf("medias = %d, want only talkback", got)
		}
	})

	t.Run("late audio", func(t *testing.T) {
		cam := newFakeCamera(t)
		cam.audio = "adts"
		cam.audioDelay = 1500 * time.Millisecond

		c := dialFake(t, cam, "main?video=0")
		t.Cleanup(func() { audioSeen.Delete(c.audioKey()) })
		if err := c.Probe(); err != nil {
			t.Fatalf("Probe() error = %v", err)
		}
		if got := len(c.GetMedias()); got != 2 {
			t.Fatalf("medias = %d, want audio and talkback", got)
		}
	})
}

func TestAudioWithAndWithoutADTSHeaders(t *testing.T) {
	for _, mode := range []string{"adts", "raw"} {
		t.Run(mode, func(t *testing.T) {
			cam := newFakeCamera(t)
			cam.audio = mode

			c := dialFake(t, cam, "main")
			if err := c.Probe(); err != nil {
				t.Fatalf("Probe() error = %v", err)
			}
			if c.rawAAC != (mode == "raw") {
				t.Fatalf("rawAAC = %v for a camera sending %s", c.rawAAC, mode)
			}

			audio := receive(t, c, core.KindAudio)
			startInBackground(t, c)

			for i := 0; i < 5; i++ {
				if packet := next(t, audio); !bytes.Equal(packet.Payload, fakeAACFrame) {
					t.Fatalf("audio packet %d = %x, want the frame %x", i, packet.Payload, fakeAACFrame)
				}
			}
		})
	}
}

// A source can be started for its talkback track alone. A consumer that asks
// for video later has to get it.
func TestTrackRequestedAfterStartGetsTheStream(t *testing.T) {
	cam := newFakeCamera(t)
	c := dialFake(t, cam, "main")
	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}

	startInBackground(t, c)
	eventually(t, "preview to be stopped", func() bool { return len(cam.received(4)) == 1 })

	video := receive(t, c, core.KindVideo)
	n, keyframe, ok := frameNumber(next(t, video).Payload)
	if !ok || !keyframe || n != 0 {
		t.Fatalf("first packet: frame %d keyframe=%v ok=%v, want the first keyframe of a new preview", n, keyframe, ok)
	}
	if got := len(cam.received(3)); got != 2 {
		t.Fatalf("preview requests = %d, want 2", got)
	}
}

// Audio that starts after Probe gave up on it has no track. The source is
// remembered, so the next connection waits long enough to find it.
func TestLateAudioIsFoundOnTheNextConnection(t *testing.T) {
	cam := newFakeCamera(t)
	cam.audio = "adts"
	cam.audioDelay = 1500 * time.Millisecond

	c := dialFake(t, cam, "main")
	t.Cleanup(func() { audioSeen.Delete(c.audioKey()) })

	if err := c.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if got := len(c.GetMedias()); got != 2 {
		t.Fatalf("medias on the first connection = %d, want video and talkback", got)
	}

	receive(t, c, core.KindVideo)
	startInBackground(t, c)
	eventually(t, "the late audio to be noticed", func() bool {
		_, ok := audioSeen.Load(c.audioKey())
		return ok
	})
	_ = c.Close()

	again := dialFake(t, cam, "main")
	if err := again.Probe(); err != nil {
		t.Fatalf("Probe() error = %v", err)
	}
	if got := len(again.GetMedias()); got != 3 {
		t.Fatalf("medias on the second connection = %d, want video, audio and talkback", got)
	}
	if len(again.probeBuf) > probeBufferFrames+probeBufferFrames/3+1 {
		t.Fatalf("probe kept %d packets while it waited for audio", len(again.probeBuf))
	}
}

// Start hands out one burst, which may not outgrow the queues of a consumer
// and has to begin with a keyframe.
func TestStartBurst(t *testing.T) {
	frame := func(key bool, micros uint32) baichuan.MediaPacket {
		kind := baichuan.MediaPacketPFrame
		if key {
			kind = baichuan.MediaPacketIFrame
		}
		return baichuan.MediaPacket{Kind: kind, Codec: "H264", Data: []byte{0, 0, 0, 1, 0x41, 1}, TimestampMicrosecs: micros, HasTimestamp: true}
	}
	aac := baichuan.MediaPacket{Kind: baichuan.MediaPacketAAC, Data: make([]byte, 10)}
	// 504 samples, sent on as four packets of 160
	adpcm := baichuan.MediaPacket{Kind: baichuan.MediaPacketADPCM, Data: make([]byte, 256)}

	// two keyframes: the burst starts at the second
	packets := []baichuan.MediaPacket{frame(true, 0), frame(false, 40_000), aac, frame(true, 80_000), aac, frame(false, 120_000)}
	if burst := startBurst(packets, true); len(burst) != 3 || burst[0].TimestampMicrosecs != 80_000 {
		t.Fatalf("startBurst() = %d packets, want the 3 from the second keyframe on", len(burst))
	}

	// no keyframe: start with what comes next
	if burst := startBurst([]baichuan.MediaPacket{frame(false, 0), aac}, true); burst != nil {
		t.Fatalf("burst without a keyframe = %d packets, want none", len(burst))
	}

	// more video than a consumer queues
	packets = []baichuan.MediaPacket{frame(true, 0)}
	for len(packets) < startBurstFrames {
		packets = append(packets, frame(false, 0))
	}
	if burst := startBurst(packets, true); len(burst) != startBurstFrames {
		t.Fatalf("burst of %d frames = %d packets, want all of them", startBurstFrames, len(burst))
	}
	if burst := startBurst(append(packets, frame(false, 0)), true); burst != nil {
		t.Fatalf("burst of %d frames was handed out, want at most %d", len(burst), startBurstFrames)
	}

	// more audio than a consumer queues
	packets = []baichuan.MediaPacket{frame(true, 0)}
	for i := 0; i < startBurstAudio/4; i++ {
		packets = append(packets, adpcm)
	}
	if burst := startBurst(packets, true); len(burst) != len(packets) {
		t.Fatalf("burst with %d adpcm blocks = %d packets, want all of them", startBurstAudio/4, len(burst))
	}
	packets = append(packets, adpcm)
	if burst := startBurst(packets, true); burst != nil {
		t.Fatalf("burst with %d adpcm blocks was handed out", len(packets)-1)
	}
	// audio that goes nowhere does not count
	if burst := startBurst(packets, false); len(burst) != len(packets) {
		t.Fatalf("burst for a source without audio = %d packets, want all %d", len(burst), len(packets))
	}

	// what Probe keeps leaves room for frames that arrive before Start
	if probeBufferFrames >= startBurstFrames {
		t.Fatalf("Probe keeps %d frames, a burst takes %d", probeBufferFrames, startBurstFrames)
	}
}

// The burst goes out in an instant but covers a stretch of the stream. When
// video stalls later, audio is timed by the wall clock, which therefore has to
// stand where the video does, also when a frame in the burst was out of order.
func TestReplaySetsWallClockToTheVideoTimeline(t *testing.T) {
	frame := func(key bool, micros uint32) baichuan.MediaPacket {
		kind := baichuan.MediaPacketPFrame
		if key {
			kind = baichuan.MediaPacketIFrame
		}
		return baichuan.MediaPacket{Kind: kind, Codec: "H264", Data: []byte{0, 0, 0, 1, 0x41, 1}, TimestampMicrosecs: micros, HasTimestamp: true}
	}

	for name, burst := range map[string][]baichuan.MediaPacket{
		"in order":     {frame(true, 5_000_000), frame(false, 5_800_000), frame(false, 6_600_000)},
		"out of order": {frame(true, 5_000_000), frame(false, 6_200_000), frame(false, 5_800_000), frame(false, 6_600_000)},
		// the camera's clock jumps a minute; the stream it sends does not
		"clock jump": {frame(true, 5_000_000), frame(false, 5_040_000), frame(false, 65_080_000), frame(false, 65_120_000)},
	} {
		c := &Client{videoEnabled: true}
		var videoCount, audioCount int
		c.replay(burst, &videoCount, &audioCount)

		// where the timestamps handed to consumers stand
		video := time.Duration(c.videoRTP.last) * time.Second / 90000
		if name == "in order" && video != 1600*time.Millisecond {
			t.Fatalf("video timeline = %s after a burst of 1.6s", video)
		}
		if name == "clock jump" && video > time.Second {
			t.Fatalf("video timeline = %s, the jump was handed on", video)
		}
		// the two are rounded differently, to microseconds and to ticks
		if wall := time.Since(c.baseTime); wall < video-time.Millisecond || wall > video+300*time.Millisecond {
			t.Errorf("%s: the wall clock stands at %s, the video at %s", name, wall.Round(10*time.Millisecond), video)
		}
	}

	// nothing replayed, nothing to set
	c := &Client{videoEnabled: true}
	var videoCount, audioCount int
	c.replay(nil, &videoCount, &audioCount)
	if !c.baseTime.IsZero() {
		t.Error("an empty burst set the wall clock")
	}
}

func TestParseSource(t *testing.T) {
	for _, bad := range []string{
		"reolink://admin:pw@/main",
		"reolink://admin:pw@192.168.1.2:0/main",
		"reolink://admin:pw@192.168.1.2:70000/main",
		"reolink://admin:pw@192.168.1.2/main?channel=256",
		"reolink://admin:pw@192.168.1.2/main?channel=-1",
		"reolink://admin:pw@192.168.1.2/main?channel=one",
	} {
		if _, _, err := parseSource(bad); err == nil {
			t.Errorf("parseSource(%q) = nil error, want one", bad)
		}
	}

	c, cfg, err := parseSource("reolink://admin:pw@192.168.1.2/sub?channel=3&video=0&backchannel=false")
	if err != nil {
		t.Fatal(err)
	}
	if cfg.Host != "192.168.1.2" || cfg.UID != "" || cfg.Username != "admin" || cfg.Password != "pw" {
		t.Errorf("config = %+v", cfg)
	}
	if cfg.Logf == nil {
		t.Error("protocol log is not connected")
	}
	if c.stream != baichuan.StreamSub || c.channel != 3 || c.videoEnabled || !c.audioEnabled || c.backchannelEnabled {
		t.Errorf("stream=%v channel=%d video=%v audio=%v backchannel=%v",
			c.stream, c.channel, c.videoEnabled, c.audioEnabled, c.backchannelEnabled)
	}

	// a UID has no port: with one, the same text is a host name
	_, cfg, err = parseSource("reolink://admin:pw@9527000000000000/main")
	if err != nil || cfg.UID != "9527000000000000" || cfg.Host != "" {
		t.Errorf("UID source: config = %+v, err = %v", cfg, err)
	}
	_, cfg, err = parseSource("reolink://admin:pw@9527000000000000:9000/main")
	if err != nil || cfg.UID != "" || cfg.Host != "9527000000000000" || cfg.Port != 9000 {
		t.Errorf("UID with port: config = %+v, err = %v", cfg, err)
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
	if got := len(cam.received(4)); got != 1 {
		t.Fatalf("preview stop requests = %d, want 1", got)
	}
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

// A refusal is final for a long while; anything else is tried again sooner.
func TestTalkRetryDelays(t *testing.T) {
	for name, tc := range map[string]struct {
		status  uint16
		ability string
		delay   time.Duration
	}{
		"refused":           {status: 400, delay: talkUnsupportedDelay},
		"unreadable answer": {status: 200, ability: "<body><TalkAbility", delay: talkRetryDelay},
	} {
		t.Run(name, func(t *testing.T) {
			cam := newFakeCamera(t)
			cam.talkStatus, cam.talkAbility = tc.status, tc.ability

			c := dialFake(t, cam, "main?video=false&audio=false")
			if err := c.Probe(); err != nil {
				t.Fatalf("Probe() error = %v", err)
			}
			track := addTalkTrack(t, c)

			var wait time.Duration
			eventually(t, "talk setup to fail", func() bool {
				track.WriteRTP(&rtp.Packet{Payload: make([]byte, 160)})
				c.talkMu.Lock()
				defer c.talkMu.Unlock()
				wait = time.Until(c.talkRetryAt)
				return wait > 0
			})
			if wait < tc.delay-3*time.Second || wait > tc.delay {
				t.Fatalf("next attempt in %s, want %s", wait.Round(time.Second), tc.delay)
			}
		})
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

	_ = c.Close()
	c.talkMu.Lock()
	open := c.talkSession != nil
	c.talkMu.Unlock()
	if open {
		t.Fatal("Close() left the talk session open")
	}
}

// Battery cameras ask message 234 and hang up when it goes unanswered.
func TestCameraKeepAliveIsAnswered(t *testing.T) {
	cam := newFakeCamera(t)
	cam.keepAlive = true

	dialFake(t, cam, "main")

	eventually(t, "keep-alive answer", func() bool { return len(cam.received(234)) > 0 })

	answers := cam.received(234)
	answer := answers[0]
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
