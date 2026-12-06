package baichuan

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"strings"
	"testing"
	"time"
)

// newPipeClient returns a client that reads from a pipe, and the camera's end
// of it. Nothing is encrypted and nobody has logged in.
func newPipeClient(t *testing.T) (*Client, net.Conn) {
	t.Helper()

	ours, theirs := net.Pipe()
	c := &Client{
		transport:     ours,
		mode:          EncryptionNone,
		binaryMsgNums: make(map[uint16]struct{}),
		pending:       make(map[pendingKey]chan *Message),
		subs:          make(map[uint32]map[chan *Message]*subscription),
		closed:        make(chan struct{}),
	}
	c.created = time.Now()
	c.wg.Add(1)
	go c.readLoop()
	t.Cleanup(func() {
		_ = theirs.Close()
		_ = c.Close()
	})
	return c, theirs
}

// cameraMessage is an empty modern message.
func cameraMessage(msgID uint32, msgNum uint16, code uint16) []byte {
	b := make([]byte, 24)
	binary.LittleEndian.PutUint32(b[0:], magicHeader)
	binary.LittleEndian.PutUint32(b[4:], msgID)
	binary.LittleEndian.PutUint16(b[14:], msgNum)
	binary.LittleEndian.PutUint16(b[16:], code)
	binary.LittleEndian.PutUint16(b[18:], classModernWithOffset)
	return b
}

// answerRequests plays the camera: every request gets an empty reply with
// status 200.
func answerRequests(camera net.Conn) {
	for {
		header := make([]byte, 24)
		if _, err := io.ReadFull(camera, header); err != nil {
			return
		}
		body := make([]byte, binary.LittleEndian.Uint32(header[8:]))
		if _, err := io.ReadFull(camera, body); err != nil {
			return
		}
		msgID := binary.LittleEndian.Uint32(header[4:])
		if msgID == msgIDPing {
			continue // this camera does not answer pings
		}
		reply := cameraMessage(msgID, binary.LittleEndian.Uint16(header[14:]), 200)
		go func() { _, _ = camera.Write(reply) }()
	}
}

func recvMessage(t *testing.T, sub <-chan *Message) *Message {
	t.Helper()
	select {
	case msg := <-sub:
		return msg
	case <-time.After(5 * time.Second):
		t.Fatal("no message from the client's read loop")
		return nil
	}
}

// A subscriber that falls behind loses messages. The first one it gets after
// that has to say so, or a media parser would join two unrelated packets.
func TestSubscriberIsToldAboutDroppedMessages(t *testing.T) {
	c, camera := newPipeClient(t)

	sub, unsubscribe := c.Subscribe(msgIDVideo)
	defer unsubscribe()

	// Fill the queue and then some. A write to the pipe returns once the
	// client has read it, so every message but the last has been handled.
	const overflow = 5
	total := cap(sub) + overflow
	_ = camera.SetWriteDeadline(time.Now().Add(10 * time.Second))
	for i := 0; i < total; i++ {
		if _, err := camera.Write(cameraMessage(msgIDVideo, uint16(i), 200)); err != nil {
			t.Fatal(err)
		}
	}

	for i := 0; i < cap(sub); i++ {
		msg := recvMessage(t, sub)
		if msg.Gap || msg.Header.MsgNum != uint16(i) {
			t.Fatalf("message %d: msgNum=%d gap=%v, want an unmarked message %d", i, msg.Header.MsgNum, msg.Gap, i)
		}
	}

	// room again: the next message to arrive follows the dropped ones
	go func() {
		_, _ = camera.Write(cameraMessage(msgIDVideo, 9000, 200))
		_, _ = camera.Write(cameraMessage(msgIDVideo, 9001, 200))
	}()

	msg := recvMessage(t, sub)
	if !msg.Gap {
		t.Fatalf("message %d after %d dropped ones is not marked", msg.Header.MsgNum, overflow)
	}
	if int(msg.Header.MsgNum) < total-1 {
		t.Fatalf("message %d was delivered although the queue was full", msg.Header.MsgNum)
	}
	for msg.Header.MsgNum != 9001 {
		msg = recvMessage(t, sub)
		if msg.Gap {
			t.Fatalf("message %d is marked although nothing was dropped before it", msg.Header.MsgNum)
		}
	}
}

func shortenKeepAlive(t *testing.T) {
	t.Helper()
	oldPing, oldIdle := pingInterval, idleTimeout
	pingInterval, idleTimeout = 10*time.Millisecond, 100*time.Millisecond
	t.Cleanup(func() { pingInterval, idleTimeout = oldPing, oldIdle })
}

func startKeepAlive(c *Client, camera net.Conn) {
	go func() { _, _ = io.Copy(io.Discard, camera) }() // the camera reads the pings
	c.wg.Add(1)
	go c.keepAliveLoop()
}

func closedWithin(c *Client, d time.Duration) bool {
	select {
	case <-c.Done():
		return true
	case <-time.After(d):
		return false
	}
}

// A camera that streams nothing and does not answer pings is not dead: a
// talkback-only connection looks exactly like that.
func TestIdleConnectionWithoutPreviewStaysOpen(t *testing.T) {
	shortenKeepAlive(t)
	c, camera := newPipeClient(t)
	startKeepAlive(c, camera)

	if closedWithin(c, 4*idleTimeout) {
		t.Fatalf("connection closed although nothing was due: %v", c.Err())
	}
}

// A preview that goes silent is a fault, and only for as long as it runs.
func TestSilentPreviewClosesConnection(t *testing.T) {
	shortenKeepAlive(t)
	c, camera := newPipeClient(t)
	c.loggedIn = true
	go answerRequests(camera)
	c.wg.Add(1)
	go c.keepAliveLoop()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()

	reader, err := c.StartPreview(ctx, 0, StreamMain)
	if err != nil {
		t.Fatalf("StartPreview() error = %v", err)
	}
	reader.Close()
	if closedWithin(c, 4*idleTimeout) {
		t.Fatalf("connection closed although the preview was stopped: %v", c.Err())
	}

	if _, err := c.StartPreview(ctx, 0, StreamMain); err != nil {
		t.Fatalf("StartPreview() error = %v", err)
	}
	if !closedWithin(c, 20*idleTimeout) {
		t.Fatal("connection stayed open although the preview went silent")
	}
	if err := c.Err(); err == nil || !strings.Contains(err.Error(), "no data from camera") {
		t.Fatalf("Err() = %v, want the idle timeout", err)
	}
}

// Once a camera has answered a ping, its silence means something even with
// no preview running.
func TestCameraThatAnsweredPingsAndWentSilentClosesConnection(t *testing.T) {
	shortenKeepAlive(t)
	c, camera := newPipeClient(t)

	if _, err := camera.Write(cameraMessage(msgIDPing, 1, 200)); err != nil {
		t.Fatal(err)
	}
	startKeepAlive(c, camera)

	if !closedWithin(c, 20*idleTimeout) {
		t.Fatal("connection stayed open although the camera stopped answering pings")
	}
}

// The first ping does not wait for the interval: its answer is what arms the
// idle check on a connection without a preview.
func TestFirstPingIsSentAtOnce(t *testing.T) {
	old := pingInterval
	pingInterval = time.Hour
	t.Cleanup(func() { pingInterval = old })

	c, camera := newPipeClient(t)
	c.wg.Add(1)
	go c.keepAliveLoop()

	_ = camera.SetReadDeadline(time.Now().Add(5 * time.Second))
	header := make([]byte, 24)
	if _, err := io.ReadFull(camera, header); err != nil {
		t.Fatalf("no ping from the client: %v", err)
	}
	if msgID := binary.LittleEndian.Uint32(header[4:]); msgID != msgIDPing {
		t.Fatalf("first message = %d, want the ping (%d)", msgID, msgIDPing)
	}
}
