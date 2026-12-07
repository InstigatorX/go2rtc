package baichuan

import (
	"context"
	"fmt"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// variables only so that tests can shorten them
var (
	pingInterval = 5 * time.Second
	// idleTimeout closes a connection the camera has sent nothing on while
	// something was due: a preview is running, or the camera is one that
	// answers pings. Any message counts, so a camera that ignores pings but
	// keeps streaming stays connected.
	idleTimeout = 20 * time.Second
)

const (
	udpKeepAliveInterval = 500 * time.Millisecond
	// writeTimeout bounds a TCP write to a camera that stopped reading.
	writeTimeout = 10 * time.Second
	// dropLogInterval limits how often dropped messages are reported.
	dropLogInterval = 5 * time.Second
)

// Client is a Baichuan connection that supports TCP and local UID/UDP transport.
type Client struct {
	cfg       Config
	transport ioReadWriteCloser
	isUDP     bool

	sendMu sync.Mutex
	seqMu  sync.Mutex
	msgNum uint16

	stateMu       sync.RWMutex
	mode          EncryptionMode
	aesKey        [16]byte
	hasAESKey     bool
	binaryMu      sync.RWMutex
	binaryMsgNums map[uint16]struct{}
	binaryOrder   []uint16

	loginMu  sync.Mutex
	loggedIn bool

	pendingMu sync.Mutex
	pending   map[pendingKey]chan *Message

	subMu sync.RWMutex
	subs  map[uint32]map[chan *Message]*subscription

	closed    chan struct{}
	closeOnce sync.Once
	closeErr  closeState
	wg        sync.WaitGroup

	// lastRecv is when the last message arrived, as time since created. A
	// duration, so a step of the wall clock neither closes the connection
	// nor hides its silence.
	created  time.Time
	lastRecv atomic.Int64
	// previews counts running previews and pingAnswered records that the
	// camera replies to pings: either one means silence is a fault.
	previews     atomic.Int32
	pingAnswered atomic.Bool

	keepAliveOnce sync.Once
}

// subscription is the state readLoop keeps for one Subscribe channel.
type subscription struct {
	// gap is set while messages for this subscriber are being dropped.
	// Only readLoop touches it.
	gap bool
}

type ioReadWriteCloser interface {
	Read([]byte) (int, error)
	Write([]byte) (int, error)
	Close() error
}

// Dial opens a Baichuan connection over TCP or local UID/UDP.
func Dial(ctx context.Context, cfg Config) (*Client, error) {
	cfg = cfg.normalized()

	var (
		transport ioReadWriteCloser
		isUDP     bool
		err       error
	)

	switch {
	case cfg.Host != "":
		address := cfg.Host
		if _, _, splitErr := net.SplitHostPort(address); splitErr != nil {
			address = net.JoinHostPort(cfg.Host, strconv.Itoa(cfg.Port))
		}

		var conn net.Conn
		dialer := net.Dialer{Timeout: cfg.Timeout}
		conn, err = dialer.DialContext(ctx, "tcp", address)
		if err != nil {
			return nil, err
		}
		transport = conn

	case cfg.UID != "":
		transport, err = dialUIDLocal(ctx, cfg.UID, cfg.Timeout)
		if err != nil {
			return nil, err
		}
		isUDP = true

	default:
		return nil, fmt.Errorf("either host or uid must be set")
	}

	client := &Client{
		cfg:       cfg,
		transport: transport,
		isUDP:     isUDP,
		// AES is the default until the camera names something else in its
		// nonce reply; login itself never goes above BC (see cipherFor).
		mode:          EncryptionAES,
		binaryMsgNums: make(map[uint16]struct{}),
		binaryOrder:   make([]uint16, 0, 64),
		pending:       make(map[pendingKey]chan *Message),
		subs:          make(map[uint32]map[chan *Message]*subscription),
		closed:        make(chan struct{}),
	}

	client.created = time.Now()
	client.touch()

	client.wg.Add(1)
	go client.readLoop()
	return client, nil
}

func (c *Client) logf(format string, args ...any) {
	if c.cfg.Logf != nil {
		c.cfg.Logf(format, args...)
	}
}

func (c *Client) readLoop() {
	defer c.wg.Done()

	var dropped int
	var droppedMsgID uint32
	var dropLogged time.Time

	type target struct {
		ch  chan *Message
		sub *subscription
	}
	var targets []target

	for {
		msg, err := c.readMessage()
		if err != nil {
			c.shutdown(err)
			return
		}

		c.touch()

		if msg.Header.MsgID == msgIDPing {
			c.pingAnswered.Store(true)
		}
		// Battery cameras ask whether the client is still there and end the
		// session when nobody answers.
		// Only its requests are answered: a reply to the keep-alive this
		// client sends over UDP comes back under the same id.
		if msg.Header.MsgID == msgIDUDPKeepAlive && msg.Header.ResponseCode == 0 {
			_ = c.writeRequest(request{
				MsgID:        msgIDUDPKeepAlive,
				ChannelID:    msg.Header.ChannelID,
				StreamType:   msg.Header.StreamType,
				MsgNum:       msg.Header.MsgNum,
				Class:        classModernWithOffset,
				ResponseCode: 200,
			})
		}

		c.pendingMu.Lock()
		respCh := c.pending[pendingKey{msgID: msg.Header.MsgID, msgNum: msg.Header.MsgNum}]
		c.pendingMu.Unlock()
		if respCh != nil {
			// Only the first message is the response. A preview keeps sending
			// media under the same msg_num, which subscribers receive below.
			select {
			case respCh <- msg:
			default:
			}
		}

		c.subMu.RLock()
		targets = targets[:0]
		for ch, sub := range c.subs[msg.Header.MsgID] {
			targets = append(targets, target{ch, sub})
		}
		c.subMu.RUnlock()
		for _, t := range targets {
			out := msg
			if t.sub.gap {
				// tell the subscriber that this message does not follow
				// the one it got before
				marked := *msg
				marked.Gap = true
				out = &marked
			}
			select {
			case t.ch <- out:
				t.sub.gap = false
			default:
				t.sub.gap = true
				dropped++
				droppedMsgID = msg.Header.MsgID
			}
		}
		// or the queue of a subscriber that left stays reachable from here
		clear(targets)

		if dropped > 0 && time.Since(dropLogged) > dropLogInterval {
			c.logf("subscriber queue full, dropped %d messages (last msgID=%d)", dropped, droppedMsgID)
			dropped = 0
			dropLogged = time.Now()
		}
	}
}

func (c *Client) shutdown(err error) {
	c.closeOnce.Do(func() {
		c.closeErr.set(err)
		close(c.closed)
		_ = c.transport.Close()
	})
}

// Close terminates the Baichuan connection.
func (c *Client) Close() error {
	c.shutdown(context.Canceled)
	c.wg.Wait()
	return nil
}

// Err returns the terminal client error, if any.
func (c *Client) Err() error {
	return c.closeErr.get()
}

// Done reports when the underlying connection has terminated.
func (c *Client) Done() <-chan struct{} {
	return c.closed
}

// Login negotiates the nonce, derives AES if needed, and authenticates.
func (c *Client) Login(ctx context.Context) error {
	c.loginMu.Lock()
	defer c.loginMu.Unlock()

	if c.loggedIn {
		return nil
	}

	nonceResp, err := c.sendRequest(ctx, request{
		MsgID: msgIDLogin,
		Class: classLegacy,
	})
	if err != nil {
		return fmt.Errorf("request nonce: %w", err)
	}

	nonce, err := parseNonce(nonceResp.XML)
	if err != nil {
		snippet := nonceResp.XML
		if len(snippet) > 160 {
			snippet = snippet[:160]
		}
		return fmt.Errorf(
			"parse nonce: %w (response_code=%#x class=%#x xml_prefix=%q)",
			err,
			nonceResp.Header.ResponseCode,
			nonceResp.Header.Class,
			snippet,
		)
	}

	c.stateMu.Lock()
	c.aesKey = DeriveAESKey(nonce, c.cfg.Password)
	c.hasAESKey = true
	c.stateMu.Unlock()

	loginXML, err := buildLoginXML(MD5Modern(c.cfg.Username+nonce), MD5Modern(c.cfg.Password+nonce))
	if err != nil {
		return err
	}

	if _, err := c.sendRequest(ctx, request{
		MsgID: msgIDLogin,
		Class: classModernWithOffset,
		Body:  loginXML,
	}); err != nil {
		return fmt.Errorf("login failed: %w", err)
	}

	c.loggedIn = true

	c.keepAliveOnce.Do(func() {
		c.wg.Add(1)
		go c.keepAliveLoop()
	})

	return nil
}

func (c *Client) keepAliveLoop() {
	defer c.wg.Done()

	interval, msgID := pingInterval, uint32(msgIDPing)
	if c.isUDP {
		interval, msgID = udpKeepAliveInterval, msgIDUDPKeepAlive
	}

	ticker := time.NewTicker(interval)
	defer ticker.Stop()

	for {
		// The first one goes out at once: its answer is what tells that
		// this camera answers pings at all.
		_ = c.sendNoReply(request{
			MsgID: msgID,
			Class: classModernWithOffset,
		})

		select {
		case <-ticker.C:
			// The reply only matters as traffic: a camera that answers with an
			// error status, or keeps streaming without answering, is alive.
			// With no preview running, a camera that does not answer pings
			// has nothing to say, and silence proves nothing. Such a TCP
			// connection ends when the system gives up resending the pings;
			// a UID session through the silence limit of its transport.
			expecting := c.previews.Load() > 0 || c.pingAnswered.Load()
			if idle := c.idle(); expecting && idle > idleTimeout {
				c.shutdown(fmt.Errorf("no data from camera for %s", idle.Round(time.Second)))
				return
			}
		case <-c.closed:
			return
		}
	}
}

// touch records that the camera sent something just now.
func (c *Client) touch() {
	c.lastRecv.Store(int64(time.Since(c.created)))
}

// idle is how long the camera has sent nothing.
func (c *Client) idle() time.Duration {
	return time.Since(c.created) - time.Duration(c.lastRecv.Load())
}

// Subscribe attaches a best-effort fanout listener for a given msg_id.
func (c *Client) Subscribe(msgID uint32) (<-chan *Message, func()) {
	ch := make(chan *Message, 4096)

	c.subMu.Lock()
	if c.subs[msgID] == nil {
		c.subs[msgID] = make(map[chan *Message]*subscription)
	}
	c.subs[msgID][ch] = &subscription{}
	c.subMu.Unlock()

	var once sync.Once
	return ch, func() {
		once.Do(func() {
			c.subMu.Lock()
			if subs := c.subs[msgID]; subs != nil {
				delete(subs, ch)
				if len(subs) == 0 {
					delete(c.subs, msgID)
				}
			}
			c.subMu.Unlock()
		})
	}
}

// StartPreview starts live media streaming and returns a parsed bcmedia reader.
func (c *Client) StartPreview(ctx context.Context, channel uint8, stream Stream) (*MediaReader, error) {
	if err := c.Login(ctx); err != nil {
		return nil, err
	}

	streamType, handle := streamParams(stream)
	body, err := buildPreviewXML(channel, handle, stream)
	if err != nil {
		return nil, err
	}

	sub, unsubscribe := c.Subscribe(msgIDVideo)
	if _, err := c.sendRequest(ctx, request{
		MsgID:      msgIDVideo,
		ChannelID:  channel,
		StreamType: streamType,
		Class:      classModernWithOffset,
		Body:       body,
	}); err != nil {
		unsubscribe()
		return nil, err
	}

	packets := make(chan MediaPacket, 1024)
	stop := make(chan struct{})

	reader := &MediaReader{
		Packets: packets,
		client:  c,
		channel: channel,
		stream:  stream,
		stop:    stop,
	}
	var stopOnce sync.Once
	reader.stopOnce = func() {
		stopOnce.Do(func() {
			close(stop)
		})
	}

	// the idle check starts counting from here, not from the last message
	// of a session that so far had nothing to send
	c.touch()
	c.previews.Add(1)

	c.wg.Add(1)
	go func() {
		defer c.wg.Done()
		defer unsubscribe()
		defer close(packets)
		defer c.previews.Add(-1)

		var parser MediaParser
		var parseErrs int
		var parseErrLogged time.Time
		for {
			select {
			case <-c.closed:
				return
			case <-stop:
				return
			case msg := <-sub:
				if msg == nil {
					continue
				}
				if msg.Gap {
					// Messages were dropped before this one, possibly the
					// start of a packet whose rest is still to come.
					parser.Gap()
				}
				if !msg.Binary || len(msg.Payload) == 0 {
					continue
				}

				if msg.Header.ChannelID != channel || msg.Header.StreamType != streamType {
					continue
				}

				// Skip pure keepalive messages (which do not carry media frames).
				// Legitimate media packets always have a payload size > 8 bytes,
				// whereas pure keepalive packets only carry a 4-byte check value.
				// Rare large keepalives (due to MsgNum collision marking them as
				// binary) will be caught by the self-healing parser reset below.
				if len(msg.XML) > 0 && strings.Contains(msg.XML, "checkPos") && len(msg.Payload) <= 8 {
					continue
				}

				// The extension declares binaryData on the first message of a
				// media packet, which lets the parser drop a packet that lost
				// one of its messages instead of gluing the next one onto it.
				startsPacket := msg.ExtensionMeta != nil && msg.ExtensionMeta.BinaryData != nil &&
					*msg.ExtensionMeta.BinaryData == 1

				// The parser recovers on its own: after bad bytes it waits for
				// the next packet start, so an error costs frames, not the
				// connection.
				parsed, err := parser.AppendMessage(msg.Payload, startsPacket)
				if err != nil {
					parseErrs++
					if time.Since(parseErrLogged) > dropLogInterval {
						c.logf("bcmedia: %v (%d since the last report)", err, parseErrs)
						parseErrs = 0
						parseErrLogged = time.Now()
					}
				}

				for _, packet := range parsed {
					select {
					case packets <- packet:
					case <-c.closed:
						return
					case <-stop:
						return
					}
				}
			}
		}
	}()

	return reader, nil
}

// StopPreview tells the camera to stop sending preview packets for a stream.
func (c *Client) StopPreview(ctx context.Context, channel uint8, stream Stream) error {
	if err := c.Login(ctx); err != nil {
		return err
	}

	streamType, handle := streamParams(stream)
	body, err := buildStopPreviewXML(channel, handle)
	if err != nil {
		return err
	}

	resp, err := c.sendRequest(ctx, request{
		MsgID:      msgIDVideoStop,
		ChannelID:  channel,
		StreamType: streamType,
		Class:      classModernWithOffset,
		Body:       body,
	})
	if err != nil {
		if _, ok := err.(*StatusError); ok {
			return err
		}
		return nil
	}

	return resp.success()
}

func (c *Client) sendRequest(ctx context.Context, req request) (*Message, error) {
	msg, err := c.roundTripRequest(ctx, req)
	if err != nil {
		return nil, err
	}
	if err := msg.success(); err != nil {
		return nil, err
	}
	return msg, nil
}

func (c *Client) roundTripRequest(ctx context.Context, req request) (*Message, error) {
	req.MsgNum = c.reserveMessageNumber()
	return c.roundTripRequestWithReservedMsgNum(ctx, req)
}

func (c *Client) roundTripRequestWithReservedMsgNum(ctx context.Context, req request) (*Message, error) {
	key := pendingKey{msgID: req.MsgID, msgNum: req.MsgNum}
	responseCh := make(chan *Message, 1)

	c.pendingMu.Lock()
	c.pending[key] = responseCh
	c.pendingMu.Unlock()
	defer func() {
		c.pendingMu.Lock()
		delete(c.pending, key)
		c.pendingMu.Unlock()
	}()

	if err := c.writeRequest(req); err != nil {
		return nil, err
	}

	select {
	case msg := <-responseCh:
		return msg, nil
	case <-c.closed:
		if err := c.closeErr.get(); err != nil {
			return nil, err
		}
		return nil, context.Canceled
	case <-ctx.Done():
		return nil, ctx.Err()
	}
}

func (c *Client) sendNoReply(req request) error {
	req.MsgNum = c.reserveMessageNumber()
	return c.writeRequest(req)
}

func (c *Client) writeRequest(req request) error {
	payload := c.encodeRequest(req)

	c.sendMu.Lock()
	defer c.sendMu.Unlock()

	if conn, ok := c.transport.(net.Conn); ok {
		_ = conn.SetWriteDeadline(time.Now().Add(writeTimeout))
	}
	if _, err := c.transport.Write(payload); err != nil {
		// a failed or partial write leaves the message framing broken
		c.shutdown(err)
		return err
	}
	return nil
}

func (c *Client) reserveMessageNumber() uint16 {
	c.seqMu.Lock()
	defer c.seqMu.Unlock()
	msgNum := c.msgNum
	c.msgNum++
	return msgNum
}

// cipherFor returns the cipher for a message. Login is exchanged before both
// sides hold the AES key, so it never goes above the BC cipher.
func (c *Client) cipherFor(msgID uint32) (EncryptionMode, [16]byte, bool) {
	c.stateMu.RLock()
	defer c.stateMu.RUnlock()

	mode := c.mode
	if mode == EncryptionAES && (msgID == msgIDLogin || !c.hasAESKey) {
		mode = EncryptionBC
	}
	return mode, c.aesKey, c.hasAESKey
}

// setNegotiatedEncryption stores the cipher the camera chose in its nonce
// reply. It stays in force for the whole session: a camera that answers 0x01
// never switches to AES.
func (c *Client) setNegotiatedEncryption(code uint16) {
	c.stateMu.Lock()
	defer c.stateMu.Unlock()

	switch byte(code) { //#nosec G115
	case 0x00:
		c.mode = EncryptionNone
	case 0x01:
		c.mode = EncryptionBC
	default: // 0x02, 0x03, 0x12
		c.mode = EncryptionAES
	}
}

func streamParams(stream Stream) (uint8, uint32) {
	switch stream {
	case StreamSub:
		return 1, 256
	case StreamExtern:
		return 2, 1024
	default:
		return 0, 0
	}
}
