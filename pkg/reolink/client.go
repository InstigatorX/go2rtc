package reolink

import (
	"context"
	"encoding/binary"
	"errors"
	"fmt"
	"net"
	"net/url"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/baichuan"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/pcm"
	"github.com/rs/zerolog"
)

var Log = zerolog.Nop()

// audioSeen remembers the sources that have sent audio, so that a reconnect
// waits longer for it before it sets the stream up without.
var audioSeen sync.Map

const (
	// talkRetryDelay is the pause after a talk setup that failed in passing,
	// talkUnsupportedDelay after the camera said it will not do talkback.
	talkRetryDelay       = 10 * time.Second
	talkUnsupportedDelay = time.Minute
)

type Client struct {
	core.Listener

	url     *url.URL
	bc      *baichuan.Client
	stream  baichuan.Stream
	channel uint8

	videoEnabled       bool
	audioEnabled       bool
	backchannelEnabled bool

	medias    []*core.Media
	receivers []*core.Receiver
	sender    *core.Sender

	// mu guards receivers, reader, done and wake, which Start, GetTrack
	// and Close touch from different goroutines
	mu        sync.Mutex
	reader    *baichuan.MediaReader
	done      chan struct{}
	wake      chan struct{}
	closeOnce sync.Once

	talkSession *baichuan.TalkSession
	talkEncoder *baichuan.ADPCMEncoder
	pcmBuf      []int16

	recv int
	send int

	// probeBuf holds what Probe read from the keyframe on, for Start to
	// replay; probeBufAt is when that keyframe arrived
	probeBuf       []baichuan.MediaPacket
	probeBufBytes  int
	probeBufFrames int
	probeBufAt     time.Time
	// rawAAC is set when the camera sends AAC frames without ADTS headers
	rawAAC bool
	// noAudioMedia is set when Probe found no audio although it was wanted
	noAudioMedia    bool
	lateAudioLogged bool

	videoTimestamps timestampUnwrapper
	videoRTP        rtpTimestampGuard

	audioSamples uint64
	audioRTP     rtpTimestampGuard
	adpcmDecoder *baichuan.ADPCMDecoder

	baseTicks   uint64
	baseTime    time.Time
	baseSet     bool
	lastVideoUS uint64

	talkMu    sync.Mutex
	talkTimer *time.Timer
	talkSetup bool
	// talkRetryAt holds off the next attempt after a failed talk setup, so a
	// camera that refuses is not asked again for every audio packet
	talkRetryAt time.Time
	closed      bool

	lastWriteTime time.Time
}

func Dial(rawURL string) (*Client, error) {
	c, cfg, err := parseSource(rawURL)
	if err != nil {
		return nil, err
	}

	ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
	defer cancel()

	bc, err := baichuan.Dial(ctx, cfg)
	if err != nil {
		return nil, err
	}

	if err := bc.Login(ctx); err != nil {
		bc.Close()
		return nil, err
	}

	c.bc = bc

	return c, nil
}

// parseSource reads what a source URL says, without connecting.
func parseSource(rawURL string) (*Client, baichuan.Config, error) {
	cfg := baichuan.Config{
		Timeout: core.ConnDialTimeout,
	}

	u, err := url.Parse(rawURL)
	if err != nil {
		return nil, cfg, err
	}

	c := &Client{url: u}

	off := func(name string) bool {
		v := u.Query().Get(name)
		return v == "0" || v == "false"
	}
	c.videoEnabled = !off("video")
	c.audioEnabled = !off("audio")
	c.backchannelEnabled = !off("backchannel")

	if u.User != nil {
		cfg.Username = u.User.Username()
		cfg.Password, _ = u.User.Password()
	}

	host := u.Hostname()
	if host == "" {
		return nil, cfg, errors.New("reolink: host or UID is missing")
	}

	if portStr := u.Port(); portStr != "" {
		p, err := strconv.Atoi(portStr)
		if err != nil || p < 1 || p > 65535 {
			return nil, cfg, fmt.Errorf("reolink: invalid port %q", portStr)
		}
		cfg.Port = p
		cfg.Host = host // a UID is never followed by a port
	} else if isUID(host) {
		cfg.UID = host
	} else {
		cfg.Host = host
	}

	cfg.Logf = func(format string, args ...any) {
		c.logDebug("baichuan: "+format, args...)
	}

	// parsing stream name
	c.stream = baichuan.StreamMain
	path := strings.TrimPrefix(u.Path, "/")
	if strings.EqualFold(path, "sub") || strings.EqualFold(path, "substream") {
		c.stream = baichuan.StreamSub
	} else if strings.EqualFold(path, "extern") || strings.EqualFold(path, "ext") {
		c.stream = baichuan.StreamExtern
	}

	// channel
	if chStr := u.Query().Get("channel"); chStr != "" {
		ch, err := strconv.ParseUint(chStr, 10, 8)
		if err != nil {
			return nil, cfg, fmt.Errorf("reolink: invalid channel %q", chStr)
		}
		c.channel = uint8(ch)
	}

	return c, cfg, nil
}

// isUID tells a camera UID from a host name. A UID is 16 letters and digits
// (the README example is 9527000000000000); anything with a dot or a colon,
// and anything of another length, is an address.
func isUID(host string) bool {
	if len(host) != 16 || net.ParseIP(host) != nil {
		return false
	}
	digits := 0
	for _, r := range host {
		switch {
		case r >= '0' && r <= '9':
			digits++
		case r >= 'a' && r <= 'z', r >= 'A' && r <= 'Z':
		default:
			return false
		}
	}
	return digits > 0
}

// doneCh is closed by Close. It is created on demand so a zero Client works.
func (c *Client) doneCh() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.done == nil {
		c.done = make(chan struct{})
	}
	return c.done
}

// wakeCh receives when a track is added, for a Start that is waiting because
// there were none.
func (c *Client) wakeCh() chan struct{} {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.wake == nil {
		c.wake = make(chan struct{}, 1)
	}
	return c.wake
}

// tracks returns the receivers. The slice is never changed once handed out.
func (c *Client) tracks() []*core.Receiver {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.receivers
}

// audioKey names this source in audioSeen.
func (c *Client) audioKey() string {
	if c.url == nil {
		return ""
	}
	return fmt.Sprintf("%s/%s/%d", c.url.Host, c.stream, c.channel)
}

func (c *Client) setReader(reader *baichuan.MediaReader) {
	c.mu.Lock()
	c.reader = reader
	c.mu.Unlock()
}

// takeReader hands over the preview reader, leaving none behind, so it is
// stopped exactly once.
func (c *Client) takeReader() *baichuan.MediaReader {
	c.mu.Lock()
	defer c.mu.Unlock()
	reader := c.reader
	c.reader = nil
	return reader
}

func (c *Client) Close() error {
	c.talkMu.Lock()
	c.closed = true
	if c.talkTimer != nil {
		c.talkTimer.Stop()
	}
	if c.talkSession != nil {
		ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
		_ = c.talkSession.Close(ctx)
		cancel()
		c.talkSession = nil
	}
	c.talkMu.Unlock()

	done := c.doneCh()
	c.closeOnce.Do(func() { close(done) })

	// stopping the preview is what makes the camera release the stream
	if reader := c.takeReader(); reader != nil {
		reader.Close()
	}
	if c.bc != nil {
		return c.bc.Close()
	}
	return nil
}

func (c *Client) AddTrack(media *core.Media, codec *core.Codec, track *core.Receiver) error {
	if c.sender == nil {
		var transcoder func([]byte) []byte

		c.sender = core.NewSender(media, codec)
		c.sender.Handler = func(packet *core.Packet) {
			// opening the talk session takes 1-2s: don't block (and queue
			// audio) here, open it in background and drop audio until ready
			if !c.talkMu.TryLock() {
				return
			}
			defer c.talkMu.Unlock()

			if c.closed {
				return
			}

			if c.talkSession == nil {
				if !c.talkSetup && !time.Now().Before(c.talkRetryAt) {
					c.talkSetup = true
					go func() {
						c.talkMu.Lock()
						defer c.talkMu.Unlock()
						c.talkSetup = false
						if c.closed {
							return
						}
						if err := c.SetupBackchannel(); err != nil {
							// A camera without a speaker refuses every time, and
							// audio keeps arriving at 50 packets a second.
							delay := talkRetryDelay
							var unsupported *baichuan.UnsupportedTalkError
							if errors.As(err, &unsupported) {
								delay = talkUnsupportedDelay
							}
							c.talkRetryAt = time.Now().Add(delay)
							c.logDebugErr(err, "talkback setup failed, next attempt in %s", delay)
							return
						}
						c.pcmBuf = c.pcmBuf[:0]
					}()
				}
				return
			}

			if c.talkTimer != nil {
				c.talkTimer.Stop()
			}
			c.talkTimer = time.AfterFunc(5*time.Second, func() {
				c.talkMu.Lock()
				defer c.talkMu.Unlock()
				if c.talkSession != nil {
					c.logDebug("closing idle talkback session")
					ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
					_ = c.talkSession.Close(ctx)
					cancel()
					c.talkSession = nil
					c.talkEncoder = nil
				}
			})

			if transcoder == nil {
				targetCodec := &core.Codec{
					Name:      core.CodecPCML,
					ClockRate: uint32(c.talkSession.SampleRate()),
				}
				transcoder = pcm.Transcode(targetCodec, codec)
			}

			pcmBytes := transcoder(packet.Payload)
			n := len(pcmBytes) &^ 1
			for i := 0; i < n; i += 2 {
				sample := int16(binary.LittleEndian.Uint16(pcmBytes[i : i+2]))
				c.pcmBuf = append(c.pcmBuf, sample)
			}

			samplesPerBlock := c.talkSession.SamplesPerBlock()
			for len(c.pcmBuf) >= samplesPerBlock {
				block := c.pcmBuf[:samplesPerBlock]
				c.pcmBuf = c.pcmBuf[samplesPerBlock:]

				if adpcmBlock, err := c.talkEncoder.EncodeBlock(block); err == nil {
					_ = c.talkSession.WriteADPCMBlock(context.Background(), adpcmBlock)
					c.send += len(adpcmBlock)
				}
			}
		}
	}

	c.sender.HandleRTP(track)
	return nil
}

func (c *Client) SetupBackchannel() error {
	if !c.backchannelEnabled {
		return errors.New("reolink: talkback is disabled")
	}
	if c.closed {
		return errors.New("reolink: client is closed")
	}

	ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
	defer cancel()

	session, err := c.bc.StartTalk(ctx, c.channel)
	if err != nil {
		return err
	}
	c.talkSession = session
	c.talkEncoder = &baichuan.ADPCMEncoder{}
	return nil
}

func (c *Client) host() string {
	if c.url == nil {
		return ""
	}
	return c.url.Hostname()
}

func (c *Client) logDebug(msg string, args ...any) {
	Log.Debug().Msgf("[reolink] [%s:%d:%s] "+msg, append([]any{c.host(), c.channel, c.stream}, args...)...)
}

func (c *Client) logDebugErr(err error, msg string, args ...any) {
	Log.Debug().Err(err).Msgf("[reolink] [%s:%d:%s] "+msg, append([]any{c.host(), c.channel, c.stream}, args...)...)
}

func (c *Client) logWarn(msg string, args ...any) {
	Log.Warn().Msgf("[reolink] [%s:%d:%s] "+msg, append([]any{c.host(), c.channel, c.stream}, args...)...)
}
