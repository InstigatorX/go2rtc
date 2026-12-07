package reolink

import (
	"context"
	"encoding/json"
	"fmt"
	"time"

	"github.com/AlexxIT/go2rtc/pkg/aac"
	"github.com/AlexxIT/go2rtc/pkg/baichuan"
	"github.com/AlexxIT/go2rtc/pkg/core"
	"github.com/AlexxIT/go2rtc/pkg/h264"
	"github.com/AlexxIT/go2rtc/pkg/h264/annexb"
	"github.com/AlexxIT/go2rtc/pkg/h265"
	"github.com/pion/rtp"
)

func (c *Client) GetMedias() []*core.Media {
	return c.medias
}

const (
	// probeTimeout is longer than core.ProbeTimeout (5s) because long-GOP
	// cameras (e.g. Trackmix) have 2-4s keyframe intervals, and any packet drop
	// or missing VPS/SPS can require waiting for a second keyframe.
	probeTimeout = 10 * time.Second
	// probeAudioGraceKnown is how long Probe waits for audio from a source
	// that has sent audio before, in place of probeAudioGrace: consumers
	// that are already connected lose the track for good if a reconnect
	// comes up without it.
	probeAudioGraceKnown = 4 * time.Second
	// probeBufferLimit and probeBufferFrames bound what Probe keeps for Start.
	probeBufferLimit  = 32 << 20
	probeBufferFrames = 40
	// startBurstFrames and startBurstAudio bound what Start hands out in one
	// burst: what Probe kept, and what has arrived since. It has to fit the
	// queues of a consumer, 64 video frames and 128 audio packets. Probe
	// stops well short of that, so that a few frames more do not void it.
	startBurstFrames = 56
	startBurstAudio  = 96
)

// probeAudioGrace is how long Probe keeps waiting for audio once it has the
// video codec. A camera with audio sends a frame every 64 ms, so one that is
// still silent after this has its microphone off or has none. A variable only
// so that tests can take it out of the picture.
var probeAudioGrace = time.Second

func (c *Client) Probe() error {
	c.logDebug("probing stream")

	var vcodec, acodec *core.Codec

	// A talkback-only source has nothing to learn from the stream, and asking
	// for it would make the camera send video that nobody reads.
	if c.videoEnabled || c.audioEnabled {
		ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
		reader, err := c.bc.StartPreview(ctx, c.channel, c.stream)
		cancel()
		if err != nil {
			return fmt.Errorf("reolink: start preview for probe failed: %w", err)
		}
		c.setReader(reader)

		if vcodec, acodec, err = c.probeCodecs(reader); err != nil {
			return err
		}

		if c.audioEnabled {
			if acodec != nil {
				audioSeen.Store(c.audioKey(), struct{}{})
			} else {
				audioSeen.Delete(c.audioKey())
				c.noAudioMedia = true
			}
		}
	}

	c.medias = []*core.Media{}

	if c.videoEnabled && vcodec != nil {
		c.medias = append(c.medias, &core.Media{
			Kind:      core.KindVideo,
			Direction: core.DirectionRecvonly,
			Codecs:    []*core.Codec{vcodec},
		})
	}

	if c.audioEnabled && acodec != nil {
		if acodec.Name == core.CodecAAC {
			acodec.PayloadType = core.PayloadTypeRAW
		}
		c.medias = append(c.medias, &core.Media{
			Kind:      core.KindAudio,
			Direction: core.DirectionRecvonly,
			Codecs:    []*core.Codec{acodec},
		})
	}

	if c.backchannelEnabled {
		c.medias = append(c.medias, &core.Media{
			Kind:      core.KindAudio,
			Direction: core.DirectionSendonly,
			Codecs: []*core.Codec{
				{Name: core.CodecPCMA, ClockRate: 8000},
				{Name: core.CodecPCMU, ClockRate: 8000},
				{Name: core.CodecPCML, ClockRate: 16000},
				{Name: core.CodecPCML, ClockRate: 8000},
			},
		})
	}

	vcodecName := "disabled"
	if vcodec != nil {
		vcodecName = vcodec.Name
	}
	c.logDebug("probe complete, video=%s audio=%v medias=%d", vcodecName, acodec != nil, len(c.medias))
	return nil
}

// probeCodecs reads the stream until the codecs are known. What follows the
// latest keyframe is kept in probeBuf, so the stream Start hands out begins at
// a keyframe without a hole after it.
func (c *Client) probeCodecs(reader *baichuan.MediaReader) (vcodec, acodec *core.Codec, err error) {
	var iframeTries int
	var audioGrace <-chan time.Time
	timeout := time.After(probeTimeout)

	// A source without video gets the longer wait as well: nothing is
	// replayed that could grow stale, and audio is all it is there for.
	grace := probeAudioGrace
	_, audioKnown := audioSeen.Load(c.audioKey())
	if audioKnown || !c.videoEnabled {
		grace = probeAudioGraceKnown
	}

	// skipping is set after the buffer overflowed: nothing is kept until
	// the next keyframe
	var skipping bool

	for (c.videoEnabled && vcodec == nil) || (c.audioEnabled && acodec == nil) {
		select {
		case <-timeout:
			if c.videoEnabled && vcodec == nil {
				return nil, nil, fmt.Errorf("reolink: probe timeout waiting for video iframe")
			}
			c.logDebug("probe timeout, proceeding with available codecs")
			return vcodec, acodec, nil

		case <-audioGrace:
			c.logDebug("no audio within %s, proceeding without it", grace)
			return vcodec, acodec, nil

		case packet, ok := <-reader.Packets:
			if !ok {
				if err := c.bc.Err(); err != nil {
					return nil, nil, err
				}
				return nil, nil, fmt.Errorf("reolink: stream closed during probe")
			}

			switch {
			case packet.Kind == baichuan.MediaPacketIFrame && c.videoEnabled && vcodec == nil:
				c.logDebug("probe got iframe codec=%s len=%d tries=%d", packet.Codec, len(packet.Data), iframeTries)
				iframeTries++
				vcodec = c.probeVideoCodec(packet, iframeTries >= 3)

			case packet.Kind == baichuan.MediaPacketIFrame && vcodec != nil:
				// Still waiting for audio. This keyframe is the better place
				// to start: less to replay, and closer to live.
				c.dropProbeBuffer()
				skipping = false

			case (packet.Kind == baichuan.MediaPacketAAC || packet.Kind == baichuan.MediaPacketADPCM) && c.audioEnabled && acodec == nil:
				acodec = c.probeAudioCodec(packet)
			}

			// The wait for audio starts once the stream is there: with the
			// keyframe, or with the first packet when video is not wanted.
			if audioGrace == nil && c.audioEnabled && acodec == nil && (vcodec != nil || !c.videoEnabled) {
				audioGrace = time.After(grace)
			}

			if vcodec == nil || skipping {
				continue
			}
			c.keepForStart(packet)
			if !c.probeBufferFull() {
				continue
			}
			if !audioKnown {
				// Another frame would not fit the burst. A camera that
				// has not sent audio by now is unlikely to have any.
				c.logDebug("probe buffer full, proceeding with available codecs")
				return vcodec, acodec, nil
			}
			// This source has audio, and losing the track is worse than a
			// stream that begins between two keyframes: go on waiting.
			c.dropProbeBuffer()
			skipping = true
		}
	}

	return vcodec, acodec, nil
}

func isVideo(packet baichuan.MediaPacket) bool {
	return packet.Kind == baichuan.MediaPacketIFrame || packet.Kind == baichuan.MediaPacketPFrame
}

// keepForStart saves a packet read during Probe for Start to replay.
func (c *Client) keepForStart(packet baichuan.MediaPacket) {
	c.probeBuf = append(c.probeBuf, packet)
	c.probeBufBytes += len(packet.Data)
	if isVideo(packet) {
		c.probeBufFrames++
	}
}

func (c *Client) probeBufferFull() bool {
	return c.probeBufFrames >= probeBufferFrames || c.probeBufBytes >= probeBufferLimit
}

func (c *Client) dropProbeBuffer() {
	c.probeBuf, c.probeBufBytes, c.probeBufFrames = nil, 0, 0
}

// startBurst returns what Start hands out at once: the packets Probe kept and
// those that have queued up since, from the latest keyframe on. When that is
// more than the queues of a consumer take, or holds no keyframe, nothing is
// handed out and the stream begins with what arrives next. withAudio says
// whether the audio in it is sent on at all.
func startBurst(packets []baichuan.MediaPacket, withAudio bool) []baichuan.MediaPacket {
	start := -1
	for i, packet := range packets {
		if packet.Kind == baichuan.MediaPacketIFrame {
			start = i
		}
	}
	if start < 0 {
		return nil
	}
	packets = packets[start:]

	var frames, audio int
	for _, packet := range packets {
		switch packet.Kind {
		case baichuan.MediaPacketIFrame, baichuan.MediaPacketPFrame:
			frames++
		case baichuan.MediaPacketAAC:
			audio++
		case baichuan.MediaPacketADPCM:
			// two samples to the byte, sent on in packets of 160
			audio += len(packet.Data)*2/160 + 1
		}
	}
	if frames > startBurstFrames || (withAudio && audio > startBurstAudio) {
		return nil
	}
	return packets
}

// replay hands out the burst a stream starts with.
func (c *Client) replay(burst []baichuan.MediaPacket, videoCount, audioCount *int) {
	for _, packet := range burst {
		c.processPacket(packet, videoCount, audioCount)
	}
	if *videoCount > 0 {
		// The burst went out in an instant but covers a stretch of the
		// stream. The wall clock has to stand where the video timeline
		// does, which is not the camera's own after a jump of its clock.
		c.baseTime = time.Now().Add(-time.Duration(c.guardedVideoUS()) * time.Microsecond)
	}
}

// probeVideoCodec builds the codec from a keyframe. It returns nil for a
// keyframe without parameter sets unless lastTry says to settle for a codec
// without them.
func (c *Client) probeVideoCodec(packet baichuan.MediaPacket, lastTry bool) *core.Codec {
	if packet.Codec == "H265" {
		nalus := splitAnnexB(packet.Data)
		nalus = filterH265DecodableNALs(nalus)
		nalus = reorderH265NALsForAccessUnit(nalus)

		var b []byte
		for _, n := range nalus {
			b = append(b, 0, 0, 0, 1)
			b = append(b, n...)
		}

		buf := annexb.EncodeToAVCC(b)
		if len(buf) >= 5 && h265.NALUType(buf) == h265.NALUTypeVPS {
			codec := h265.AVCCToCodec(buf)
			c.logDebug("probe H265 fmtp=%s", codec.FmtpLine)
			return codec
		}
		if !lastTry {
			c.logDebug("probe H265 iframe missing VPS, waiting for next one")
			return nil
		}
		c.logDebug("probe H265 iframe missing VPS, using bare codec")
		return &core.Codec{Name: core.CodecH265, ClockRate: 90000, PayloadType: core.PayloadTypeRAW}
	}

	buf := annexb.EncodeToAVCC(packet.Data)
	if len(buf) >= 5 && h264.NALUType(buf) == h264.NALUTypeSPS {
		codec := h264.AVCCToCodec(buf)
		c.logDebug("probe H264 fmtp=%s", codec.FmtpLine)
		return codec
	}
	if !lastTry {
		c.logDebug("probe H264 iframe missing SPS, waiting for next one")
		return nil
	}
	c.logDebug("probe H264 iframe missing SPS, using bare codec")
	return &core.Codec{Name: core.CodecH264, ClockRate: 90000, PayloadType: core.PayloadTypeRAW}
}

func (c *Client) probeAudioCodec(packet baichuan.MediaPacket) *core.Codec {
	if packet.Kind == baichuan.MediaPacketADPCM {
		c.logDebug("probe got ADPCM -> PCMA rate=8000 ch=1")
		return &core.Codec{
			Name:      core.CodecPCMA,
			ClockRate: 8000,
			Channels:  1,
		}
	}

	if aac.IsADTS(packet.Data) {
		codec := aac.ADTSToCodec(packet.Data)
		c.logDebug("probe got AAC (ADTS) rate=%d ch=%d fmtp=%s", codec.ClockRate, codec.Channels, codec.FmtpLine)
		return codec
	}

	// no header to read the format from: assume what these cameras use
	c.rawAAC = true
	config := aac.EncodeConfig(aac.TypeAACLC, 16000, 1, false)
	codec := aac.ConfigToCodec(config)
	c.logDebug("probe got AAC (raw) rate=%d", codec.ClockRate)
	return codec
}

func (c *Client) GetTrack(media *core.Media, codec *core.Codec) (*core.Receiver, error) {
	c.mu.Lock()
	for _, track := range c.receivers {
		if track.Codec == codec {
			c.mu.Unlock()
			return track, nil
		}
	}

	track := core.NewReceiver(media, codec)
	// appended to a copy: Start reads the slice it got from tracks() while
	// this runs
	c.receivers = append(c.receivers[:len(c.receivers):len(c.receivers)], track)
	c.mu.Unlock()

	// Start may be waiting because nobody wanted a track
	select {
	case c.wakeCh() <- struct{}{}:
	default:
	}

	return track, nil
}

func (c *Client) Start() error {
	c.mu.Lock()
	reader := c.reader
	c.mu.Unlock()

	c.logDebug("Start() called, receivers=%d reader=%v", len(c.tracks()), reader != nil)

	if len(c.tracks()) == 0 {
		// Only talkback is used. Stop the preview Probe started: nothing
		// reads it, and the camera would keep sending it regardless.
		if reader := c.takeReader(); reader != nil {
			reader.Close()
		}
		c.dropProbeBuffer()
		c.logDebug("no receivers, backchannel-only stream started")

		var disconnected <-chan struct{}
		if c.bc != nil {
			disconnected = c.bc.Done()
		}
		select {
		case <-c.doneCh():
			return nil
		case <-disconnected:
			return c.disconnectErr()
		case <-c.wakeCh():
			// A consumer wants video or audio after all: ask the camera
			// for the stream again.
			c.logDebug("track requested, starting the stream")
			reader = nil
		}
	}

	if reader == nil {
		// Close takes the reader after marking the client closed, so a
		// missing reader on a closed client means Close got here first.
		if c.isClosed() {
			return nil
		}

		ctx, cancel := context.WithTimeout(context.Background(), core.ConnDialTimeout)
		var err error
		reader, err = c.bc.StartPreview(ctx, c.channel, c.stream)
		cancel()
		if err != nil {
			if c.isClosed() {
				return nil
			}
			return err
		}
		c.setReader(reader)
	}

	var videoCount, audioCount int

	// What Probe kept and what has queued up since then, when other sources
	// of the stream took their time to connect, go out in one burst.
	pending := c.probeBuf
	c.dropProbeBuffer()
backlog:
	for {
		select {
		case packet, ok := <-reader.Packets:
			if !ok {
				return c.disconnectErr()
			}
			pending = append(pending, packet)
		default:
			break backlog
		}
	}
	if !c.videoEnabled {
		pending = nil // audio that is already old helps nobody
	}

	c.replay(startBurst(pending, c.audioEnabled && !c.noAudioMedia), &videoCount, &audioCount)

	for {
		packet, ok := <-reader.Packets
		if !ok {
			return c.disconnectErr()
		}

		c.processPacket(packet, &videoCount, &audioCount)
	}
}

func (c *Client) isClosed() bool {
	c.talkMu.Lock()
	defer c.talkMu.Unlock()
	return c.closed
}

// disconnectErr is what Start returns when the connection ends: nil after
// Close, the reason otherwise, so the stream is reconnected.
func (c *Client) disconnectErr() error {
	if c.isClosed() {
		return nil
	}

	var err error
	if c.bc != nil {
		err = c.bc.Err()
	}
	if err == nil {
		err = fmt.Errorf("reolink: media stream closed")
	}
	c.logWarn("camera disconnected: %v, attempting to reconnect", err)
	return err
}

func (c *Client) processPacket(packet baichuan.MediaPacket, videoCount, audioCount *int) {
	c.recv += len(packet.Data)
	receivers := c.tracks()

	switch packet.Kind {
	case baichuan.MediaPacketIFrame, baichuan.MediaPacketPFrame:
		if !c.videoEnabled {
			return
		}
		if !packet.HasTimestamp {
			return
		}

		if packet.Codec == "H265" {
			// NALU reordering...
			nalus := splitAnnexB(packet.Data)
			nalus = filterH265DecodableNALs(nalus)
			nalus = reorderH265NALsForAccessUnit(nalus)

			if len(nalus) == 0 {
				return
			}

			var buf []byte
			for _, n := range nalus {
				buf = append(buf, 0, 0, 0, 1)
				buf = append(buf, n...)
			}
			packet.Data = buf
		}

		packet.Data = annexb.EncodeToAVCC(packet.Data)

		continuousUS := c.videoTimestamps.unwrap(packet.TimestampMicrosecs)

		if !c.baseSet {
			c.baseTicks = continuousUS
			c.baseTime = time.Now()
			c.baseSet = true
		} else if c.baseTicks == 0 {
			// Audio started first. Initialize baseTicks based on elapsed time.
			elapsedUS := uint64(time.Since(c.baseTime).Microseconds())
			if continuousUS > elapsedUS {
				c.baseTicks = continuousUS - elapsedUS
			} else {
				c.baseTicks = 0
			}
		}

		if continuousUS < c.baseTicks {
			// Clock jumped backward or reset below baseTicks. Realize new base to prevent uint64 underflow.
			c.baseTicks = continuousUS
		}

		relativeUS := continuousUS - c.baseTicks

		if relativeUS < c.lastVideoUS {
			// Clock jumped backward (camera reset or timeline jump). Realign baseTime to match new timeline.
			c.baseTime = time.Now().Add(-time.Duration(relativeUS) * time.Microsecond)
		}

		rawVideoRTP := uint32(relativeUS * 90000 / 1_000_000)
		timestamp := c.videoRTP.next(rawVideoRTP)
		c.lastVideoUS = relativeUS

		c.lastWriteTime = time.Now()

		pkt := &core.Packet{
			Header: rtp.Header{
				Marker:    true,
				Timestamp: timestamp,
			},
			Payload: packet.Data,
		}

		for _, receiver := range receivers {
			if receiver.Codec.Name == core.CodecH264 || receiver.Codec.Name == core.CodecH265 {
				if receiver.Codec.Name == core.CodecH264 && packet.Codec != "H264" {
					continue
				}
				if receiver.Codec.Name == core.CodecH265 && packet.Codec != "H265" {
					continue
				}

				clone := *pkt
				receiver.WriteRTP(&clone)
			}
		}
		*videoCount++

		if *videoCount <= 3 {
			c.logDebug("video pkt #%d codec=%s kind=%d len=%d ts=%d",
				*videoCount, packet.Codec, packet.Kind, len(pkt.Payload), pkt.Timestamp)
		}
	case baichuan.MediaPacketAAC:
		if !c.audioEnabled || c.lateAudio() {
			return
		}
		var pkts []*core.Packet
		payload := packet.Data
		for len(payload) > 0 {
			if !aac.IsADTS(payload) {
				// Probe announced headerless AAC for this camera, so the
				// payload is one frame; otherwise it is padding or junk.
				if c.rawAAC && len(pkts) == 0 {
					pkts = append(pkts, &core.Packet{
						Header: rtp.Header{
							Version: aac.RTPPacketVersionAAC,
							Marker:  true,
						},
						Payload: payload,
					})
				}
				break
			}

			headerLen := aac.ADTSHeaderLen(payload)
			// Frame length is 13 bits starting at byte 3, bit 13.
			frameLen := (int(payload[3]&3) << 11) | (int(payload[4]) << 3) | (int(payload[5]) >> 5)

			if frameLen < headerLen || frameLen > len(payload) {
				break // invalid frame length
			}

			rawAAC := payload[headerLen:frameLen]

			pkt := &core.Packet{
				Header: rtp.Header{
					Version: aac.RTPPacketVersionAAC,
					Marker:  true,
				},
				Payload: rawAAC,
			}
			pkts = append(pkts, pkt)
			payload = payload[frameLen:]
		}

		if len(pkts) == 0 {
			return
		}

		var clockRate uint32 = 16000
		for _, receiver := range receivers {
			if receiver.Codec.Name == core.CodecAAC {
				clockRate = receiver.Codec.ClockRate
				break
			}
		}

		if *audioCount == 0 {
			if !c.baseSet {
				c.baseTime = time.Now()
				c.baseSet = true
				c.audioSamples = 0
			} else if c.baseTicks != 0 && time.Since(c.lastWriteTime) < 500*time.Millisecond {
				c.audioSamples = c.guardedVideoUS() * uint64(clockRate) / 1_000_000
			} else {
				elapsed := time.Since(c.baseTime)
				c.audioSamples = uint64(elapsed.Microseconds()) * uint64(clockRate) / 1_000_000
			}
		}

		var outPkts []*core.Packet
		for _, pkt := range pkts {
			if c.baseSet {
				var targetUS uint64
				if c.baseTicks != 0 && c.lastVideoUS != 0 && time.Since(c.lastWriteTime) < 500*time.Millisecond {
					targetUS = c.guardedVideoUS()
				} else {
					targetUS = uint64(time.Since(c.baseTime).Microseconds())
				}

				expectedAudioUS := c.audioSamples * 1_000_000 / uint64(clockRate)
				driftUS := int64(expectedAudioUS) - int64(targetUS)
				driftSamples := driftUS * int64(clockRate) / 1_000_000

				const maxDriftAACSamples = 4800
				if driftSamples >= maxDriftAACSamples {
					continue // Drop packet
				} else if driftSamples <= -maxDriftAACSamples {
					clone1 := *pkt
					clone1.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
					c.audioSamples += 1024
					outPkts = append(outPkts, &clone1)

					clone2 := *pkt
					clone2.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
					c.audioSamples += 1024
					outPkts = append(outPkts, &clone2)
					continue
				}
			}

			pkt.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
			c.audioSamples += 1024
			outPkts = append(outPkts, pkt)
		}

		for _, receiver := range receivers {
			if receiver.Codec.Name == core.CodecAAC {
				for _, pkt := range outPkts {
					clone := *pkt
					receiver.WriteRTP(&clone)
				}
			}
		}

		*audioCount += len(outPkts)
		if *audioCount <= 3 && len(outPkts) > 0 {
			c.logDebug("audio pkt #%d len=%d ts=%d",
				*audioCount, len(outPkts[0].Payload), outPkts[0].Timestamp)
		}
	case baichuan.MediaPacketADPCM:
		if !c.audioEnabled || c.lateAudio() {
			return
		}
		if c.adpcmDecoder == nil {
			c.adpcmDecoder = &baichuan.ADPCMDecoder{}
		}

		pcm := c.adpcmDecoder.Decode(packet.Data)
		pcma := baichuan.EncodePCMA(pcm)

		if len(pcma) == 0 {
			return
		}

		var clockRate uint32 = 8000
		for _, receiver := range receivers {
			if receiver.Codec.Name == core.CodecPCMA {
				clockRate = receiver.Codec.ClockRate
				break
			}
		}

		if *audioCount == 0 {
			if !c.baseSet {
				c.baseTime = time.Now()
				c.baseSet = true
				c.audioSamples = 0
			} else if c.baseTicks != 0 && time.Since(c.lastWriteTime) < 500*time.Millisecond {
				c.audioSamples = c.guardedVideoUS() * uint64(clockRate) / 1_000_000
			} else {
				elapsed := time.Since(c.baseTime)
				c.audioSamples = uint64(elapsed.Microseconds()) * uint64(clockRate) / 1_000_000
			}
		}

		var pkts []*core.Packet
		payload := pcma
		for len(payload) > 0 {
			chunkSize := 160
			if len(payload) < chunkSize {
				chunkSize = len(payload)
			}
			chunk := payload[:chunkSize]
			payload = payload[chunkSize:]

			pkt := &core.Packet{
				Header: rtp.Header{
					Marker: true,
				},
				Payload: chunk,
			}
			pkts = append(pkts, pkt)
		}

		var outPkts []*core.Packet
		for _, pkt := range pkts {
			chunkSize := int64(len(pkt.Payload))
			if c.baseSet {
				var targetUS uint64
				if c.baseTicks != 0 && c.lastVideoUS != 0 && time.Since(c.lastWriteTime) < 500*time.Millisecond {
					targetUS = c.guardedVideoUS()
				} else {
					targetUS = uint64(time.Since(c.baseTime).Microseconds())
				}

				expectedAudioUS := c.audioSamples * 1_000_000 / uint64(clockRate)
				driftUS := int64(expectedAudioUS) - int64(targetUS)
				driftSamples := driftUS * int64(clockRate) / 1_000_000

				const maxDriftPCMASamples = 2400
				if driftSamples >= maxDriftPCMASamples {
					continue // Drop packet
				} else if driftSamples <= -maxDriftPCMASamples {
					clone1 := *pkt
					clone1.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
					c.audioSamples += uint64(chunkSize)
					outPkts = append(outPkts, &clone1)

					clone2 := *pkt
					clone2.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
					c.audioSamples += uint64(chunkSize)
					outPkts = append(outPkts, &clone2)
					continue
				}
			}

			pkt.Timestamp = c.audioRTP.next(uint32(c.audioSamples))
			c.audioSamples += uint64(chunkSize)
			outPkts = append(outPkts, pkt)
		}

		for _, receiver := range receivers {
			if receiver.Codec.Name == core.CodecPCMA {
				for _, pkt := range outPkts {
					clone := *pkt
					receiver.WriteRTP(&clone)
				}
			}
		}

		*audioCount += len(outPkts)
		if *audioCount <= 3 && len(outPkts) > 0 {
			c.logDebug("audio pkt #%d len=%d ts=%d",
				*audioCount, len(outPkts[0].Payload), outPkts[0].Timestamp)
		}
	}
}

// lateAudio reports whether the stream was set up without audio. The audio
// that arrives then has no track to go to; the source is remembered, so the
// next connection waits for it.
func (c *Client) lateAudio() bool {
	if !c.noAudioMedia {
		return false
	}
	if !c.lateAudioLogged {
		c.lateAudioLogged = true
		audioSeen.Store(c.audioKey(), struct{}{})
		c.logWarn("camera started sending audio after the stream was set up, it will be there after the next reconnect")
	}
	return true
}

func (c *Client) guardedVideoUS() uint64 {
	offsetUS := int64(int32(c.videoRTP.offset)) * 1_000_000 / 90000
	guarded := int64(c.lastVideoUS) + offsetUS
	if guarded < 0 {
		return 0
	}
	return uint64(guarded)
}

func (c *Client) Stop() error {
	for _, receiver := range c.tracks() {
		receiver.Close()
	}
	if c.sender != nil {
		c.sender.Close()
	}
	return c.Close()
}

func (c *Client) MarshalJSON() ([]byte, error) {
	info := &core.Connection{
		ID:         core.ID(c),
		FormatName: "reolink",
		Protocol:   "baichuan",
		Medias:     c.medias,
		Recv:       c.recv,
		Receivers:  c.tracks(),
		Send:       c.send,
	}
	if c.sender != nil {
		info.Senders = []*core.Sender{c.sender}
	}
	return json.Marshal(info)
}

type timestampUnwrapper struct {
	highest uint64
	baseSet bool
}

func (u *timestampUnwrapper) unwrap(ts32 uint32) uint64 {
	if !u.baseSet {
		u.highest = uint64(ts32)
		u.baseSet = true
		return uint64(ts32)
	}

	continuous := unwrapTimestamp(ts32, u.highest)
	if continuous > u.highest {
		u.highest = continuous
	}
	return continuous
}

func unwrapTimestamp(ts32 uint32, highest64 uint64) uint64 {
	if highest64 == 0 {
		return uint64(ts32)
	}

	high32 := highest64 >> 32
	cand1 := (high32 << 32) | uint64(ts32)

	cand2 := cand1
	if cand1 >= 0x100000000 {
		cand2 = cand1 - 0x100000000
	}

	cand3 := cand1 + 0x100000000

	absDiff := func(a, b uint64) uint64 {
		if a > b {
			return a - b
		}
		return b - a
	}

	bestCand := cand1
	bestDiff := absDiff(cand1, highest64)

	if diff2 := absDiff(cand2, highest64); diff2 < bestDiff {
		bestCand = cand2
		bestDiff = diff2
	}
	if diff3 := absDiff(cand3, highest64); diff3 < bestDiff {
		bestCand = cand3
	}

	return bestCand
}

type rtpTimestampGuard struct {
	offset uint32
	last   uint32
	set    bool
}

func (g *rtpTimestampGuard) next(ts uint32) uint32 {
	if !g.set {
		g.last = ts
		g.set = true
		return ts
	}

	adjusted := ts + g.offset
	delta := int32(adjusted - g.last)

	if delta <= 0 || delta > 900000 {
		adjusted = g.last + 1
		g.offset = adjusted - ts
	}

	g.last = adjusted
	return adjusted
}
