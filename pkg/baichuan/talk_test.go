package baichuan

import (
	"encoding/binary"
	"encoding/xml"
	"testing"
)

func TestDefaultTalkConfigSelectsADPCMProfile(t *testing.T) {
	t.Parallel()

	cfg, err := defaultTalkConfig(2, &TalkAbility{
		Version: "1.1",
		DuplexList: []talkDuplexOption{
			{Duplex: []string{"FDX"}},
		},
		AudioStreamModeList: []talkAudioStreamMode{
			{AudioStreamMode: []string{"followVideoStream", "mixAudioStream"}},
		},
		AudioConfigList: []talkAudioConfigOption{
			{
				AudioConfig: []TalkAudioConfig{{
					AudioType:       "adpcm",
					SampleRate:      16000,
					SamplePrecision: 16,
					LengthPerEncode: 1016,
					SoundTrack:      "mono",
				}},
			},
		},
	})
	if err != nil {
		t.Fatalf("defaultTalkConfig() error = %v", err)
	}

	if got, want := cfg.ChannelID, uint8(2); got != want {
		t.Fatalf("ChannelID = %d, want %d", got, want)
	}
	if got, want := cfg.AudioConfig.SampleRate, uint16(16000); got != want {
		t.Fatalf("SampleRate = %d, want %d", got, want)
	}
	if got, want := cfg.AudioConfig.LengthPerEncode, uint16(1016); got != want {
		t.Fatalf("LengthPerEncode = %d, want %d", got, want)
	}
}

func TestSerializeTalkADPCMBlock(t *testing.T) {
	t.Parallel()

	block := []byte{0x34, 0x12, 0x05, 0x00, 0xaa, 0xbb, 0xcc, 0xdd}
	payload := serializeTalkADPCMBlock(block)

	if got, want := binary.LittleEndian.Uint32(payload[0:4]), uint32(bcmediaADPCM); got != want {
		t.Fatalf("magic = %#x, want %#x", got, want)
	}
	if got, want := binary.LittleEndian.Uint16(payload[4:6]), uint16(len(block)+4); got != want {
		t.Fatalf("payload size = %d, want %d", got, want)
	}
	if got, want := binary.LittleEndian.Uint16(payload[8:10]), uint16(bcmediaADPCMHeader); got != want {
		t.Fatalf("header magic = %#x, want %#x", got, want)
	}
	if got, want := binary.LittleEndian.Uint16(payload[10:12]), uint16((len(block)-4)/2); got != want {
		t.Fatalf("half block size = %d, want %d", got, want)
	}
}

func TestADPCMEncoderRoundTripBlock(t *testing.T) {
	t.Parallel()

	input := []int16{
		0, 500, -500, 1000, -1000, 1500, -1500, 2000, -2000,
		2500, -2500, 3000, -3000, 3500, -3500, 4000, -4000, 4500,
	}

	encoder := &ADPCMEncoder{}
	block, err := encoder.EncodeBlock(input)
	if err != nil {
		t.Fatalf("EncodeBlock() error = %v", err)
	}

	decoder := &ADPCMDecoder{}
	decoded := decoder.Decode(block)

	if got, want := len(decoded), len(input); got != want {
		t.Fatalf("decoded sample count = %d, want %d", got, want)
	}

	var totalError int64
	for i := range input {
		diff := int64(input[i]) - int64(decoded[i])
		if diff < 0 {
			diff = -diff
		}
		totalError += diff
	}
	avgError := totalError / int64(len(input))
	if avgError > 2500 {
		t.Fatalf("average reconstruction error = %d, want <= 2500", avgError)
	}
}

// The ability document as a camera sends it: lists with several entries, from
// which the client has to pick what the official client picks.
func TestDefaultTalkConfigFromCameraXML(t *testing.T) {
	const ability = `<?xml version="1.0" encoding="UTF-8" ?>
<body>
<TalkAbility version="1.1">
<duplexList>
<duplex>HDX</duplex>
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
	var body talkAbilityBody
	if err := xml.Unmarshal([]byte(ability), &body); err != nil {
		t.Fatalf("Unmarshal() error = %v", err)
	}

	cfg, err := defaultTalkConfig(0, body.TalkAbility)
	if err != nil {
		t.Fatalf("defaultTalkConfig() error = %v", err)
	}
	if cfg.Duplex != "FDX" {
		t.Errorf("Duplex = %q, want FDX", cfg.Duplex)
	}
	if cfg.AudioStreamMode != "followVideoStream" {
		t.Errorf("AudioStreamMode = %q, want followVideoStream", cfg.AudioStreamMode)
	}
	if cfg.AudioConfig.LengthPerEncode != 1024 || cfg.AudioConfig.SampleRate != 16000 {
		t.Errorf("AudioConfig = %+v", cfg.AudioConfig)
	}
}

// Cameras write one element per line. An element without a value has to stay
// on its line, or the line break becomes its value.
func TestMarshalCameraXMLLayout(t *testing.T) {
	type inner struct {
		Name  string `xml:"name"`
		Empty string `xml:"empty"`
	}
	type doc struct {
		XMLName xml.Name `xml:"body"`
		Inner   inner    `xml:"Inner"`
	}

	got, err := marshalCameraXML(doc{Inner: inner{Name: "a<b"}})
	if err != nil {
		t.Fatal(err)
	}
	want := "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n" +
		"<body>\n<Inner>\n<name>a&lt;b</name>\n<empty></empty>\n</Inner>\n</body>\n"
	if string(got) != want {
		t.Fatalf("marshalCameraXML() =\n%s\nwant\n%s", got, want)
	}
}

// The extension of a talk message, as the official client sends it.
func TestTalkExtensionLayout(t *testing.T) {
	one := 1
	got, err := marshalCameraXML(talkExtension{Version: "1.1", ChannelID: 0, BinaryData: &one})
	if err != nil {
		t.Fatal(err)
	}
	want := "<?xml version=\"1.0\" encoding=\"UTF-8\" ?>\n" +
		"<Extension version=\"1.1\">\n<binaryData>1</binaryData>\n<channelId>0</channelId>\n</Extension>\n"
	if string(got) != want {
		t.Fatalf("talk extension =\n%s\nwant\n%s", got, want)
	}
}
