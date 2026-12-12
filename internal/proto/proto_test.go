package proto_test

import (
	"bytes"
	"compress/gzip"
	"encoding/base64"
	"encoding/binary"
	"testing"

	"github.com/overkazaf/cap/internal/proto"
)

// --- test-only wire format encoders, used to build fixtures without a
// real protobuf library (mirrors the decoder's own wire format rules). ---

func encodeVarint(buf []byte, v uint64) []byte {
	for v >= 0x80 {
		buf = append(buf, byte(v)|0x80)
		v >>= 7
	}
	return append(buf, byte(v))
}

func encodeTag(fieldNum, wireType int) []byte {
	return encodeVarint(nil, uint64(fieldNum)<<3|uint64(wireType))
}

func encodeVarintField(fieldNum int, value uint64) []byte {
	b := encodeTag(fieldNum, 0)
	return encodeVarint(b, value)
}

func encodeLengthDelimitedField(fieldNum int, payload []byte) []byte {
	b := encodeTag(fieldNum, 2)
	b = encodeVarint(b, uint64(len(payload)))
	return append(b, payload...)
}

func encodeFixed32Field(fieldNum int, value uint32) []byte {
	b := encodeTag(fieldNum, 5)
	buf := make([]byte, 4)
	binary.LittleEndian.PutUint32(buf, value)
	return append(b, buf...)
}

func TestIsProtobuf(t *testing.T) {
	t.Run("valid protobuf bytes", func(t *testing.T) {
		msg := encodeVarintField(1, 12345)
		msg = append(msg, encodeFixed32Field(2, 0xDEADBEEF)...)
		msg = append(msg, encodeLengthDelimitedField(3, []byte{0xFF, 0xFE, 0x00, 0x01, 0x02})...)

		if !proto.IsProtobuf(msg) {
			t.Errorf("IsProtobuf(valid protobuf bytes) = false, want true")
		}
	})

	t.Run("JSON", func(t *testing.T) {
		data := []byte(`{"foo": "bar", "num": 123}`)
		if proto.IsProtobuf(data) {
			t.Errorf("IsProtobuf(JSON) = true, want false")
		}
	})

	t.Run("random text", func(t *testing.T) {
		data := []byte("the quick brown fox jumps over the lazy dog, this is just plain text")
		if proto.IsProtobuf(data) {
			t.Errorf("IsProtobuf(random text) = true, want false")
		}
	})

	t.Run("empty", func(t *testing.T) {
		if proto.IsProtobuf(nil) {
			t.Errorf("IsProtobuf(nil) = true, want false")
		}
	})
}

func TestDecodeVarint(t *testing.T) {
	data := encodeVarintField(1, 150)

	fields, err := proto.Decode(data)
	if err != nil {
		t.Fatalf("Decode: unexpected error: %v", err)
	}
	if len(fields) != 1 {
		t.Fatalf("len(fields) = %d, want 1", len(fields))
	}

	f := fields[0]
	if f.Number != 1 {
		t.Errorf("Number = %d, want 1", f.Number)
	}
	if f.WireType != 0 {
		t.Errorf("WireType = %d, want 0", f.WireType)
	}
	if f.TypeName != "varint" {
		t.Errorf("TypeName = %q, want %q", f.TypeName, "varint")
	}
	v, ok := f.Value.(uint64)
	if !ok || v != 150 {
		t.Errorf("Value = %#v, want uint64(150)", f.Value)
	}
}

func TestDecodeString(t *testing.T) {
	data := encodeLengthDelimitedField(2, []byte("hello"))

	fields, err := proto.Decode(data)
	if err != nil {
		t.Fatalf("Decode: unexpected error: %v", err)
	}
	if len(fields) != 1 {
		t.Fatalf("len(fields) = %d, want 1", len(fields))
	}

	f := fields[0]
	if f.Number != 2 {
		t.Errorf("Number = %d, want 2", f.Number)
	}
	if f.WireType != 2 {
		t.Errorf("WireType = %d, want 2", f.WireType)
	}
	if f.TypeName != "string" {
		t.Errorf("TypeName = %q, want %q", f.TypeName, "string")
	}
	s, ok := f.Value.(string)
	if !ok || s != "hello" {
		t.Errorf("Value = %#v, want \"hello\"", f.Value)
	}
}

func TestDecodeEmbedded(t *testing.T) {
	inner := encodeVarintField(1, 42)
	inner = append(inner, encodeLengthDelimitedField(2, []byte("nested"))...)
	outer := encodeLengthDelimitedField(3, inner)

	fields, err := proto.Decode(outer)
	if err != nil {
		t.Fatalf("Decode: unexpected error: %v", err)
	}
	if len(fields) != 1 {
		t.Fatalf("len(fields) = %d, want 1", len(fields))
	}

	f := fields[0]
	if f.Number != 3 {
		t.Errorf("Number = %d, want 3", f.Number)
	}
	if f.TypeName != "embedded" {
		t.Errorf("TypeName = %q, want %q", f.TypeName, "embedded")
	}
	if len(f.Fields) != 2 {
		t.Fatalf("len(Fields) = %d, want 2", len(f.Fields))
	}

	inner0 := f.Fields[0]
	if inner0.Number != 1 || inner0.TypeName != "varint" {
		t.Errorf("Fields[0] = %+v, want field 1 varint", inner0)
	}
	if v, ok := inner0.Value.(uint64); !ok || v != 42 {
		t.Errorf("Fields[0].Value = %#v, want uint64(42)", inner0.Value)
	}

	inner1 := f.Fields[1]
	if inner1.Number != 2 || inner1.TypeName != "string" {
		t.Errorf("Fields[1] = %+v, want field 2 string", inner1)
	}
	if s, ok := inner1.Value.(string); !ok || s != "nested" {
		t.Errorf("Fields[1].Value = %#v, want \"nested\"", inner1.Value)
	}
}

func TestFormatFields(t *testing.T) {
	fields := []proto.Field{
		{Number: 1, WireType: 0, TypeName: "varint", Value: uint64(12345)},
		{Number: 2, WireType: 2, TypeName: "string", Value: "hello world"},
		{
			Number: 3, WireType: 2, TypeName: "embedded",
			Fields: []proto.Field{
				{Number: 1, WireType: 0, TypeName: "varint", Value: uint64(42)},
				{Number: 2, WireType: 2, TypeName: "string", Value: "nested"},
			},
		},
		{Number: 4, WireType: 2, TypeName: "bytes", Value: []byte{0xDE, 0xAD, 0xBE, 0xEF}},
	}

	got := proto.FormatFields(fields, "")
	want := "field 1 (varint): 12345\n" +
		"field 2 (string): \"hello world\"\n" +
		"field 3 (embedded):\n" +
		"  field 1 (varint): 42\n" +
		"  field 2 (string): \"nested\"\n" +
		"field 4 (bytes): deadbeef\n"

	if got != want {
		t.Errorf("FormatFields() =\n%q\nwant\n%q", got, want)
	}
}

func makeGRPCFrame(flag byte, payload []byte) []byte {
	out := make([]byte, 5+len(payload))
	out[0] = flag
	binary.BigEndian.PutUint32(out[1:5], uint32(len(payload)))
	copy(out[5:], payload)
	return out
}

func gzipBytes(t *testing.T, data []byte) []byte {
	t.Helper()
	var buf bytes.Buffer
	gw := gzip.NewWriter(&buf)
	if _, err := gw.Write(data); err != nil {
		t.Fatalf("gzip write: %v", err)
	}
	if err := gw.Close(); err != nil {
		t.Fatalf("gzip close: %v", err)
	}
	return buf.Bytes()
}

func TestIsGRPCContentType(t *testing.T) {
	yes := []string{
		"application/grpc",
		"application/grpc+proto",
		"application/grpc-web",
		"application/grpc-web+proto",
		"application/grpc-web-text",
		"Application/GRPC-Web+Proto; charset=utf-8",
	}
	for _, ct := range yes {
		if !proto.IsGRPCContentType(ct) {
			t.Errorf("IsGRPCContentType(%q) = false, want true", ct)
		}
	}
	no := []string{"", "application/json", "application/protobuf", "text/plain"}
	for _, ct := range no {
		if proto.IsGRPCContentType(ct) {
			t.Errorf("IsGRPCContentType(%q) = true, want false", ct)
		}
	}
}

func TestUnwrapAndDecodeGRPCFrames(t *testing.T) {
	msg1 := append(encodeVarintField(1, 42), encodeLengthDelimitedField(2, []byte("alpha"))...)
	msg2 := append(encodeVarintField(1, 99), encodeLengthDelimitedField(2, []byte("beta"))...)

	t.Run("single uncompressed frame auto-decoded", func(t *testing.T) {
		framed := makeGRPCFrame(0x00, msg1)
		frames, ok, err := proto.UnwrapGRPCFrames(framed)
		if err != nil || !ok || len(frames) != 1 {
			t.Fatalf("UnwrapGRPCFrames: frames=%d ok=%v err=%v", len(frames), ok, err)
		}
		fields, err := proto.Decode(framed)
		if err != nil {
			t.Fatalf("Decode(gRPC): %v", err)
		}
		if len(fields) != 2 || fields[0].Value != uint64(42) || fields[1].Value != "alpha" {
			t.Fatalf("unexpected decoded fields: %+v", fields)
		}
		if !proto.IsProtobuf(framed) {
			t.Errorf("IsProtobuf(gRPC framed) = false, want true")
		}
	})

	t.Run("gzip compressed frame", func(t *testing.T) {
		framed := makeGRPCFrame(0x01, gzipBytes(t, msg1))
		frames, ok, err := proto.UnwrapGRPCFrames(framed)
		if err != nil || !ok || len(frames) != 1 || !bytes.Equal(frames[0], msg1) {
			t.Fatalf("UnwrapGRPCFrames(gzip): ok=%v err=%v len=%d", ok, err, len(frames))
		}
		fields, err := proto.Decode(framed)
		if err != nil || len(fields) != 2 || fields[1].Value != "alpha" {
			t.Fatalf("Decode(gzip gRPC): fields=%+v err=%v", fields, err)
		}
	})

	t.Run("multi-message stream with grpc-web trailer", func(t *testing.T) {
		var stream []byte
		stream = append(stream, makeGRPCFrame(0x00, msg1)...)
		stream = append(stream, makeGRPCFrame(0x01, gzipBytes(t, msg2))...)
		stream = append(stream, makeGRPCFrame(0x80, []byte("grpc-status:0\r\n"))...)

		msgs, err := proto.DecodeGRPC(stream)
		if err != nil {
			t.Fatalf("DecodeGRPC: %v", err)
		}
		if len(msgs) != 2 {
			t.Fatalf("len(msgs) = %d, want 2", len(msgs))
		}
		if msgs[0][1].Value != "alpha" || msgs[1][1].Value != "beta" {
			t.Fatalf("unexpected messages: %+v", msgs)
		}

		// Decode() wraps multi-message streams into embedded message fields.
		wrapped, err := proto.Decode(stream)
		if err != nil || len(wrapped) != 2 {
			t.Fatalf("Decode(multi-msg): len=%d err=%v", len(wrapped), err)
		}
		if wrapped[0].TypeName != "embedded" || wrapped[1].TypeName != "embedded" {
			t.Fatalf("expected embedded stream wrappers, got %+v", wrapped)
		}
	})

	t.Run("grpc-web-text base64", func(t *testing.T) {
		framed := makeGRPCFrame(0x00, msg1)
		b64 := []byte(base64.StdEncoding.EncodeToString(framed))
		frames, ok, err := proto.UnwrapGRPCFramesWithContentType("application/grpc-web-text", b64)
		if err != nil || !ok || len(frames) != 1 || !bytes.Equal(frames[0], msg1) {
			t.Fatalf("grpc-web-text unwrap failed: ok=%v err=%v len=%d", ok, err, len(frames))
		}
	})

	t.Run("raw protobuf returns ok=false", func(t *testing.T) {
		frames, ok, err := proto.UnwrapGRPCFrames(msg1)
		if err != nil || ok || len(frames) != 0 {
			t.Fatalf("raw proto should not match gRPC framing: frames=%d ok=%v err=%v", len(frames), ok, err)
		}
	})
}
