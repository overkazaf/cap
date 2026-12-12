package types

import (
	"encoding/base64"
	"fmt"
	"strings"
	"time"
	"unicode/utf8"
)

// WSFrame is a single captured WebSocket frame (RFC 6455), associated with
// the HTTP flow whose Upgrade handshake established the connection it rode
// on.
//
// JSON tags conform to the canonical snake_case wire/UI contract
// (`id`, `flow_id`, `direction`, `opcode`, `payload`, `payload_b64`, `size`,
// `timestamp`), while retaining `Opcode` (int), `Data`, `Len`, and `IsFinal`
// for backward compatibility with internal/capture.
type WSFrame struct {
	ID         string    `json:"id"`
	FlowID     string    `json:"flow_id"`              // parent HTTP upgrade flow
	Direction  string    `json:"direction"`            // "client" or "server"
	OpcodeName string    `json:"opcode"`               // "text", "binary", "ping", "pong", "close", "continuation"
	Opcode     int       `json:"opcode_num,omitempty"` // RFC 6455 numeric opcode: 1=text, 2=binary, 8=close, 9=ping, 10=pong
	Payload    string    `json:"payload"`
	PayloadB64 string    `json:"payload_b64,omitempty"`
	Size       int       `json:"size"`
	Timestamp  time.Time `json:"timestamp"`

	// Legacy wire fields retained for internal/capture compatibility.
	Data    []byte `json:"data,omitempty"`
	Len     int    `json:"len,omitempty"`
	IsFinal bool   `json:"is_final,omitempty"`
}

// WSOpcodeToName converts an RFC 6455 numeric opcode into its canonical name.
func WSOpcodeToName(code int) string {
	switch code {
	case 0:
		return "continuation"
	case 1:
		return "text"
	case 2:
		return "binary"
	case 8:
		return "close"
	case 9:
		return "ping"
	case 10:
		return "pong"
	default:
		return fmt.Sprintf("unknown_%d", code)
	}
}

// WSNameToOpcode converts a canonical WebSocket opcode name to its RFC 6455 integer.
func WSNameToOpcode(name string) int {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "continuation":
		return 0
	case "text":
		return 1
	case "binary":
		return 2
	case "close":
		return 8
	case "ping":
		return 9
	case "pong":
		return 10
	default:
		return 2
	}
}

// NormalizeWSDirection canonicalizes proxy or capture direction labels to
// "client" or "server".
func NormalizeWSDirection(dir string) string {
	switch strings.ToLower(strings.TrimSpace(dir)) {
	case "client", "client_to_server", "out", "send", "tx":
		return "client"
	case "server", "server_to_client", "in", "recv", "rx":
		return "server"
	default:
		return strings.TrimSpace(dir)
	}
}

// Normalize synchronizes legacy (Opcode/Data/Len) and canonical
// (OpcodeName/Payload/PayloadB64/Size) fields in place so persisted and JSON
// serialized frames are always consistent.
func (f *WSFrame) Normalize() {
	if f == nil {
		return
	}
	f.Direction = NormalizeWSDirection(f.Direction)

	if f.OpcodeName == "" {
		if f.Opcode > 0 {
			f.OpcodeName = WSOpcodeToName(f.Opcode)
		} else if len(f.Data) > 0 && !utf8.Valid(f.Data) {
			f.OpcodeName = "binary"
			f.Opcode = 2
		} else if f.Payload != "" || len(f.Data) > 0 {
			f.OpcodeName = "text"
			f.Opcode = 1
		} else {
			f.OpcodeName = WSOpcodeToName(f.Opcode)
		}
	} else if f.Opcode == 0 && !strings.EqualFold(f.OpcodeName, "continuation") {
		f.Opcode = WSNameToOpcode(f.OpcodeName)
	}

	raw := f.Data
	if len(raw) == 0 && f.PayloadB64 != "" {
		if dec, err := base64.StdEncoding.DecodeString(f.PayloadB64); err == nil {
			raw = dec
			f.Data = dec
		}
	}
	if len(raw) == 0 && f.Payload != "" {
		raw = []byte(f.Payload)
		f.Data = raw
	}
	if len(raw) > 0 {
		if f.PayloadB64 == "" {
			f.PayloadB64 = base64.StdEncoding.EncodeToString(raw)
		}
		if f.Payload == "" && (f.OpcodeName == "text" || utf8.Valid(raw)) {
			f.Payload = string(raw)
		}
	}

	if f.Size <= 0 {
		switch {
		case len(raw) > 0:
			f.Size = len(raw)
		case f.Len > 0:
			f.Size = f.Len
		case len(f.Payload) > 0:
			f.Size = len(f.Payload)
		}
	}
	if f.Len <= 0 {
		f.Len = f.Size
	}
	if f.Timestamp.IsZero() {
		f.Timestamp = time.Now().UTC()
	}
}

// SSEEvent is a single captured Server-Sent Event, associated with the HTTP
// flow whose request produced the text/event-stream response it was parsed
// from.
type SSEEvent struct {
	ID        string    `json:"id"`
	FlowID    string    `json:"flow_id"` // parent HTTP request flow
	Event     string    `json:"event"`
	EventType string    `json:"event_type,omitempty"` // legacy alias retained for internal/capture
	EventID   string    `json:"event_id,omitempty"`
	Data      string    `json:"data"`
	Retry     int       `json:"retry,omitempty"`
	Timestamp time.Time `json:"timestamp"`
}

// Normalize synchronizes Event and EventType fields and fills zero timestamps.
func (e *SSEEvent) Normalize() {
	if e == nil {
		return
	}
	if e.Event == "" && e.EventType != "" {
		e.Event = e.EventType
	}
	if e.EventType == "" && e.Event != "" {
		e.EventType = e.Event
	}
	if e.Timestamp.IsZero() {
		e.Timestamp = time.Now().UTC()
	}
}
