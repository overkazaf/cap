package proxy

import (
	"bytes"
	"encoding/base64"
	"encoding/binary"
	"fmt"
	"io"
	"math"
	"net/http"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/overkazaf/cap/internal/types"
)

const (
	defaultMaxBodyBytes         int64 = 1024 * 1024
	defaultMaxStreamPayloadSize int64 = 256 * 1024
)

// StreamEventType identifies the streaming protocol represented by an event.
type StreamEventType string

const (
	StreamEventWebSocketFrame StreamEventType = "websocket_frame"
	StreamEventSSE            StreamEventType = "sse_event"
)

// StreamDirection describes traffic direction from the proxied client's view.
type StreamDirection string

const (
	StreamDirectionClientServer StreamDirection = "client_to_server"
	StreamDirectionServerClient StreamDirection = "server_to_client"
)

// StreamEvent is an incremental capture unit from a WebSocket or SSE relay.
type StreamEvent struct {
	ID          string
	FlowID      string
	Timestamp   time.Time
	Type        StreamEventType
	Direction   StreamDirection
	Opcode      string
	IsFinal     bool
	Event       string
	LastEventID string
	Retry       int
	Payload     []byte
	Truncated   bool
}

// ToWSFrame converts a StreamEventWebSocketFrame into a normalized *types.WSFrame
// ready for SQLite persistence and JSON/Wails emission. Returns nil for non-WS events.
func (e StreamEvent) ToWSFrame() *types.WSFrame {
	if e.Type != StreamEventWebSocketFrame {
		return nil
	}
	payloadBytes := bytes.Clone(e.Payload)
	var text string
	if e.Opcode == "text" || utf8.Valid(payloadBytes) {
		text = string(payloadBytes)
	}
	b64 := ""
	if len(payloadBytes) > 0 {
		b64 = base64.StdEncoding.EncodeToString(payloadBytes)
	}
	frame := &types.WSFrame{
		ID:         e.ID,
		FlowID:     e.FlowID,
		Direction:  types.NormalizeWSDirection(string(e.Direction)),
		OpcodeName: e.Opcode,
		Opcode:     types.WSNameToOpcode(e.Opcode),
		Payload:    text,
		PayloadB64: b64,
		Size:       len(payloadBytes),
		Timestamp:  e.Timestamp,
		Data:       payloadBytes,
		Len:        len(payloadBytes),
		IsFinal:    e.IsFinal,
	}
	frame.Normalize()
	return frame
}

// ToSSEEvent converts a StreamEventSSE into a normalized *types.SSEEvent
// ready for SQLite persistence and JSON/Wails emission. Returns nil for non-SSE events.
func (e StreamEvent) ToSSEEvent() *types.SSEEvent {
	if e.Type != StreamEventSSE {
		return nil
	}
	ev := &types.SSEEvent{
		ID:        e.ID,
		FlowID:    e.FlowID,
		Event:     e.Event,
		EventType: e.Event,
		EventID:   e.LastEventID,
		Data:      string(e.Payload),
		Retry:     e.Retry,
		Timestamp: e.Timestamp,
	}
	ev.Normalize()
	return ev
}

func normalizeLimits(opts *Options) {
	if opts.MaxBodyBytes <= 0 {
		opts.MaxBodyBytes = defaultMaxBodyBytes
	}
	if opts.MaxStreamPayloadBytes <= 0 {
		opts.MaxStreamPayloadBytes = defaultMaxStreamPayloadSize
	}
}

func isWebSocketUpgrade(resp *http.Response) bool {
	return resp != nil &&
		resp.StatusCode == http.StatusSwitchingProtocols &&
		strings.EqualFold(resp.Header.Get("Upgrade"), "websocket") &&
		strings.Contains(strings.ToLower(resp.Header.Get("Connection")), "upgrade")
}

func isServerSentEvent(resp *http.Response) bool {
	return resp != nil &&
		strings.HasPrefix(strings.ToLower(resp.Header.Get("Content-Type")), "text/event-stream")
}

type prefixedBody struct {
	reader io.Reader
	closer io.Closer
}

func (body *prefixedBody) Read(p []byte) (int, error) {
	return body.reader.Read(p)
}

func (body *prefixedBody) Close() error {
	if body.closer == nil {
		return nil
	}
	return body.closer.Close()
}

func captureBody(body io.ReadCloser, limit int64) ([]byte, io.ReadCloser, error) {
	if limit < 0 {
		limit = 0
	}
	readLimit := limit + 1
	if limit == math.MaxInt64 {
		readLimit = math.MaxInt64
	}
	prefix, err := io.ReadAll(io.LimitReader(body, readLimit))
	if err != nil {
		_ = body.Close()
		return nil, nil, err
	}
	if int64(len(prefix)) <= limit {
		_ = body.Close()
		return bytes.Clone(prefix), &prefixedBody{
			reader: bytes.NewReader(prefix),
		}, nil
	}
	return bytes.Clone(prefix[:limit]), &prefixedBody{
		reader: io.MultiReader(bytes.NewReader(prefix), body),
		closer: body,
	}, nil
}

func (p *Proxy) nextStreamID(flowID string) string {
	seq := p.streamSeq.Add(1)
	if flowID != "" {
		return fmt.Sprintf("%s-s%d", flowID, seq)
	}
	return fmt.Sprintf("s%d", seq)
}

func (p *Proxy) emitStreamEvent(event StreamEvent) {
	if p.opts.OnStreamEvent != nil {
		p.opts.OnStreamEvent(event)
	}
}

type websocketCaptureBody struct {
	body       io.ReadWriteCloser
	proxy      *Proxy
	flowID     string
	maxPayload int64
	reader     websocketFrameParser
	writer     websocketFrameParser
}

func (p *Proxy) websocketBody(body io.ReadCloser, flow *types.Flow) io.ReadCloser {
	readWriter, ok := body.(io.ReadWriteCloser)
	if !ok {
		return body
	}
	return &websocketCaptureBody{
		body:       readWriter,
		proxy:      p,
		flowID:     flow.ID,
		maxPayload: p.opts.MaxStreamPayloadBytes,
		reader:     websocketFrameParser{maxPayload: p.opts.MaxStreamPayloadBytes},
		writer:     websocketFrameParser{maxPayload: p.opts.MaxStreamPayloadBytes},
	}
}

func (body *websocketCaptureBody) Read(p []byte) (int, error) {
	n, err := body.body.Read(p)
	if n > 0 {
		body.reader.Feed(p[:n], StreamDirectionServerClient, body)
	}
	return n, err
}

func (body *websocketCaptureBody) Write(p []byte) (int, error) {
	n, err := body.body.Write(p)
	if n > 0 {
		body.writer.Feed(p[:n], StreamDirectionClientServer, body)
	}
	return n, err
}

func (body *websocketCaptureBody) Close() error {
	return body.body.Close()
}

type websocketParseState int

const (
	websocketHeader websocketParseState = iota
	websocketPayload
	websocketDiscard
	websocketInvalid
)

type websocketFrameParser struct {
	state       websocketParseState
	header      []byte
	payload     []byte
	payloadLeft int64
	captureLeft int64
	truncated   bool
	fin         bool
	opcode      byte
	masked      bool
	mask        [4]byte
	maskOffset  int
	maxPayload  int64
}

func (parser *websocketFrameParser) Feed(data []byte, direction StreamDirection, body *websocketCaptureBody) {
	for len(data) > 0 {
		switch parser.state {
		case websocketHeader:
			needed, valid := websocketHeaderSize(parser.header)
			if !valid {
				parser.state = websocketInvalid
				continue
			}
			take := min(len(data), needed-len(parser.header))
			parser.header = append(parser.header, data[:take]...)
			data = data[take:]
			needed, valid = websocketHeaderSize(parser.header)
			if !valid {
				parser.state = websocketInvalid
				continue
			}
			if len(parser.header) == needed {
				parser.startFrame(direction, body)
			}

		case websocketPayload:
			take := min(int64(len(data)), parser.captureLeft)
			start := len(parser.payload)
			parser.payload = append(parser.payload, data[:take]...)
			if parser.masked {
				maskOffset := parser.maskOffset
				destination := parser.payload[start:]
				for index := range destination {
					destination[index] ^= parser.mask[maskOffset%len(parser.mask)]
					maskOffset++
				}
				parser.maskOffset = maskOffset
			}
			parser.captureLeft -= take
			parser.payloadLeft -= take
			data = data[take:]
			if parser.payloadLeft == 0 {
				body.emitFrame(direction, parser.fin, parser.opcode, parser.payload, parser.truncated)
				parser.reset()
			} else if parser.captureLeft == 0 {
				parser.state = websocketDiscard
			}

		case websocketDiscard:
			take := min(int64(len(data)), parser.payloadLeft)
			parser.payloadLeft -= take
			data = data[take:]
			if parser.payloadLeft == 0 {
				body.emitFrame(direction, parser.fin, parser.opcode, parser.payload, true)
				parser.reset()
			}

		case websocketInvalid:
			return
		}
	}
}

func (body *websocketCaptureBody) emitFrame(direction StreamDirection, fin bool, opcode byte, payload []byte, truncated bool) {
	body.proxy.emitStreamEvent(StreamEvent{
		ID:        body.proxy.nextStreamID(body.flowID),
		FlowID:    body.flowID,
		Timestamp: time.Now().UTC(),
		Type:      StreamEventWebSocketFrame,
		Direction: direction,
		Opcode:    websocketOpcodeName(fin, opcode),
		IsFinal:   fin,
		Payload:   append([]byte{}, payload...),
		Truncated: truncated,
	})
}

func websocketHeaderSize(header []byte) (int, bool) {
	if len(header) < 2 {
		return 2, true
	}
	size := 2
	switch header[1] & 0x7f {
	case 126:
		size += 2
	case 127:
		size += 8
	}
	if header[1]&0x80 != 0 {
		size += 4
	}
	return size, true
}

func (parser *websocketFrameParser) startFrame(direction StreamDirection, body *websocketCaptureBody) {
	parser.fin = parser.header[0]&0x80 != 0
	parser.opcode = parser.header[0] & 0x0f
	parser.masked = parser.header[1]&0x80 != 0
	length := int64(parser.header[1] & 0x7f)
	offset := 2
	switch length {
	case 126:
		length = int64(binary.BigEndian.Uint16(parser.header[offset:]))
		offset += 2
	case 127:
		raw := binary.BigEndian.Uint64(parser.header[offset:])
		if raw > math.MaxInt64 {
			parser.state = websocketInvalid
			return
		}
		length = int64(raw)
		offset += 8
	}
	if parser.masked {
		copy(parser.mask[:], parser.header[offset:offset+4])
	} else {
		parser.mask = [4]byte{}
	}
	parser.payloadLeft = length
	parser.maskOffset = 0

	if length == 0 {
		body.emitFrame(direction, parser.fin, parser.opcode, nil, false)
		parser.reset()
		return
	}

	limit := max(parser.maxPayload, 0)
	if length > limit {
		parser.truncated = true
		parser.captureLeft = limit
		if limit == 0 {
			parser.payload = nil
			parser.state = websocketDiscard
			return
		}
		parser.payload = make([]byte, 0, limit)
		parser.state = websocketPayload
		return
	}
	parser.truncated = false
	parser.captureLeft = length
	parser.payload = make([]byte, 0, length)
	parser.state = websocketPayload
}

func (parser *websocketFrameParser) reset() {
	parser.header = parser.header[:0]
	parser.payload = nil
	parser.payloadLeft = 0
	parser.captureLeft = 0
	parser.truncated = false
	parser.mask = [4]byte{}
	parser.maskOffset = 0
	parser.state = websocketHeader
}

func websocketOpcodeName(fin bool, opcode byte) string {
	switch opcode {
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
		return fmt.Sprintf("unknown_%d", opcode)
	}
}

type sseCaptureBody struct {
	body   io.ReadCloser
	proxy  *Proxy
	flowID string
	parser sseParser
}

func (p *Proxy) sseBody(body io.ReadCloser, flow *types.Flow) io.ReadCloser {
	return &sseCaptureBody{
		body:   body,
		proxy:  p,
		flowID: flow.ID,
	}
}

func (body *sseCaptureBody) Read(p []byte) (int, error) {
	n, err := body.body.Read(p)
	if n > 0 {
		body.parser.Feed(p[:n], body)
	}
	if err == io.EOF {
		body.parser.Finish(body)
	}
	return n, err
}

func (body *sseCaptureBody) Close() error {
	body.parser.Finish(body)
	return body.body.Close()
}

type sseParser struct {
	limit         int64
	line          []byte
	lineTruncated bool
	eventName     string
	lastEventID   string
	retry         int
	data          []byte
	dataTruncated bool
}

func (parser *sseParser) Feed(data []byte, body *sseCaptureBody) {
	if parser.limit == 0 {
		parser.limit = body.proxy.opts.MaxStreamPayloadBytes
		parser.data = []byte{}
	}
	for _, current := range data {
		if current != '\n' {
			if int64(len(parser.line)) < parser.limit {
				parser.line = append(parser.line, current)
			} else {
				parser.lineTruncated = true
			}
			continue
		}
		parser.completeLine(body)
	}
}

func (parser *sseParser) completeLine(body *sseCaptureBody) {
	line := parser.line
	if len(line) > 0 && line[len(line)-1] == '\r' {
		line = line[:len(line)-1]
	}
	parser.line = parser.line[:0]

	if len(line) == 0 {
		if len(parser.data) > 0 {
			body.emitEvent(parser.eventName, parser.lastEventID, parser.retry, parser.data, parser.lineTruncated || parser.dataTruncated)
		}
		parser.eventName = ""
		parser.lastEventID = ""
		parser.retry = 0
		parser.data = parser.data[:0]
		parser.lineTruncated = false
		parser.dataTruncated = false
		return
	}

	field, value := line, []byte{}
	if colon := bytes.IndexByte(line, ':'); colon >= 0 {
		field, value = line[:colon], line[colon+1:]
		if len(value) > 0 && value[0] == ' ' {
			value = value[1:]
		}
	}
	switch string(field) {
	case "data":
		if len(parser.data) > 0 {
			if int64(len(parser.data))+1 <= parser.limit {
				parser.data = append(parser.data, '\n')
			} else {
				parser.dataTruncated = true
			}
		}
		remaining := parser.limit - int64(len(parser.data))
		if remaining < int64(len(value)) {
			if remaining > 0 {
				parser.data = append(parser.data, value[:remaining]...)
			}
			parser.dataTruncated = true
		} else {
			parser.data = append(parser.data, value...)
		}
	case "event":
		parser.eventName = string(value)
	case "id":
		if !bytes.ContainsRune(value, 0) {
			parser.lastEventID = string(value)
		}
	case "retry":
		if n, err := strconv.Atoi(strings.TrimSpace(string(value))); err == nil && n >= 0 {
			parser.retry = n
		}
	}
}

func (parser *sseParser) Finish(body *sseCaptureBody) {
	if parser.data == nil {
		return
	}
	if parser.line != nil {
		parser.completeLine(body)
		parser.line = nil
	}
	if len(parser.data) > 0 {
		body.emitEvent(parser.eventName, parser.lastEventID, parser.retry, parser.data, parser.lineTruncated || parser.dataTruncated)
		parser.data = nil
		parser.eventName = ""
		parser.lastEventID = ""
		parser.retry = 0
	}
}

func (body *sseCaptureBody) emitEvent(eventName, lastEventID string, retry int, payload []byte, truncated bool) {
	body.proxy.emitStreamEvent(StreamEvent{
		ID:          body.proxy.nextStreamID(body.flowID),
		FlowID:      body.flowID,
		Timestamp:   time.Now().UTC(),
		Type:        StreamEventSSE,
		Direction:   StreamDirectionServerClient,
		Event:       eventName,
		LastEventID: lastEventID,
		Retry:       retry,
		Payload:     append([]byte{}, payload...),
		Truncated:   truncated,
	})
}
