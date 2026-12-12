// Package sqlite implements store.Store on top of a pure-Go SQLite driver
// (modernc.org/sqlite — no CGo required). Flows are kept in a single table;
// map/slice fields are JSON-encoded into TEXT columns.
package sqlite

import (
	"context"
	"database/sql"
	"encoding/base64"
	"errors"
	"fmt"
	"strconv"
	"strings"
	"time"

	_ "modernc.org/sqlite" // registers the "sqlite" database/sql driver

	"github.com/overkazaf/cap/internal/store"
	"github.com/overkazaf/cap/internal/types"
)

var (
	_ store.Store       = (*SQLiteStore)(nil)
	_ store.StreamStore = (*SQLiteStore)(nil)
)

// ErrNotFound is returned (wrapped) by operations that reference a flow ID
// that does not exist in the store.
var ErrNotFound = errors.New("sqlite: flow not found")

// SQLiteStore is a store.Store backed by a single SQLite database file (or
// an in-memory database for tests).
type SQLiteStore struct {
	db *sql.DB
}

const schema = `
CREATE TABLE IF NOT EXISTS flows (
	id             TEXT PRIMARY KEY,
	timestamp      INTEGER NOT NULL,
	method         TEXT NOT NULL DEFAULT '',
	url            TEXT NOT NULL DEFAULT '',
	host           TEXT NOT NULL DEFAULT '',
	path           TEXT NOT NULL DEFAULT '',
	req_headers    TEXT NOT NULL DEFAULT '{}',
	req_body       BLOB,
	req_body_type  TEXT NOT NULL DEFAULT '',
	status         INTEGER NOT NULL DEFAULT 0,
	resp_headers   TEXT NOT NULL DEFAULT '{}',
	resp_body      BLOB,
	resp_body_type TEXT NOT NULL DEFAULT '',
	latency_ms     INTEGER NOT NULL DEFAULT 0,
	tags           TEXT NOT NULL DEFAULT '[]',
	sign_params    TEXT NOT NULL DEFAULT '[]',
	source_ref     TEXT
);
CREATE INDEX IF NOT EXISTS idx_flows_host   ON flows(host);
CREATE INDEX IF NOT EXISTS idx_flows_method ON flows(method);
CREATE INDEX IF NOT EXISTS idx_flows_status ON flows(status);

CREATE TABLE IF NOT EXISTS ws_frames (
	id          TEXT PRIMARY KEY,
	flow_id     TEXT NOT NULL,
	timestamp   INTEGER NOT NULL,
	direction   TEXT NOT NULL DEFAULT '',
	opcode      TEXT NOT NULL DEFAULT '',
	opcode_num  INTEGER NOT NULL DEFAULT 0,
	payload     TEXT NOT NULL DEFAULT '',
	payload_b64 TEXT NOT NULL DEFAULT '',
	size        INTEGER NOT NULL DEFAULT 0,
	is_final    INTEGER NOT NULL DEFAULT 1
);
CREATE INDEX IF NOT EXISTS idx_ws_frames_flow_id ON ws_frames(flow_id, timestamp);

CREATE TABLE IF NOT EXISTS sse_events (
	id          TEXT PRIMARY KEY,
	flow_id     TEXT NOT NULL,
	timestamp   INTEGER NOT NULL,
	event       TEXT NOT NULL DEFAULT '',
	event_id    TEXT NOT NULL DEFAULT '',
	data        TEXT NOT NULL DEFAULT '',
	retry       INTEGER NOT NULL DEFAULT 0
);
CREATE INDEX IF NOT EXISTS idx_sse_events_flow_id ON sse_events(flow_id, timestamp);
`

const flowColumns = `id, timestamp, method, url, host, path, req_headers, req_body, req_body_type,
	status, resp_headers, resp_body, resp_body_type, latency_ms, tags, sign_params, source_ref`

// New opens (creating if necessary) a SQLite-backed store at dsn. Pass
// ":memory:" for an ephemeral database (tests); pass a file path for
// persistent storage, e.g. "~/.cap/flows.db".
//
// The connection pool is capped at a single connection. modernc.org/sqlite
// gives each new connection to ":memory:" its own private, empty database,
// so pooling would silently "lose" previously saved rows; pinning to one
// connection also sidesteps SQLITE_BUSY without relying solely on
// busy_timeout for this single-process tool.
func New(dsn string) (*SQLiteStore, error) {
	db, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("sqlite: open %q: %w", dsn, err)
	}
	db.SetMaxOpenConns(1)

	if _, err := db.Exec("PRAGMA journal_mode = WAL;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: set journal_mode: %w", err)
	}
	if _, err := db.Exec("PRAGMA busy_timeout = 5000;"); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: set busy_timeout: %w", err)
	}
	if _, err := db.Exec(schema); err != nil {
		db.Close()
		return nil, fmt.Errorf("sqlite: create schema: %w", err)
	}

	return &SQLiteStore{db: db}, nil
}

// SaveFlow inserts f, or replaces the existing row with the same ID
// (upsert) — convenient for re-saving a flow after local mutation, since the
// store has no separate "UpdateFlow" method.
func (s *SQLiteStore) SaveFlow(f *types.Flow) error {
	if f == nil {
		return errors.New("sqlite: SaveFlow: flow is nil")
	}
	if f.ID == "" {
		return errors.New("sqlite: SaveFlow: flow ID is required")
	}

	reqHeaders, err := marshalJSON(f.ReqHeaders)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: encode req_headers: %w", f.ID, err)
	}
	respHeaders, err := marshalJSON(f.RespHeaders)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: encode resp_headers: %w", f.ID, err)
	}
	tags, err := marshalJSON(f.Tags)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: encode tags: %w", f.ID, err)
	}
	signParams, err := marshalJSON(f.SignParams)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: encode sign_params: %w", f.ID, err)
	}
	sourceRef, err := marshalSourceRef(f.SourceRef)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: encode source_ref: %w", f.ID, err)
	}

	const q = `INSERT INTO flows (` + flowColumns + `)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			timestamp = excluded.timestamp,
			method = excluded.method,
			url = excluded.url,
			host = excluded.host,
			path = excluded.path,
			req_headers = excluded.req_headers,
			req_body = excluded.req_body,
			req_body_type = excluded.req_body_type,
			status = excluded.status,
			resp_headers = excluded.resp_headers,
			resp_body = excluded.resp_body,
			resp_body_type = excluded.resp_body_type,
			latency_ms = excluded.latency_ms,
			tags = excluded.tags,
			sign_params = excluded.sign_params,
			source_ref = excluded.source_ref`

	_, err = s.db.Exec(q,
		f.ID, f.Timestamp.UnixNano(), f.Method, f.URL, f.Host, f.Path,
		reqHeaders, f.ReqBody, f.ReqBodyType,
		f.Status, respHeaders, f.RespBody, f.RespBodyType,
		f.LatencyMs, tags, signParams, sourceRef,
	)
	if err != nil {
		return fmt.Errorf("sqlite: SaveFlow %q: %w", f.ID, err)
	}
	return nil
}

// GetFlow returns the flow with the given ID, or an error wrapping
// ErrNotFound if it does not exist.
func (s *SQLiteStore) GetFlow(id string) (*types.Flow, error) {
	row := s.db.QueryRow(`SELECT `+flowColumns+` FROM flows WHERE id = ?`, id)
	f, err := scanFlow(row)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, fmt.Errorf("sqlite: GetFlow %q: %w", id, ErrNotFound)
	}
	if err != nil {
		return nil, fmt.Errorf("sqlite: GetFlow %q: %w", id, err)
	}
	return f, nil
}

// ListFlows returns flows matching filter, newest first (by Timestamp).
//
// Host and Method match exactly; Path, Tag, and Search match as substrings
// (Tag matches against the flow's JSON-encoded tag array, so it cannot
// match across array entries). StatusFrom/StatusTo bound the status code
// inclusively and are ignored when <= 0. Limit/Offset paginate the ordered
// result set; Limit <= 0 means "no limit".
func (s *SQLiteStore) ListFlows(filter types.FlowFilter) ([]*types.Flow, error) {
	var where []string
	var args []any

	if filter.Host != "" {
		where = append(where, "host = ?")
		args = append(args, filter.Host)
	}
	if filter.Method != "" {
		where = append(where, "method = ?")
		args = append(args, filter.Method)
	}
	if filter.Path != "" {
		where = append(where, "path LIKE ? ESCAPE '\\'")
		args = append(args, likePattern(filter.Path))
	}
	if filter.StatusFrom > 0 {
		where = append(where, "status >= ?")
		args = append(args, filter.StatusFrom)
	}
	if filter.StatusTo > 0 {
		where = append(where, "status <= ?")
		args = append(args, filter.StatusTo)
	}
	if filter.Tag != "" {
		where = append(where, "tags LIKE ?")
		args = append(args, `%"`+filter.Tag+`"%`)
	}
	if tokens := strings.Fields(filter.Search); len(tokens) > 0 {
		for _, tok := range tokens {
			tok = strings.TrimPrefix(tok, "#")
			if tok == "" {
				continue
			}
			where = append(where, "(id LIKE ? ESCAPE '\\' OR method LIKE ? ESCAPE '\\' OR host LIKE ? ESCAPE '\\' OR path LIKE ? ESCAPE '\\' OR url LIKE ? ESCAPE '\\' OR CAST(status AS TEXT) LIKE ? ESCAPE '\\' OR CAST(req_body AS TEXT) LIKE ? ESCAPE '\\' OR CAST(resp_body AS TEXT) LIKE ? ESCAPE '\\')")
			p := likePattern(tok)
			args = append(args, p, p, p, p, p, p, p, p)
		}
	}

	var q strings.Builder
	q.WriteString("SELECT ")
	q.WriteString(flowColumns)
	q.WriteString(" FROM flows")
	if len(where) > 0 {
		q.WriteString(" WHERE ")
		q.WriteString(strings.Join(where, " AND "))
	}
	q.WriteString(" ORDER BY timestamp DESC")

	if filter.Limit > 0 {
		q.WriteString(" LIMIT ?")
		args = append(args, filter.Limit)
		if filter.Offset > 0 {
			q.WriteString(" OFFSET ?")
			args = append(args, filter.Offset)
		}
	} else if filter.Offset > 0 {
		// SQLite requires a LIMIT clause before OFFSET; -1 means unbounded.
		q.WriteString(" LIMIT -1 OFFSET ?")
		args = append(args, filter.Offset)
	}

	rows, err := s.db.Query(q.String(), args...)
	if err != nil {
		return nil, fmt.Errorf("sqlite: ListFlows: %w", err)
	}
	defer rows.Close()

	flows := make([]*types.Flow, 0)
	for rows.Next() {
		f, err := scanFlow(rows)
		if err != nil {
			return nil, fmt.Errorf("sqlite: ListFlows: scan: %w", err)
		}
		flows = append(flows, f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: ListFlows: %w", err)
	}
	return flows, nil
}

// DeleteFlow removes the flow with the given ID along with any captured
// WebSocket frames or SSE events associated with it. Deleting a non-existent
// ID is not an error.
func (s *SQLiteStore) DeleteFlow(id string) error {
	if _, err := s.db.Exec("DELETE FROM ws_frames WHERE flow_id = ?", id); err != nil {
		return fmt.Errorf("sqlite: DeleteFlow %q ws_frames: %w", id, err)
	}
	if _, err := s.db.Exec("DELETE FROM sse_events WHERE flow_id = ?", id); err != nil {
		return fmt.Errorf("sqlite: DeleteFlow %q sse_events: %w", id, err)
	}
	if _, err := s.db.Exec("DELETE FROM flows WHERE id = ?", id); err != nil {
		return fmt.Errorf("sqlite: DeleteFlow %q: %w", id, err)
	}
	return nil
}

// SaveWSFrame inserts or updates a captured WebSocket frame linked to a flow.
func (s *SQLiteStore) SaveWSFrame(ctx context.Context, frame *types.WSFrame) error {
	if frame == nil {
		return errors.New("sqlite: SaveWSFrame: frame is nil")
	}
	if strings.TrimSpace(frame.FlowID) == "" {
		return errors.New("sqlite: SaveWSFrame: flow_id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cp := *frame
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = fmt.Sprintf("%s-ws-%d", cp.FlowID, time.Now().UnixNano())
	}
	cp.Normalize()

	isFinal := 0
	if cp.IsFinal {
		isFinal = 1
	}

	const q = `INSERT INTO ws_frames (id, flow_id, timestamp, direction, opcode, opcode_num, payload, payload_b64, size, is_final)
		VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			flow_id = excluded.flow_id,
			timestamp = excluded.timestamp,
			direction = excluded.direction,
			opcode = excluded.opcode,
			opcode_num = excluded.opcode_num,
			payload = excluded.payload,
			payload_b64 = excluded.payload_b64,
			size = excluded.size,
			is_final = excluded.is_final`

	if _, err := s.db.ExecContext(ctx, q,
		cp.ID, cp.FlowID, cp.Timestamp.UnixNano(), cp.Direction,
		cp.OpcodeName, cp.Opcode, cp.Payload, cp.PayloadB64, cp.Size, isFinal,
	); err != nil {
		return fmt.Errorf("sqlite: SaveWSFrame %q: %w", cp.ID, err)
	}
	return nil
}

// GetWSFrames returns all captured WebSocket frames for flowID in chronological order.
func (s *SQLiteStore) GetWSFrames(ctx context.Context, flowID string) ([]*types.WSFrame, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	const q = `SELECT id, flow_id, timestamp, direction, opcode, opcode_num, payload, payload_b64, size, is_final
		FROM ws_frames WHERE flow_id = ? ORDER BY timestamp ASC, rowid ASC`
	rows, err := s.db.QueryContext(ctx, q, flowID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: GetWSFrames %q: %w", flowID, err)
	}
	defer rows.Close()

	out := make([]*types.WSFrame, 0)
	for rows.Next() {
		var f types.WSFrame
		var tsNano int64
		var isFinal int
		if err := rows.Scan(
			&f.ID, &f.FlowID, &tsNano, &f.Direction,
			&f.OpcodeName, &f.Opcode, &f.Payload, &f.PayloadB64, &f.Size, &isFinal,
		); err != nil {
			return nil, fmt.Errorf("sqlite: GetWSFrames %q: scan: %w", flowID, err)
		}
		f.Timestamp = time.Unix(0, tsNano).UTC()
		f.IsFinal = isFinal != 0
		f.Len = f.Size
		if f.PayloadB64 != "" {
			if raw, err := base64.StdEncoding.DecodeString(f.PayloadB64); err == nil {
				f.Data = raw
			}
		} else if f.Payload != "" {
			f.Data = []byte(f.Payload)
		}
		out = append(out, &f)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: GetWSFrames %q: %w", flowID, err)
	}
	return out, nil
}

// SaveSSEEvent inserts or updates a captured Server-Sent Event linked to a flow.
func (s *SQLiteStore) SaveSSEEvent(ctx context.Context, ev *types.SSEEvent) error {
	if ev == nil {
		return errors.New("sqlite: SaveSSEEvent: event is nil")
	}
	if strings.TrimSpace(ev.FlowID) == "" {
		return errors.New("sqlite: SaveSSEEvent: flow_id is required")
	}
	if ctx == nil {
		ctx = context.Background()
	}

	cp := *ev
	if strings.TrimSpace(cp.ID) == "" {
		cp.ID = fmt.Sprintf("%s-sse-%d", cp.FlowID, time.Now().UnixNano())
	}
	cp.Normalize()

	const q = `INSERT INTO sse_events (id, flow_id, timestamp, event, event_id, data, retry)
		VALUES (?, ?, ?, ?, ?, ?, ?)
		ON CONFLICT(id) DO UPDATE SET
			flow_id = excluded.flow_id,
			timestamp = excluded.timestamp,
			event = excluded.event,
			event_id = excluded.event_id,
			data = excluded.data,
			retry = excluded.retry`

	if _, err := s.db.ExecContext(ctx, q,
		cp.ID, cp.FlowID, cp.Timestamp.UnixNano(), cp.Event, cp.EventID, cp.Data, cp.Retry,
	); err != nil {
		return fmt.Errorf("sqlite: SaveSSEEvent %q: %w", cp.ID, err)
	}
	return nil
}

// GetSSEEvents returns all captured Server-Sent Events for flowID in chronological order.
func (s *SQLiteStore) GetSSEEvents(ctx context.Context, flowID string) ([]*types.SSEEvent, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	const q = `SELECT id, flow_id, timestamp, event, event_id, data, retry
		FROM sse_events WHERE flow_id = ? ORDER BY timestamp ASC, rowid ASC`
	rows, err := s.db.QueryContext(ctx, q, flowID)
	if err != nil {
		return nil, fmt.Errorf("sqlite: GetSSEEvents %q: %w", flowID, err)
	}
	defer rows.Close()

	out := make([]*types.SSEEvent, 0)
	for rows.Next() {
		var e types.SSEEvent
		var tsNano int64
		if err := rows.Scan(
			&e.ID, &e.FlowID, &tsNano, &e.Event, &e.EventID, &e.Data, &e.Retry,
		); err != nil {
			return nil, fmt.Errorf("sqlite: GetSSEEvents %q: scan: %w", flowID, err)
		}
		e.Timestamp = time.Unix(0, tsNano).UTC()
		e.EventType = e.Event
		out = append(out, &e)
	}
	if err := rows.Err(); err != nil {
		return nil, fmt.Errorf("sqlite: GetSSEEvents %q: %w", flowID, err)
	}
	return out, nil
}

// MaxFlowSeq scans persisted flow IDs with the canonical "f<N>" numeric format
// and returns the maximum numeric sequence value, or 0 when none exist.
func (s *SQLiteStore) MaxFlowSeq(ctx context.Context) (int64, error) {
	if ctx == nil {
		ctx = context.Background()
	}
	rows, err := s.db.QueryContext(ctx, `SELECT id FROM flows WHERE id LIKE 'f%'`)
	if err != nil {
		return 0, fmt.Errorf("sqlite: MaxFlowSeq: %w", err)
	}
	defer rows.Close()

	var maxSeq int64
	for rows.Next() {
		var id string
		if err := rows.Scan(&id); err != nil {
			return 0, fmt.Errorf("sqlite: MaxFlowSeq: scan: %w", err)
		}
		if seq, ok := parseFlowSeqID(id); ok && seq > maxSeq {
			maxSeq = seq
		}
	}
	if err := rows.Err(); err != nil {
		return 0, fmt.Errorf("sqlite: MaxFlowSeq: %w", err)
	}
	return maxSeq, nil
}

func parseFlowSeqID(id string) (int64, bool) {
	if len(id) < 2 || id[0] != 'f' {
		return 0, false
	}
	suffix := id[1:]
	for i := 0; i < len(suffix); i++ {
		if suffix[i] < '0' || suffix[i] > '9' {
			return 0, false
		}
	}
	v, err := strconv.ParseInt(suffix, 10, 64)
	if err != nil || v <= 0 {
		return 0, false
	}
	return v, true
}

// UpdateTags replaces the tag set of the flow with the given ID.
func (s *SQLiteStore) UpdateTags(id string, tags []string) error {
	b, err := marshalJSON(tags)
	if err != nil {
		return fmt.Errorf("sqlite: UpdateTags %q: encode tags: %w", id, err)
	}
	res, err := s.db.Exec("UPDATE flows SET tags = ? WHERE id = ?", b, id)
	if err != nil {
		return fmt.Errorf("sqlite: UpdateTags %q: %w", id, err)
	}
	return requireRowUpdated(res, id)
}

// UpdateSourceRef sets (or clears, if ref is nil) the source-code reference
// for the flow with the given ID.
func (s *SQLiteStore) UpdateSourceRef(id string, ref *types.SourceRef) error {
	v, err := marshalSourceRef(ref)
	if err != nil {
		return fmt.Errorf("sqlite: UpdateSourceRef %q: encode source_ref: %w", id, err)
	}
	res, err := s.db.Exec("UPDATE flows SET source_ref = ? WHERE id = ?", v, id)
	if err != nil {
		return fmt.Errorf("sqlite: UpdateSourceRef %q: %w", id, err)
	}
	return requireRowUpdated(res, id)
}

// Close releases the underlying database handle.
func (s *SQLiteStore) Close() error {
	return s.db.Close()
}

// requireRowUpdated turns a successful but no-op UPDATE (unknown id) into an
// ErrNotFound. Drivers that can't report RowsAffected are tolerated: we only
// escalate when the driver positively confirms zero rows changed.
func requireRowUpdated(res sql.Result, id string) error {
	n, err := res.RowsAffected()
	if err != nil {
		return nil
	}
	if n == 0 {
		return fmt.Errorf("sqlite: %q: %w", id, ErrNotFound)
	}
	return nil
}

// likePattern wraps s for a substring LIKE match, escaping SQLite's LIKE
// wildcards so literal '%' and '_' in user-supplied filter values (e.g. a
// path or search term) aren't misinterpreted.
func likePattern(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `%`, `\%`, `_`, `\_`)
	return "%" + r.Replace(s) + "%"
}

// rowScanner is satisfied by both *sql.Row and *sql.Rows, letting GetFlow
// and ListFlows share one scan routine.
type rowScanner interface {
	Scan(dest ...any) error
}

func scanFlow(row rowScanner) (*types.Flow, error) {
	var f types.Flow
	var tsNano int64
	var reqHeaders, respHeaders, tags, signParams string
	var sourceRef sql.NullString

	err := row.Scan(
		&f.ID, &tsNano, &f.Method, &f.URL, &f.Host, &f.Path,
		&reqHeaders, &f.ReqBody, &f.ReqBodyType,
		&f.Status, &respHeaders, &f.RespBody, &f.RespBodyType,
		&f.LatencyMs, &tags, &signParams, &sourceRef,
	)
	if err != nil {
		return nil, err
	}

	f.Timestamp = time.Unix(0, tsNano).UTC()

	if err := unmarshalJSON(reqHeaders, &f.ReqHeaders); err != nil {
		return nil, fmt.Errorf("decode req_headers: %w", err)
	}
	if err := unmarshalJSON(respHeaders, &f.RespHeaders); err != nil {
		return nil, fmt.Errorf("decode resp_headers: %w", err)
	}
	if err := unmarshalJSON(tags, &f.Tags); err != nil {
		return nil, fmt.Errorf("decode tags: %w", err)
	}
	if err := unmarshalJSON(signParams, &f.SignParams); err != nil {
		return nil, fmt.Errorf("decode sign_params: %w", err)
	}
	if sourceRef.Valid {
		ref, err := unmarshalSourceRef(sourceRef.String)
		if err != nil {
			return nil, fmt.Errorf("decode source_ref: %w", err)
		}
		f.SourceRef = ref
	}

	return &f, nil
}
