package store

import (
	"context"

	"github.com/overkazaf/cap/internal/types"
)

type Store interface {
	SaveFlow(flow *types.Flow) error
	GetFlow(id string) (*types.Flow, error)
	ListFlows(filter types.FlowFilter) ([]*types.Flow, error)
	DeleteFlow(id string) error
	UpdateTags(id string, tags []string) error
	UpdateSourceRef(id string, ref *types.SourceRef) error
	Close() error
}

// StreamStore is an optional extension implemented by persistent stores (such
// as *sqlite.SQLiteStore) that record captured WebSocket frames, Server-Sent
// Events, and track the highest sequential flow ID across restarts.
type StreamStore interface {
	SaveWSFrame(ctx context.Context, frame *types.WSFrame) error
	GetWSFrames(ctx context.Context, flowID string) ([]*types.WSFrame, error)
	SaveSSEEvent(ctx context.Context, ev *types.SSEEvent) error
	GetSSEEvents(ctx context.Context, flowID string) ([]*types.SSEEvent, error)
	MaxFlowSeq(ctx context.Context) (int64, error)
}
