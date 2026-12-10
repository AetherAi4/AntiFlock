package runtime

import (
	"context"
	"crypto/ed25519"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DBarr3/AntiFlock/agent/collectors"
	antiflockv1 "github.com/DBarr3/AntiFlock/api/gen/go/antiflock/v1"
	"github.com/DBarr3/AntiFlock/internal/model"
)

type submitterFunc func(context.Context, *antiflockv1.SubmitEventBatchRequest) (*antiflockv1.EventBatchAck, error)

func (function submitterFunc) Submit(ctx context.Context, request *antiflockv1.SubmitEventBatchRequest) (*antiflockv1.EventBatchAck, error) {
	return function(ctx, request)
}

func TestRunRetriesContinuousCollectionAfterTransientFailure(t *testing.T) {
	queue, err := OpenQueue(t.TempDir(), "node-agent-1")
	if err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	calls := 0
	loop, err := NewLoop(LoopConfig{
		DeploymentID: "deployment-1", NodeID: "node-agent-1", BootID: "boot-1", Interval: time.Second, Queue: queue,
		Collector: CollectorFunc(func(context.Context) (*collectors.Collection, error) {
			calls++
			if calls == 1 {
				return nil, errors.New("temporary collector failure")
			}
			cancel()
			return &collectors.Collection{Snapshot: &antiflockv1.ObservationSnapshot{}}, nil
		}),
		Signer: collectors.EventSignerFunc(func(*model.EventEnvelope) error { return nil }),
		Submitter: submitterFunc(func(context.Context, *antiflockv1.SubmitEventBatchRequest) (*antiflockv1.EventBatchAck, error) {
			return nil, errors.New("unexpected submission")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := loop.Run(ctx); err != nil {
		t.Fatalf("continuous retry returned %v", err)
	}
	if calls != 2 {
		t.Fatalf("collection attempts = %d, want 2", calls)
	}
}

// Lane 113: when the loop is told to stop it signs the route sensor's clean stop; a killed process never does.
func TestRunSignsTheBLU4StopWhenToldToStop(t *testing.T) {
	queue, err := OpenQueue(t.TempDir(), "node-agent-1")
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	spool, err := collectors.NewBLU4Spool(dir, "fixture-vps-02", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	payload, err := os.ReadFile("../../internal/model/testdata/blu4-contract-v1/valid/observation-l0-route.facts.json")
	if err != nil {
		t.Fatal(err)
	}
	if _, err := spool.Emit(payload, time.UnixMilli(1796342400000)); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	loop, err := NewLoop(LoopConfig{
		DeploymentID: "deployment-1", NodeID: "node-agent-1", BootID: "boot-1", Interval: time.Second, Queue: queue,
		BLU4: spool, Clock: func() time.Time { return time.UnixMilli(1796342460000) },
		Collector: CollectorFunc(func(context.Context) (*collectors.Collection, error) {
			cancel()
			return &collectors.Collection{Snapshot: &antiflockv1.ObservationSnapshot{}}, nil
		}),
		Signer: collectors.EventSignerFunc(func(*model.EventEnvelope) error { return nil }),
		Submitter: submitterFunc(func(context.Context, *antiflockv1.SubmitEventBatchRequest) (*antiflockv1.EventBatchAck, error) {
			return nil, errors.New("unexpected submission")
		}),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := loop.Run(ctx); err != nil {
		t.Fatalf("a clean stop returned %v", err)
	}
	stops, _ := filepath.Glob(filepath.Join(dir, "*-00000000000000000002.json"))
	if len(stops) != 1 {
		t.Fatalf("one stop record expected, found %v", stops)
	}
	raw, _ := os.ReadFile(stops[0])
	if !strings.Contains(string(raw), `"rule_id":"blu4.sensor-stop"`) || !strings.Contains(string(raw), `"at_ms":1796342460000`) {
		t.Fatalf("stop record: %s", raw)
	}
}
