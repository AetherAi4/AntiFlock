package runtime

import (
	"context"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/DBarr3/AntiFlock/agent/collectors"
	antiflockv1 "github.com/DBarr3/AntiFlock/api/gen/go/antiflock/v1"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

// Collector is the narrow, read-only observation source consumed by Loop.
type Collector interface {
	Collect(context.Context) (*collectors.Collection, error)
}

// CollectorFunc adapts a verified read-only collection function to the loop.
type CollectorFunc func(context.Context) (*collectors.Collection, error)

func (function CollectorFunc) Collect(ctx context.Context) (*collectors.Collection, error) {
	return function(ctx)
}

// Submitter is satisfied by ingest.Client. It receives only already-signed
// envelopes that have first crossed the durable Queue boundary.
type Submitter interface {
	Submit(context.Context, *antiflockv1.SubmitEventBatchRequest) (*antiflockv1.EventBatchAck, error)
}

type LoopConfig struct {
	DeploymentID string
	NodeID       string
	BootID       string
	Interval     time.Duration
	Collector    Collector
	L0Route      *collectors.L0RouteCollector
	L0Native     *collectors.L0NativeCollector
	BLU4         *collectors.BLU4Spool
	Queue        *Queue
	Signer       collectors.EventSigner
	Submitter    Submitter
	Clock        func() time.Time
}

// Loop performs continuous collection without host mutation. Collection
// failure leaves already queued telemetry untouched; submission failure leaves
// the exact signed batch on disk for the next attempt.
type Loop struct {
	config  LoopConfig
	builder *collectors.TelemetryBuilder
}

func NewLoop(config LoopConfig) (*Loop, error) {
	if strings.TrimSpace(config.DeploymentID) == "" || strings.TrimSpace(config.NodeID) == "" || strings.TrimSpace(config.BootID) == "" ||
		config.Collector == nil || config.Queue == nil || config.Signer == nil || config.Submitter == nil {
		return nil, errors.New("agent loop requires deployment, node, boot, collector, queue, signer, and submitter")
	}
	if config.Interval == 0 {
		config.Interval = 30 * time.Second
	}
	if (config.L0Route != nil || config.L0Native != nil) && config.Interval != time.Minute {
		return nil, errors.New("L0 route collection requires a 60-second interval")
	}
	if config.Interval < time.Second || config.Interval > 24*time.Hour {
		return nil, errors.New("agent collection interval must be between one second and 24 hours")
	}
	if config.Clock == nil {
		config.Clock = func() time.Time { return time.Now().UTC() }
	}
	builder, err := collectors.NewTelemetryBuilder(config.DeploymentID, config.NodeID, config.BootID, config.Queue, config.Signer, config.Clock)
	if err != nil {
		return nil, err
	}
	return &Loop{config: config, builder: builder}, nil
}

// Run executes an immediate collection, then repeats at the configured
// interval. A collection or delivery failure leaves the durable queue intact
// and is retried on the next interval; --once callers use RunOnce directly
// when they need the error returned to their supervisor.
func (loop *Loop) Run(ctx context.Context) error {
	if loop == nil {
		return errors.New("agent loop is required")
	}
	for {
		started := time.Now()
		_ = loop.RunOnce(ctx)
		if ctx.Err() != nil {
			return loop.blu4Stop()
		}
		delay := loop.config.Interval
		if loop.config.L0Route != nil || loop.config.L0Native != nil {
			delay = max(0, delay-time.Since(started))
		}
		timer := time.NewTimer(delay)
		select {
		case <-ctx.Done():
			timer.Stop()
			return loop.blu4Stop()
		case <-timer.C:
		}
	}
}

func (loop *Loop) RunOnce(ctx context.Context) error {
	if loop == nil {
		return errors.New("agent loop is required")
	}
	collection, collectionErr := loop.config.Collector.Collect(ctx)
	if collectionErr != nil && loop.config.L0Route == nil && loop.config.L0Native == nil {
		return fmt.Errorf("collect agent metadata: %w", collectionErr)
	}
	observations := collection.Observations()
	if loop.config.L0Route != nil {
		routes, routeErr := loop.config.L0Route.Collect(ctx)
		observations = append(observations, routes...)
		if routeErr != nil {
			collectionErr = errors.Join(collectionErr, routeErr, loop.blu4Heartbeat(false, true))
		} else if loop.config.BLU4 != nil {
			// One BLU4 observation per plane for the whole cycle, not one per route target: a healthy
			// target must not read as the sensor withdrawing a failing one. A spool failure never
			// blocks event submission; it is reported after the drain.
			payloads := make([][]byte, 0, len(routes))
			var cycleAt time.Time
			for _, route := range routes {
				value, ok := route.Payload.(*wrapperspb.BytesValue)
				if !ok {
					continue
				}
				payloads = append(payloads, value.GetValue())
				if route.ObservedAt.After(cycleAt) {
					cycleAt = route.ObservedAt
				}
			}
			spoolOK := len(payloads) != 0 && len(payloads) == len(routes)
			if spoolOK {
				if _, err := loop.config.BLU4.EmitCycle(payloads, cycleAt); err != nil {
					spoolOK = false
					collectionErr = errors.Join(collectionErr, fmt.Errorf("BLU4 spool: %w", err))
				}
			}
			if err := loop.blu4Heartbeat(len(payloads) != 0, spoolOK); err != nil {
				collectionErr = errors.Join(collectionErr, fmt.Errorf("BLU4 heartbeat: %w", err))
			}
		}
	}
	var stamps map[string]collectors.NativeStamp
	if loop.config.L0Native != nil {
		rows, updates, err := loop.config.L0Native.Collect(ctx, loop.config.Queue.nativeStamps())
		observations = append(observations, rows...)
		stamps = updates
		collectionErr = errors.Join(collectionErr, err)
	}
	entries := make([]QueueEntry, 0, len(observations))
	for _, observation := range observations {
		event, priority, buildErr := loop.builder.Build(ctx, observation)
		if buildErr != nil {
			return fmt.Errorf("build agent observation: %w", buildErr)
		}
		entries = append(entries, QueueEntry{Event: event, Priority: priority})
	}
	if len(entries) != 0 {
		if err := loop.config.Queue.enqueueNative(ctx, entries, stamps); err != nil {
			return fmt.Errorf("persist agent collection: %w", err)
		}
	}
	if err := loop.drain(ctx); err != nil {
		return err
	}
	return collectionErr
}

func (loop *Loop) drain(ctx context.Context) error {
	for {
		events, err := loop.config.Queue.Batch(ctx, 256)
		if err != nil {
			return err
		}
		if len(events) == 0 {
			return nil
		}
		batchID := fmt.Sprintf("batch-%s-%s-%d-%d", loop.config.NodeID, loop.config.BootID, events[0].GetSequence(), events[len(events)-1].GetSequence())
		request := &antiflockv1.SubmitEventBatchRequest{Batch: &antiflockv1.EventBatch{BatchId: batchID, NodeId: loop.config.NodeID, Events: events}}
		if _, err := loop.config.Submitter.Submit(ctx, request); err != nil {
			return fmt.Errorf("submit durable agent batch: %w", err)
		}
		if err := loop.config.Queue.Acknowledge(ctx, events); err != nil {
			return fmt.Errorf("acknowledge durable agent batch: %w", err)
		}
	}
}

// blu4Stop signs the route sensor's clean stop (Lane 113) once the loop is told to stop. A process that is killed
// never gets here, so its chain simply ends and a coverage map shows the plane blind; one that stops cleanly shows
// it stopped, with the time.
func (loop *Loop) blu4Stop() error {
	if loop.config.BLU4 == nil {
		return nil
	}
	_, err := loop.config.BLU4.EmitStop("clean-shutdown", loop.config.Clock())
	return err
}

// blu4Heartbeat writes the sensor kit heartbeat for every L0 origin in the BLU4 spool. It runs once per
// cycle, so a coverage map over the spool uses an interval of twice the agent interval.
func (loop *Loop) blu4Heartbeat(collected, spooled bool) error {
	if loop.config.BLU4 == nil {
		return nil
	}
	_, err := loop.config.BLU4.EmitHealth(map[string]bool{"l0_collect": collected, "spool_write": spooled},
		loop.config.Clock(), uint64(2*loop.config.Interval/time.Millisecond))
	return err
}
