package collectors

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os/exec"
	"path/filepath"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
)

// NativeStamp is committed in the same queue update as the signed envelopes.
type NativeStamp struct {
	AtNS   int64  `json:"at_ns"`
	Digest string `json:"digest"`
}

type L0NativeCollector struct {
	python, config, pin, deployment, node string
	generation                            uint64
	origins                               map[string]string
}

func NewL0NativeCollector(python, config, deployment, node string, raw []byte) (*L0NativeCollector, error) {
	var binding struct {
		Deployment string
		Node       string
		Generation uint64
		Origins    map[string]string
	}
	if !filepath.IsAbs(python) || !filepath.IsAbs(config) || len(raw) > 8192 || json.Unmarshal(raw, &binding) != nil ||
		binding.Deployment != deployment || binding.Node != node || len(binding.Origins) != 2 ||
		binding.Origins["host"] == "" || binding.Origins["app"] == "" || binding.Origins["host"] == binding.Origins["app"] {
		return nil, errors.New("invalid native source enrollment")
	}
	digest := sha256.Sum256(raw)
	return &L0NativeCollector{python, config, hex.EncodeToString(digest[:]), deployment, node, binding.Generation, binding.Origins}, nil
}

type nativeCapture struct {
	Fields     json.RawMessage `json:"fields"`
	ObservedNS int64           `json:"observed_at_ns"`
	ID         string          `json:"observation_id"`
}

func (c *L0NativeCollector) read(ctx context.Context, source string) ([]nativeCapture, error) {
	ctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, c.python, "-I", "-m", "predator.gen4_defense.l0_native", source, "--config", c.config,
		"--config-sha256", c.pin, "--deployment", c.deployment, "--node", c.node)
	var stdout l0TraceOutput
	cmd.Stdout = &stdout
	cmd.WaitDelay = time.Second
	if cmd.Run() != nil {
		return nil, fmt.Errorf("L0 %s source unavailable", source)
	}
	var captures []nativeCapture
	if json.Unmarshal(stdout.buffer.Bytes(), &captures) != nil || len(captures) > 5 || len(captures) == 0 {
		return nil, fmt.Errorf("no complete L0 %s measurement", source)
	}
	return captures, nil
}

func (c *L0NativeCollector) project(source string, captures []nativeCapture, previous map[string]NativeStamp, now time.Time) ([]Observation, map[string]NativeStamp, error) {
	stamps := map[string]NativeStamp{}
	var rows []Observation
	for _, item := range captures {
		id, err := hex.DecodeString(item.ID)
		observed := time.Unix(0, item.ObservedNS).UTC()
		if err != nil || len(id) != 32 || observed.After(now) || now.Sub(observed) > 90*time.Second {
			return nil, nil, errors.New("invalid or stale L0 native capture")
		}
		payload, err := model.NewL0Payload(source, c.origins[source], item.ID, c.generation, item.Fields)
		if err != nil {
			return nil, nil, err
		}
		stream := source
		if source == "host" {
			var facts model.L0HostFields
			if err := json.Unmarshal(item.Fields, &facts); err != nil {
				return nil, nil, err
			}
			stream += ":" + facts.Table
		}
		key := fmt.Sprintf("%s/%s/%d/%s/%s", c.deployment, c.node, c.generation, c.origins[source], stream)
		digest := sha256.Sum256(payload.Value)
		stamp := NativeStamp{item.ObservedNS, hex.EncodeToString(digest[:])}
		if _, duplicate := stamps[key]; duplicate {
			return nil, nil, errors.New("duplicate native stream")
		}
		last := previous[key]
		if stamp.AtNS == last.AtNS && stamp.Digest != last.Digest {
			return nil, nil, errors.New("conflicting native capture")
		}
		if stamp.AtNS <= last.AtNS {
			continue
		}
		stamps[key] = stamp
		rows = append(rows, Observation{Kind: model.L0ObservationKind, ObservedAt: observed, Classification: model.EvidenceDetected,
			Confidence: 1, Sensitivity: model.SensitivityOperatorPrivate, Payload: payload})
	}
	return rows, stamps, nil
}

func (c *L0NativeCollector) Collect(ctx context.Context, previous map[string]NativeStamp) ([]Observation, map[string]NativeStamp, error) {
	var rows []Observation
	stamps := map[string]NativeStamp{}
	var failures []error
	for _, source := range []string{"host", "app"} {
		captures, err := c.read(ctx, source)
		if err != nil {
			failures = append(failures, err)
			continue
		}
		projected, updated, err := c.project(source, captures, previous, time.Now())
		if err != nil {
			failures = append(failures, err)
			continue
		}
		rows = append(rows, projected...)
		for k, v := range updated {
			stamps[k] = v
		}
	}
	return rows, stamps, errors.Join(failures...)
}
