package collectors

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/netip"
	"os/exec"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
)

const (
	maxL0Hops    = 16
	l0ProbeLimit = 12 * time.Second
)

type l0Target struct {
	Address string `json:"address"`
	Alias   string `json:"alias"`
}

type l0RouteConfig struct {
	CaptureOrigin string     `json:"capture_origin"`
	Generation    uint64     `json:"generation"`
	Targets       []l0Target `json:"targets"`
}

type l0RouteTarget struct {
	address netip.Addr
	alias   string
	family  string
}

type L0RouteCollector struct {
	origin     string
	generation uint64
	targets    []l0RouteTarget
	probe      func(context.Context, l0RouteTarget) ([]byte, error)
}

// NewL0RouteCollector admits exactly two endpoint aliases and at most one
// independently approved numeric address per alias and family.
func NewL0RouteCollector(config []byte) (*L0RouteCollector, error) {
	var value l0RouteConfig
	invalid := errors.New("invalid L0 route inventory")
	if len(config) > 4096 || json.Unmarshal(config, &value) != nil || len(value.Targets) < 2 || len(value.Targets) > 4 {
		return nil, invalid
	}
	canonical, err := json.Marshal(value)
	if err != nil || !bytes.Equal(bytes.TrimSpace(config), canonical) {
		return nil, invalid
	}
	collector := &L0RouteCollector{origin: value.CaptureOrigin, generation: value.Generation, probe: runL0Trace}
	aliases := make(map[string]bool)
	families := make(map[[2]string]bool)
	addresses := make(map[netip.Addr]bool)
	for _, target := range value.Targets {
		address, err := netip.ParseAddr(target.Address)
		if err != nil || address.Zone() != "" || address.Is4In6() || address.IsUnspecified() ||
			address.IsMulticast() || address.IsLoopback() || address.IsLinkLocalUnicast() || addresses[address] {
			return nil, invalid
		}
		family := "ipv6"
		if address.Is4() {
			family = "ipv4"
		}
		key := [2]string{target.Alias, family}
		fields := emptyL0Route(target.Alias, family)
		if _, err := model.NewL0Payload("route", value.CaptureOrigin, "inventory", value.Generation, fields); err != nil || families[key] {
			return nil, invalid
		}
		aliases[target.Alias] = true
		families[key] = true
		addresses[address] = true
		collector.targets = append(collector.targets, l0RouteTarget{address, target.Alias, family})
	}
	if len(aliases) != 2 {
		return nil, invalid
	}
	return collector, nil
}

func emptyL0Route(alias, family string) model.L0RouteFields {
	return model.L0RouteFields{
		AddressFamily: family, ASNProvenance: "UNAVAILABLE", EndpointAlias: alias,
		Hops: []string{}, PathStatus: "FAILED",
	}
}

type l0TraceOutput struct{ bytes.Buffer }

func (buf *l0TraceOutput) Write(value []byte) (int, error) {
	if buf.Len()+len(value) > 8192 {
		return 0, errors.New("L0 route output exceeded limit")
	}
	return buf.Buffer.Write(value)
}

func runL0Trace(ctx context.Context, target l0RouteTarget) ([]byte, error) {
	family := "-6"
	if target.family == "ipv4" {
		family = "-4"
	}
	command := exec.CommandContext(ctx, "traceroute", family, "-I", "-n", "-q", "1",
		"-N", "1", "-w", "0.5", "-m", "16", target.address.String())
	command.Env = []string{"LC_ALL=C"}
	command.WaitDelay = time.Second
	var stdout l0TraceOutput
	command.Stdout = &stdout
	if err := command.Run(); err != nil {
		return nil, errors.New("L0 route probe failed")
	}
	return stdout.Bytes(), nil
}

func parseL0Trace(raw []byte, target l0RouteTarget) model.L0RouteFields {
	result := emptyL0Route(target.alias, target.family)
	if len(raw) > 8192 {
		return result
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "traceroute to ") {
		return result
	}
	hops := make([]string, 0, maxL0Hops)
	reached := false
	for i, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) < 2 || len(hops) == maxL0Hops || parts[0] != strconv.Itoa(i+1) || reached {
			return result
		}
		if parts[1] == "*" && len(parts) == 2 {
			hops = append(hops, "-")
			continue
		}
		address, err := netip.ParseAddr(parts[1])
		if err != nil || address.Is4() != target.address.Is4() || address.Is4In6() || address.Zone() != "" ||
			(len(parts) != 4 && len(parts) != 5) || parts[3] != "ms" {
			return result
		}
		rtt, err := strconv.ParseFloat(parts[2], 64)
		if err != nil || !(rtt >= 0 && rtt <= 15000) {
			return result
		}
		if len(parts) == 5 && !strings.HasPrefix(parts[4], "!") {
			return result
		}
		fingerprint := sha256.Sum256([]byte("antiflock.l0-hop/v1\x00" + address.String()))
		hops = append(hops, fmt.Sprintf("sha256:%x", fingerprint))
		reached = address == target.address && len(parts) == 4
	}
	result.Hops = hops
	result.PathStatus = "INCOMPLETE"
	if reached {
		result.PathStatus = "COMPLETE"
	}
	return result
}

// Collect keeps a probe failure local to its target. Enrolled signing and
// queue submission remain the responsibilities of the existing agent loop.
func (c *L0RouteCollector) Collect(ctx context.Context) ([]Observation, error) {
	observations := make([]Observation, len(c.targets))
	failures := make([]error, len(c.targets))
	var work sync.WaitGroup
	for index, target := range c.targets {
		work.Go(func() {
			var id [16]byte
			if _, err := rand.Read(id[:]); err != nil {
				failures[index] = errors.New("L0 observation identity unavailable")
				return
			}
			start := time.Now()
			probeCtx, cancel := context.WithTimeout(ctx, l0ProbeLimit)
			raw, err := c.probe(probeCtx, target)
			cancel()
			fields := emptyL0Route(target.alias, target.family)
			if err == nil {
				fields = parseL0Trace(raw, target)
			}
			now := time.Now()
			fields.DurationMS = uint64(min(now.Sub(start).Milliseconds(), 15000))
			payload, err := model.NewL0Payload("route", c.origin, hex.EncodeToString(id[:]), c.generation, fields)
			if err != nil {
				failures[index] = err
				return
			}
			observations[index] = Observation{
				Kind: model.L0ObservationKind, ObservedAt: now.UTC(), Classification: model.EvidenceDetected,
				Confidence: 1, Sensitivity: model.SensitivityOperatorPrivate, Payload: payload,
			}
		})
	}
	work.Wait()
	if err := errors.Join(failures...); err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return observations, nil
}
