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
	"slices"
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
	asn        *l0ASNCatalog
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
		ASNs: []uint32{}, Hops: []string{}, PathStatus: "FAILED",
	}
}

type l0TraceOutput struct{ buffer bytes.Buffer }

func (buf *l0TraceOutput) Write(value []byte) (int, error) {
	if buf.buffer.Len()+len(value) > 8192 {
		return 0, errors.New("L0 route output exceeded limit")
	}
	return buf.buffer.Write(value)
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
	return stdout.buffer.Bytes(), nil
}

func parseL0Trace(raw []byte, target l0RouteTarget, catalog *l0ASNCatalog) model.L0RouteFields {
	result := emptyL0Route(target.alias, target.family)
	if len(raw) > 8192 {
		return result
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	if len(lines) < 2 || !strings.HasPrefix(lines[0], "traceroute to ") {
		return result
	}
	hops := make([]string, 0, maxL0Hops)
	asns := make([]uint32, 0, maxL0Hops)
	reached := false
	for i, line := range lines[1:] {
		parts := strings.Fields(line)
		if len(parts) < 2 || len(hops) == maxL0Hops || parts[0] != strconv.Itoa(i+1) || reached {
			return result
		}
		if parts[1] == "*" && len(parts) == 2 {
			hops = append(hops, "-")
			asns = append(asns, 0)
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
		asns = append(asns, catalog.lookup(address))
		reached = address == target.address && len(parts) == 4
	}
	result.Hops = hops
	result.ASNs = asns
	if catalog != nil {
		result.ASNProvenance = catalog.pin
	}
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
				fields = parseL0Trace(raw, target, c.asn)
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

type l0ASNEntry struct {
	ASN    uint32 `json:"asn"`
	Prefix string `json:"prefix"`
}

type l0ASNCatalog struct {
	pin      string
	prefixes []netip.Prefix
	numbers  map[netip.Prefix]uint32
}

// WithASNCatalog returns a separate collector using only the pinned local data.
// Enrichment never sends hop addresses to a remote lookup service.
func (c *L0RouteCollector) WithASNCatalog(raw []byte, expected string) (*L0RouteCollector, error) {
	refused := errors.New("invalid or unpinned L0 ASN catalog")
	if len(raw) == 0 || len(raw) > 1<<20 || expected != fmt.Sprintf("sha256:%x", sha256.Sum256(raw)) {
		return nil, refused
	}
	var entries []l0ASNEntry
	if json.Unmarshal(raw, &entries) != nil || len(entries) == 0 || len(entries) > 4096 {
		return nil, refused
	}
	canonical, err := json.Marshal(entries)
	if err != nil || !bytes.Equal(bytes.TrimSpace(raw), canonical) {
		return nil, refused
	}
	catalog := &l0ASNCatalog{pin: expected, numbers: make(map[netip.Prefix]uint32)}
	for _, entry := range entries {
		prefix, err := netip.ParsePrefix(entry.Prefix)
		if err != nil || prefix != prefix.Masked() || prefix.Addr().Is4In6() ||
			prefix.Bits() == 0 || entry.ASN == 0 || catalog.numbers[prefix] != 0 {
			return nil, refused
		}
		catalog.prefixes = append(catalog.prefixes, prefix)
		catalog.numbers[prefix] = entry.ASN
	}
	slices.SortFunc(catalog.prefixes, func(a, b netip.Prefix) int { return b.Bits() - a.Bits() })
	result := *c
	result.asn = catalog
	return &result, nil
}

func (catalog *l0ASNCatalog) lookup(address netip.Addr) uint32 {
	if catalog != nil {
		for _, prefix := range catalog.prefixes {
			if prefix.Contains(address) {
				return catalog.numbers[prefix]
			}
		}
	}
	return 0
}
