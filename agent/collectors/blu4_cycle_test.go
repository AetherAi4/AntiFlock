package collectors

import (
	"context"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

type cycleStatement struct {
	Signer        string  `json:"signer"`
	Plane         string  `json:"plane"`
	RuleID        string  `json:"rule_id"`
	State         string  `json:"state"`
	ObservationID string  `json:"observation_id"`
	FactsDigest   string  `json:"facts_digest"`
	Generation    uint64  `json:"generation"`
	Parent        *string `json:"parent"`
}

func cycleSpool(t *testing.T) (*BLU4Spool, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	spool, err := NewBLU4Spool(dir, "lane56-host", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return spool, dir
}

func cycleRoute(t *testing.T, origin, id, alias, status string) []byte {
	t.Helper()
	hops := map[string][]string{"COMPLETE": {"sha256:" + strings.Repeat("ab", 32)}, "INCOMPLETE": {"-"}, "FAILED": {}}[status]
	value, err := model.NewL0Payload("route", origin, id, 1, model.L0RouteFields{
		AddressFamily: "ipv4", ASNProvenance: "UNAVAILABLE", ASNs: make([]uint32, len(hops)),
		DurationMS: 5, EndpointAlias: alias, Hops: hops, PathStatus: status})
	if err != nil {
		t.Fatal(err)
	}
	return value.GetValue()
}

func cycleHost(t *testing.T, origin, id, health string) []byte {
	t.Helper()
	count := uint64(1)
	if health == "UNAVAILABLE" {
		count = 0
	}
	value, err := model.NewL0Payload("host", origin, id, 1, model.L0HostFields{
		Basis: "SNAPSHOT", Count: count, Health: health, Publisher: "osquery", Table: "processes"})
	if err != nil {
		t.Fatal(err)
	}
	return value.GetValue()
}

func readCycle(t *testing.T, path string) (cycleStatement, string) {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Statement cycleStatement `json:"statement"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	sum := sha256.Sum256(raw)
	return envelope.Statement, "sha256:" + hex.EncodeToString(sum[:])
}

func factsOf(payload []byte) string {
	sum := sha256.Sum256(payload)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func spooled(t *testing.T, dir string) []string {
	t.Helper()
	files, err := filepath.Glob(filepath.Join(dir, "*-*.json"))
	if err != nil {
		t.Fatal(err)
	}
	return files
}

// Lane 56 accept 1: the canary fails while the primary is healthy, in one cycle. The sensor reports
// one firing observation for the plane, citing the canary's facts, and nothing healthy beside it.
func TestBLU4CycleCanaryFailingPrimaryHealthyIsOneFiring(t *testing.T) {
	spool, dir := cycleSpool(t)
	canary := cycleRoute(t, "lane56-route", "canary-1", "canary", "FAILED")
	primary := cycleRoute(t, "lane56-route", "primary-1", "primary", "COMPLETE")
	for _, order := range [][][]byte{{canary, primary}, {primary, canary}} {
		before := len(spooled(t, dir))
		written, err := spool.EmitCycle(order, time.UnixMilli(1796432794485))
		if err != nil {
			t.Fatal(err)
		}
		if len(written) != 1 || len(spooled(t, dir)) != before+1 {
			t.Fatalf("one cycle wrote %d observations, want 1", len(written))
		}
		s, _ := readCycle(t, written[0])
		if s.State != "firing" || s.Plane != "route" || s.RuleID != "l0.health" || s.Signer != "lane56-route" ||
			s.ObservationID != "canary-1" || s.FactsDigest != factsOf(canary) {
			t.Fatalf("cycle observation %+v does not cite the failing canary", s)
		}
	}
}

// Lane 56 accept 2: both targets recover. One healthy observation, citing the first target, chained
// directly to the firing one before it.
func TestBLU4CycleBothRecoveringIsOneHealthy(t *testing.T) {
	spool, _ := cycleSpool(t)
	first, err := spool.EmitCycle([][]byte{
		cycleRoute(t, "lane56-route", "canary-1", "canary", "FAILED"),
		cycleRoute(t, "lane56-route", "primary-1", "primary", "COMPLETE"),
	}, time.UnixMilli(1796432794485))
	if err != nil {
		t.Fatal(err)
	}
	_, firingDigest := readCycle(t, first[0])
	canary := cycleRoute(t, "lane56-route", "canary-2", "canary", "COMPLETE")
	primary := cycleRoute(t, "lane56-route", "primary-2", "primary", "COMPLETE")
	written, err := spool.EmitCycle([][]byte{canary, primary}, time.UnixMilli(1796432816757))
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 1 {
		t.Fatalf("recovery cycle wrote %d observations, want 1", len(written))
	}
	s, _ := readCycle(t, written[0])
	if s.State != "healthy" || s.ObservationID != "canary-2" || s.FactsDigest != factsOf(canary) ||
		s.Generation != 2 || s.Parent == nil || *s.Parent != firingDigest {
		t.Fatalf("recovery observation %+v", s)
	}
}

// The worst target wins: FAILED outranks INCOMPLETE whatever the order, and among equals the
// earlier target is cited.
func TestBLU4CycleWorstTargetWinsAndTiesGoToTheEarlierTarget(t *testing.T) {
	spool, _ := cycleSpool(t)
	incomplete := cycleRoute(t, "lane56-route", "a-incomplete", "canary", "INCOMPLETE")
	failed := cycleRoute(t, "lane56-route", "b-failed", "primary", "FAILED")
	written, err := spool.EmitCycle([][]byte{incomplete, failed}, time.UnixMilli(1))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := readCycle(t, written[0]); s.State != "firing" || s.ObservationID != "b-failed" {
		t.Fatalf("worst target not cited: %+v", s)
	}
	tieA := cycleRoute(t, "lane56-route", "tie-a", "canary", "FAILED")
	tieB := cycleRoute(t, "lane56-route", "tie-b", "primary", "FAILED")
	written, err = spool.EmitCycle([][]byte{tieA, tieB}, time.UnixMilli(2))
	if err != nil {
		t.Fatal(err)
	}
	if s, _ := readCycle(t, written[0]); s.ObservationID != "tie-a" {
		t.Fatalf("tie went to %s, want the earlier target", s.ObservationID)
	}
}

// Each origin and plane still gets its own observation in the same cycle.
func TestBLU4CycleIsOnePerOriginAndPlane(t *testing.T) {
	spool, _ := cycleSpool(t)
	written, err := spool.EmitCycle([][]byte{
		cycleRoute(t, "lane56-route", "r1", "canary", "COMPLETE"),
		cycleHost(t, "lane56-osquery", "h1", "UNAVAILABLE"),
		cycleRoute(t, "lane56-route", "r2", "primary", "FAILED"),
	}, time.UnixMilli(3))
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 2 {
		t.Fatalf("wrote %d observations, want one per origin and plane", len(written))
	}
	route, _ := readCycle(t, written[0])
	host, _ := readCycle(t, written[1])
	if route.Plane != "route" || route.State != "firing" || route.ObservationID != "r2" ||
		host.Plane != "host" || host.State != "firing" || host.Generation != 1 {
		t.Fatalf("route %+v host %+v", route, host)
	}
}

// A cycle with one unreadable payload writes nothing, so a failing target can never be skipped.
func TestBLU4CycleWithABadPayloadWritesNothing(t *testing.T) {
	spool, dir := cycleSpool(t)
	_, err := spool.EmitCycle([][]byte{
		cycleRoute(t, "lane56-route", "r1", "canary", "COMPLETE"),
		[]byte(`{"capture_origin":"lane56-route","source_type":"route"}`),
	}, time.UnixMilli(4))
	if err == nil {
		t.Fatal("accepted a cycle with an invalid payload")
	}
	if got := spooled(t, dir); len(got) != 0 {
		t.Fatalf("a refused cycle wrote %v", got)
	}
	if _, err := spool.EmitCycle(nil, time.UnixMilli(5)); err == nil {
		t.Fatal("accepted an empty cycle")
	}
}

// The real collector, one cycle: the canary target fails and the primary completes, and the spool
// writes one firing observation for the cycle.
func TestBLU4CycleFromTheL0RouteCollector(t *testing.T) {
	inventory := `{"capture_origin":"lane56-route","generation":1,"targets":[` +
		`{"address":"192.0.2.10","alias":"canary"},{"address":"192.0.2.20","alias":"primary"}]}`
	c, err := NewL0RouteCollector([]byte(inventory))
	if err != nil {
		t.Fatal(err)
	}
	c.probe = func(_ context.Context, target l0RouteTarget) ([]byte, error) {
		if target.alias == "canary" {
			return []byte("traceroute to canary\n 1  *\n"), nil
		}
		return []byte("traceroute to primary\n 1  192.0.2.1  0.500 ms\n 2  192.0.2.20  1.000 ms\n"), nil
	}
	rows, err := c.Collect(context.Background())
	if err != nil || len(rows) != 2 {
		t.Fatalf("two samples required, got %d, err %v", len(rows), err)
	}
	payloads := [][]byte{}
	for _, row := range rows {
		payloads = append(payloads, row.Payload.(*wrapperspb.BytesValue).Value)
	}
	spool, dir := cycleSpool(t)
	written, err := spool.EmitCycle(payloads, rows[1].ObservedAt)
	if err != nil {
		t.Fatal(err)
	}
	if len(written) != 1 || len(spooled(t, dir)) != 1 {
		t.Fatalf("collector cycle wrote %d observations, want 1", len(written))
	}
	s, _ := readCycle(t, written[0])
	var canary model.L0Observation
	if err := json.Unmarshal(payloads[0], &canary); err != nil {
		t.Fatal(err)
	}
	if s.State != "firing" || s.ObservationID != canary.ObservationID || s.FactsDigest != factsOf(payloads[0]) {
		t.Fatalf("collector cycle observation %+v", s)
	}
}
