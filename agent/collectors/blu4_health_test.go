package collectors

import (
	"crypto/ed25519"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

type blu4TestStatement struct {
	Schema     string  `json:"schema"`
	Signer     string  `json:"signer"`
	Plane      string  `json:"plane"`
	RuleID     string  `json:"rule_id"`
	State      string  `json:"state"`
	HostID     string  `json:"host_id"`
	Parent     *string `json:"parent"`
	Generation uint64  `json:"generation"`
	AtMS       uint64  `json:"at_ms"`
}

func blu4TestRead(t *testing.T, path string) blu4TestStatement {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	var envelope struct {
		Statement blu4TestStatement `json:"statement"`
	}
	if err := json.Unmarshal(raw, &envelope); err != nil {
		t.Fatal(err)
	}
	return envelope.Statement
}

func blu4TestSpool(t *testing.T) (*BLU4Spool, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	spool, err := NewBLU4Spool(dir, "fixture-vps-02", ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize)))
	if err != nil {
		t.Fatal(err)
	}
	return spool, dir
}

func TestBLU4HeartbeatContinuesEachOriginsChain(t *testing.T) {
	spool, dir := blu4TestSpool(t)
	payload, err := os.ReadFile("../../internal/model/testdata/blu4-contract-v1/valid/observation-l0-route.facts.json")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.UnixMilli(1796342400000)
	first, err := spool.Emit(payload, t0)
	if err != nil {
		t.Fatal(err)
	}
	origin := blu4TestRead(t, first).Signer

	written, err := spool.EmitHealth(map[string]bool{"l0_collect": true, "spool_write": true}, t0.Add(time.Second), 2000)
	if err != nil || len(written) != 1 {
		t.Fatalf("one heartbeat expected, got %v, err %v", written, err)
	}
	beat := blu4TestRead(t, written[0])
	if beat.Signer != origin || beat.Plane != "route" || beat.RuleID != BLU4HealthRule || beat.State != "quiet" ||
		beat.HostID != "fixture-vps-02" || beat.Generation != 2 || beat.Parent == nil || beat.AtMS != 1796342401000 {
		t.Fatalf("heartbeat: %+v", beat)
	}

	written, err = spool.EmitHealth(map[string]bool{"l0_collect": false, "spool_write": true}, t0.Add(2*time.Second), 2000)
	if err != nil || blu4TestRead(t, written[0]).State != "firing" {
		t.Fatalf("a failed check must fire: %v %v", written, err)
	}
	// A wall clock that steps back keeps the chain's time and fails the clock check.
	written, err = spool.EmitHealth(map[string]bool{"l0_collect": true}, t0, 2000)
	if err != nil {
		t.Fatal(err)
	}
	if back := blu4TestRead(t, written[0]); back.State != "firing" || back.AtMS != 1796342402000 || back.Generation != 4 {
		t.Fatalf("clock step back: %+v", back)
	}
	// The private check results are kept beside the spool under a name spool readers skip.
	entries, _ := os.ReadDir(dir)
	for _, e := range entries {
		if strings.HasSuffix(e.Name(), ".json") && e.Name() != "state.json" && !strings.HasPrefix(e.Name(), origin+"-") {
			t.Fatalf("unexpected .json file in the spool: %s", e.Name())
		}
	}
	if _, err := os.Stat(filepath.Join(dir, origin+".health-facts")); err != nil {
		t.Fatal("health facts not kept")
	}
	// The next L0 observation follows the heartbeats in the same chain.
	next, err := spool.Emit(payload, t0.Add(3*time.Second))
	if err != nil || blu4TestRead(t, next).Generation != 5 {
		t.Fatalf("chain broken after heartbeats: %v", err)
	}
}

func TestBLU4HeartbeatSkipsOriginsWithoutAKnownPlane(t *testing.T) {
	spool, dir := blu4TestSpool(t)
	if _, err := spool.EmitHealth(map[string]bool{}, time.UnixMilli(1), 2000); err != nil {
		t.Fatal(err)
	}
	// State written before this change has no plane: wait for the origin's next L0 observation.
	old := `{"fixture-route":{"generation":3,"head":"sha256:` + strings.Repeat("0", 64) + `"}}`
	if err := os.WriteFile(filepath.Join(dir, "state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	written, err := spool.EmitHealth(map[string]bool{}, time.UnixMilli(1), 2000)
	if err != nil || len(written) != 0 {
		t.Fatalf("no heartbeat expected, got %v, err %v", written, err)
	}
}
