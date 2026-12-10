package collectors

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
)

// Lane 113: a route sensor that is told to stop signs one last observation in its own chain, so a coverage map can
// tell it stopped from it going silent.
func TestBLU4StopIsTheSignedNextLinkOfEachOriginsChain(t *testing.T) {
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
	if _, err := spool.EmitHealth(map[string]bool{"l0_collect": true, "spool_write": true}, t0.Add(time.Second), 2000); err != nil {
		t.Fatal(err)
	}
	written, err := spool.EmitStop("clean-shutdown", t0.Add(3*time.Second))
	if err != nil || len(written) != 1 {
		t.Fatalf("one stop record expected, got %v, err %v", written, err)
	}
	stop := blu4TestRead(t, written[0])
	origin := blu4TestRead(t, first).Signer
	if stop.Signer != origin || stop.Plane != "route" || stop.RuleID != BLU4StopRule || stop.State != "quiet" ||
		stop.HostID != "fixture-vps-02" || stop.Generation != 3 || stop.Parent == nil || stop.AtMS != 1796342403000 {
		t.Fatalf("stop record: %+v", stop)
	}
	// It names the heartbeat before it as its parent, and the state now points at it.
	var state map[string]blu4Head
	raw, _ := os.ReadFile(filepath.Join(dir, "state.json"))
	if json.Unmarshal(raw, &state) != nil || state[origin].Generation != 3 {
		t.Fatalf("state after stop: %s", raw)
	}
	envelope, _ := os.ReadFile(written[0])
	sum := sha256.Sum256(envelope)
	if state[origin].Head != "sha256:"+hex.EncodeToString(sum[:]) {
		t.Fatalf("state head is not the stop record")
	}
	beat, _ := os.ReadFile(filepath.Join(dir, fmt.Sprintf("%s-%020d.json", origin, 2)))
	beatSum := sha256.Sum256(beat)
	if *stop.Parent != "sha256:"+hex.EncodeToString(beatSum[:]) {
		t.Fatalf("stop parent is not the heartbeat before it")
	}
	// The facts stay on the host; only their digest is signed.
	facts, err := os.ReadFile(filepath.Join(dir, origin+".stop-facts"))
	if err != nil {
		t.Fatal(err)
	}
	want, _ := model.BLU4Canonical(map[string]any{"schema": "blu4.sensor-stop-facts/v1", "sensor_id": origin,
		"host_id": "fixture-vps-02", "reason": "clean-shutdown"})
	if string(facts) != string(want) {
		t.Fatalf("stop facts: %s", facts)
	}
}

func TestBLU4StopKeepsTheChainTimeAndRefusesAFreeTextReason(t *testing.T) {
	spool, _ := blu4TestSpool(t)
	payload, err := os.ReadFile("../../internal/model/testdata/blu4-contract-v1/valid/observation-l0-route.facts.json")
	if err != nil {
		t.Fatal(err)
	}
	t0 := time.UnixMilli(1796342400000)
	if _, err := spool.Emit(payload, t0); err != nil {
		t.Fatal(err)
	}
	if _, err := spool.EmitStop("stopped by 203.0.113.7", t0); err == nil {
		t.Fatal("a reason with spaces or an address must be refused")
	}
	written, err := spool.EmitStop("clean-shutdown", t0.Add(-time.Hour)) // a wall clock that stepped back
	if err != nil || blu4TestRead(t, written[0]).AtMS != uint64(t0.UnixMilli()) {
		t.Fatalf("the stop must not go back in the chain's time: %v %v", written, err)
	}
}

func TestBLU4StopWithNothingSpooledWritesNothing(t *testing.T) {
	spool, _ := blu4TestSpool(t)
	written, err := spool.EmitStop("clean-shutdown", time.UnixMilli(1796342400000))
	if err != nil || len(written) != 0 {
		t.Fatalf("no origin, no stop: %v %v", written, err)
	}
}
