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

	"google.golang.org/protobuf/types/known/wrapperspb"
)

func TestBLU4SpoolChainsEachOriginsL0Observations(t *testing.T) {
	c, err := NewL0RouteCollector([]byte(fixtureL0Inventory))
	if err != nil {
		t.Fatal(err)
	}
	c.probe = func(_ context.Context, target l0RouteTarget) ([]byte, error) {
		if target.alias == "fixture-backend-b" {
			return []byte("traceroute to fixture\n 1  198.51.100.1  0.500 ms\n 2  *\n"), nil
		}
		if target.family == "ipv6" {
			return []byte("traceroute to fixture\n 1  2001:db8::10  1.000 ms\n"), nil
		}
		return []byte("traceroute to fixture\n 1  192.0.2.1  0.500 ms\n 2  192.0.2.10  1.000 ms\n"), nil
	}
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	spool, err := NewBLU4Spool(dir, "fixture-vps-02", key)
	if err != nil {
		t.Fatal(err)
	}
	rows, err := c.Collect(context.Background())
	if err != nil || len(rows) != 3 {
		t.Fatalf("three samples required, got %d, err %v", len(rows), err)
	}
	var previous string
	at := time.UnixMilli(1796342400000)
	for i, row := range rows {
		path, err := spool.Emit(row.Payload.(*wrapperspb.BytesValue).Value, at)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		if info, _ := os.Stat(path); info.Mode().Perm() != 0o600 {
			t.Fatalf("spool file mode %v", info.Mode().Perm())
		}
		var envelope struct {
			Signatures map[string]string `json:"signatures"`
			Statement  struct {
				Schema     string  `json:"schema"`
				Signer     string  `json:"signer"`
				Plane      string  `json:"plane"`
				RuleID     string  `json:"rule_id"`
				State      string  `json:"state"`
				HostID     string  `json:"host_id"`
				Parent     *string `json:"parent"`
				Generation uint64  `json:"generation"`
			} `json:"statement"`
		}
		if err := json.Unmarshal(raw, &envelope); err != nil {
			t.Fatal(err)
		}
		s := envelope.Statement
		wantState := map[int]string{0: "healthy", 1: "healthy", 2: "firing"}[i]
		if s.Schema != "blu4.observation/v1" || s.Signer != "fixture-route" || s.Plane != "route" ||
			s.RuleID != "l0.route.path" || s.State != wantState || s.HostID != "fixture-vps-02" ||
			s.Generation != uint64(i+1) || len(envelope.Signatures) != 1 {
			t.Fatalf("observation %d: %+v", i, s)
		}
		if (i == 0) != (s.Parent == nil) || (i > 0 && *s.Parent != previous) {
			t.Fatalf("observation %d does not chain to the previous envelope", i)
		}
		sum := sha256.Sum256(raw)
		previous = "sha256:" + hex.EncodeToString(sum[:])
		if strings.Contains(string(raw), "192.0.2.") || strings.Contains(string(raw), "2001:db8") {
			t.Fatal("BLU4 observation retained raw addressing")
		}
	}
	state, err := os.ReadFile(filepath.Join(dir, "state.json"))
	if err != nil || !strings.Contains(string(state), previous) {
		t.Fatal("spool state does not record the head")
	}
}

func TestBLU4SpoolRefusesAnOpenDirectoryAndABadHost(t *testing.T) {
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	open := t.TempDir()
	if err := os.Chmod(open, 0o755); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBLU4Spool(open, "fixture-vps-02", key); err == nil {
		t.Fatal("accepted a group-readable spool")
	}
	private := t.TempDir()
	if err := os.Chmod(private, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err := NewBLU4Spool(private, "-bad host", key); err == nil {
		t.Fatal("accepted a host ID outside the contract grammar")
	}
}
