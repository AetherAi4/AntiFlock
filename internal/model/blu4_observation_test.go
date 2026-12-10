package model

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Conformance with the BLU4 contract v1 vectors pinned from AetherAi4/Predator. testdata was
// copied by scripts/blu4_vectors_pin.py from the commit in PIN.json. These tests fail on any byte
// difference in what this repository produces.

const blu4Vectors = "testdata/blu4-contract-v1"

func blu4Read(t *testing.T, name string) []byte {
	t.Helper()
	raw, err := os.ReadFile(filepath.Join(blu4Vectors, name))
	if err != nil {
		t.Fatal(err)
	}
	return raw
}

func blu4SHA(raw []byte) string {
	sum := sha256.Sum256(raw)
	return "sha256:" + hex.EncodeToString(sum[:])
}

func blu4Keys(t *testing.T) map[string]ed25519.PrivateKey {
	t.Helper()
	var file struct {
		Keys []struct {
			ID   string `json:"id"`
			Seed string `json:"ed25519_seed_hex"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(blu4Read(t, "keys.json"), &file); err != nil {
		t.Fatal(err)
	}
	keys := map[string]ed25519.PrivateKey{}
	for _, k := range file.Keys {
		seed, err := hex.DecodeString(k.Seed)
		if err != nil || len(seed) != ed25519.SeedSize {
			t.Fatal("bad fixture seed")
		}
		keys[k.ID] = ed25519.NewKeyFromSeed(seed)
	}
	return keys
}

func TestBLU4VendoredBytesMatchThePinnedManifest(t *testing.T) {
	var pin struct {
		Commit   string `json:"source_commit"`
		Manifest string `json:"manifest_sha256"`
	}
	if err := json.Unmarshal(blu4Read(t, "PIN.json"), &pin); err != nil || len(pin.Commit) != 40 {
		t.Fatal("PIN.json must record the Predator commit")
	}
	manifest := blu4Read(t, "manifest.json")
	if blu4SHA(manifest) != "sha256:"+pin.Manifest {
		t.Fatal("manifest.json differs from the pinned digest")
	}
	var parsed struct {
		Files map[string]string `json:"files"`
	}
	if err := json.Unmarshal(manifest, &parsed); err != nil || len(parsed.Files) == 0 {
		t.Fatal("manifest has no files")
	}
	for name, digest := range parsed.Files {
		if blu4SHA(blu4Read(t, name)) != digest {
			t.Fatalf("%s differs from the pinned manifest", name)
		}
	}
}

func TestBLU4ObservationsAreByteIdenticalToTheContractVectors(t *testing.T) {
	keys := blu4Keys(t)
	for _, name := range []string{"valid/observation-edge.json", "valid/observation-host.json",
		"valid/observation-edge-quiet.json", "valid/observation-host-healthy.json", "valid/observation-l0-route.json"} {
		want := blu4Read(t, name)
		var envelope struct {
			Statement struct {
				Signer        string  `json:"signer"`
				Parent        *string `json:"parent"`
				Generation    uint64  `json:"generation"`
				ObservationID string  `json:"observation_id"`
				HostID        string  `json:"host_id"`
				Plane         string  `json:"plane"`
				RuleID        string  `json:"rule_id"`
				State         string  `json:"state"`
				AtMS          uint64  `json:"at_ms"`
				FactsDigest   string  `json:"facts_digest"`
			} `json:"statement"`
		}
		if err := json.Unmarshal(want, &envelope); err != nil {
			t.Fatal(err)
		}
		s := envelope.Statement
		got, digest, err := SealBLU4Observation(keys[s.Signer], s.Signer, BLU4Observation{
			Parent: s.Parent, Generation: s.Generation, ObservationID: s.ObservationID, HostID: s.HostID,
			Plane: s.Plane, RuleID: s.RuleID, State: s.State, AtMS: s.AtMS, FactsDigest: s.FactsDigest,
		})
		if err != nil || !bytes.Equal(got, want) || digest != blu4SHA(want) {
			t.Fatalf("%s: produced bytes differ\n got %s\nwant %s", name, got, want)
		}
	}
}

func TestBLU4FromL0ReproducesThePinnedL0Observation(t *testing.T) {
	facts := blu4Read(t, "valid/observation-l0-route.facts.json")
	var payload L0Observation
	var fields L0RouteFields
	if json.Unmarshal(facts, &payload) != nil || json.Unmarshal(payload.Fields, &fields) != nil {
		t.Fatal("fixture facts do not parse")
	}
	value, err := NewL0Payload("route", payload.CaptureOrigin, payload.ObservationID, payload.ResourceGeneration, fields)
	if err != nil || !bytes.Equal(value.Value, facts) {
		t.Fatalf("NewL0Payload bytes differ from the contract facts\n got %s\nwant %s", value.GetValue(), facts)
	}
	want := blu4Read(t, "valid/observation-l0-route.json")
	var envelope struct {
		Statement struct {
			HostID string `json:"host_id"`
			AtMS   uint64 `json:"at_ms"`
		} `json:"statement"`
	}
	if err := json.Unmarshal(want, &envelope); err != nil {
		t.Fatal(err)
	}
	got, _, err := BLU4FromL0(blu4Keys(t)["fixture-route"], envelope.Statement.HostID, facts, nil, 1, envelope.Statement.AtMS)
	if err != nil || !bytes.Equal(got, want) {
		t.Fatalf("BLU4FromL0 differs from the contract vector\n got %s\nwant %s", got, want)
	}
}

func TestBLU4FingerprintsMatchTheTrustRecord(t *testing.T) {
	var trust struct {
		Keys []struct {
			ID          string `json:"id"`
			Role        string `json:"role"`
			Fingerprint string `json:"key_fingerprint"`
		} `json:"keys"`
	}
	if err := json.Unmarshal(blu4Read(t, "trust.json"), &trust); err != nil {
		t.Fatal(err)
	}
	keys := blu4Keys(t)
	for _, k := range trust.Keys {
		if k.Role == "owner" {
			continue // the owner's fingerprint also covers its ML-DSA-65 key
		}
		got, err := BLU4KeyFingerprint(keys[k.ID].Public().(ed25519.PublicKey))
		if err != nil || got != k.Fingerprint {
			t.Fatalf("%s fingerprint %s, trust record %s", k.ID, got, k.Fingerprint)
		}
	}
}

func TestBLU4CanonicalEscapesMatchTheATL4SRule(t *testing.T) {
	// Python json.dumps(..., sort_keys=True, separators=(",", ":"), ensure_ascii=True) output.
	got, err := BLU4Canonical(map[string]any{"b": "q\"\\/\b\f\n\r\t\x01\x7f é😀<>&", "a": []string{"x"}, "c": nil, "n": uint64(7)})
	want := `{"a":["x"],"b":"q\"\\/\b\f\n\r\t\u0001\u007f \u00e9\ud83d\ude00<>&","c":null,"n":7}`
	if err != nil || string(got) != want {
		t.Fatalf("got %s\nwant %s", got, want)
	}
}

func TestBLU4RefusesWhatTheContractRefuses(t *testing.T) {
	key := blu4Keys(t)["fixture-route"]
	good := BLU4Observation{Generation: 1, ObservationID: "o", HostID: "h", Plane: "route", RuleID: "r",
		State: "firing", AtMS: 1, FactsDigest: "sha256:" + strings.Repeat("0", 64)}
	for name, mutate := range map[string]func(*BLU4Observation){
		"zero generation": func(o *BLU4Observation) { o.Generation = 0 },
		"unknown plane":   func(o *BLU4Observation) { o.Plane = "satellite" },
		"unknown state":   func(o *BLU4Observation) { o.State = "loud" },
		"bad identifier":  func(o *BLU4Observation) { o.HostID = "-starts-with-dash" },
		"bad parent":      func(o *BLU4Observation) { p := "sha256:ABC"; o.Parent = &p },
		"unsafe time":     func(o *BLU4Observation) { o.AtMS = 1 << 53 },
	} {
		bad := good
		mutate(&bad)
		if _, _, err := SealBLU4Observation(key, "fixture-route", bad); err == nil {
			t.Fatalf("%s was sealed", name)
		}
	}
	if _, _, err := SealBLU4Observation(key, "fixture-route", good); err != nil {
		t.Fatal(err)
	}
}
