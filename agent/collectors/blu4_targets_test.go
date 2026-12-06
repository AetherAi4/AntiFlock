package collectors

import (
	"bytes"
	"crypto/ed25519"
	"encoding/base64"
	"encoding/json"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"
)

func TestBLU4SignedSiblingRecovery(t *testing.T) {
	spool, dir := cycleSpool(t)
	key := ed25519.NewKeyFromSeed(make([]byte, ed25519.SeedSize))
	pub := key.Public().(ed25519.PublicKey)
	var previous string
	for i, cycle := range []struct {
		a, b, aggregateState string
	}{
		{"FAILED", "FAILED", "firing"},
		{"FAILED", "COMPLETE", "firing"},
		{"COMPLETE", "COMPLETE", "healthy"},
	} {
		// Reopen the producer between checkpoints.
		if i > 0 {
			var err error
			spool, err = NewBLU4Spool(dir, "lane56-host", key)
			if err != nil {
				t.Fatal(err)
			}
		}
		status := []string{cycle.a, cycle.b}
		aliases := []string{"backend-a", "backend-b"}
		var payloads [][]byte
		for j, alias := range aliases {
			payloads = append(payloads, cycleRoute(t, "route-probe", alias+strconv.Itoa(i), alias, status[j]))
		}
		files, err := spool.EmitCycle(payloads, time.UnixMilli(int64(i+1)))
		if err != nil || len(files) != 1 {
			t.Fatalf("aggregate files %v, error %v", files, err)
		}
		aggregate, digest := readCycle(t, files[0])
		if aggregate.State != cycle.aggregateState || aggregate.Generation != uint64(i+1) ||
			aggregate.FactsDigest != factsOf(payloads[0]) || aggregate.ObservationID != aliases[0]+strconv.Itoa(i) ||
			(i > 0 && (aggregate.Parent == nil || *aggregate.Parent != previous)) {
			t.Fatalf("unexpected aggregate %+v", aggregate)
		}
		previous = digest
		bundlePath := filepath.Join(dir, "route-targets", strings.TrimPrefix(digest, "sha256:")+".json")
		bundle, err := os.ReadFile(bundlePath)
		if err != nil {
			t.Fatal(err)
		}
		var records []routeCapture
		if err := json.Unmarshal(bundle, &records); err != nil || len(records) != 2 {
			t.Fatalf("capture count %d, error %v", len(records), err)
		}
		for j, record := range records {
			// Independent encoding for these ASCII fields. Use the enrolled test
			// public key and literal domain, rather than a producer verify helper.
			want, err := json.Marshal(map[string]string{
				"schema": "antiflock.blu4-route-target/v1", "host_id": "lane56-host", "capture_origin": "route-probe",
				"aggregate_digest": digest, "endpoint_alias": aliases[j], "address_family": "ipv4",
				"inventory_generation": "1", "path_status": status[j], "facts_digest": factsOf(payloads[j]),
				"observation_id": aliases[j] + strconv.Itoa(i),
			})
			if err != nil || !bytes.Equal(want, record.Statement) {
				t.Fatalf("unexpected signed fields %s", record.Statement)
			}
			sig, err := base64.RawURLEncoding.DecodeString(record.Signature)
			message := append([]byte("antiflock.blu4-route-target/v1\x00"), want...)
			if err != nil || !ed25519.Verify(pub, message, sig) {
				t.Fatal("invalid signature")
			}
			for _, field := range []string{aliases[j], digest, `"inventory_generation":"1"`, status[j]} {
				tampered := bytes.Replace(message, []byte(field), []byte("changed"), 1)
				if ed25519.Verify(pub, tampered, sig) {
					t.Fatalf("accepted changed %s", field)
				}
			}
		}
	}
}

func TestBLU4CaptureRetry(t *testing.T) {
	path := filepath.Join(t.TempDir(), "bundle.json")
	for i := 0; i < 2; i++ {
		if err := publishCaptureBundle(path, []byte("original")); err != nil {
			t.Fatal(err)
		}
	}
	if err := publishCaptureBundle(path, []byte("changed")); err == nil {
		t.Fatal("conflicting retry accepted")
	}
	raw, err := os.ReadFile(path)
	if err != nil || string(raw) != "original" {
		t.Fatal("original capture lost")
	}
}
