package collectors

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
)

// TestBLU4EndToEndProducer is the producer half of the Lane 23 end-to-end run. It is skipped unless
// BLU4_E2E_OUT names an empty directory. It builds L0 payloads with model.NewL0Payload, seals them
// through BLU4Spool exactly as the agent loop does, and writes the spool plus the sensors' public
// enrollment for the receiver (AETHER-PREDATOR-M scripts/blu4_e2e_from_l0.py) to read.
//
// The two sensors use fresh keys. Route facts are a recorded path shape (one answering hop then a
// silent one, then the full path), not a live traceroute: this workspace has no ICMP path probe.
func TestBLU4EndToEndProducer(t *testing.T) {
	out := os.Getenv("BLU4_E2E_OUT")
	if out == "" {
		t.Skip("set BLU4_E2E_OUT to run the producer half of the BLU4 end-to-end run")
	}
	host := "e2e-vps-02"
	type sensor struct {
		id, plane string
		key       ed25519.PrivateKey
		spool     *BLU4Spool
	}
	sensors := []*sensor{{id: "e2e-route", plane: "route"}, {id: "e2e-osquery", plane: "host"}}
	enrollment := []map[string]string{}
	for _, s := range sensors {
		seed := make([]byte, ed25519.SeedSize)
		if _, err := rand.Read(seed); err != nil {
			t.Fatal(err)
		}
		s.key = ed25519.NewKeyFromSeed(seed)
		dir := filepath.Join(out, s.id+"-spool")
		if err := os.Mkdir(dir, 0o700); err != nil {
			t.Fatal(err)
		}
		spool, err := NewBLU4Spool(dir, host, s.key)
		if err != nil {
			t.Fatal(err)
		}
		s.spool = spool
		der, err := x509.MarshalPKIXPublicKey(s.key.Public())
		if err != nil {
			t.Fatal(err)
		}
		fingerprint, _ := model.BLU4KeyFingerprint(s.key.Public().(ed25519.PublicKey))
		enrollment = append(enrollment, map[string]string{"id": s.id, "plane": s.plane, "spool": dir,
			"ed25519_spki_b64url": base64.RawURLEncoding.EncodeToString(der), "key_fingerprint": fingerprint})
	}
	hop := func(address string) string {
		sum := sha256.Sum256([]byte("antiflock.l0-hop/v1\x00" + address))
		return "sha256:" + hex.EncodeToString(sum[:])
	}
	id := func() string {
		var raw [16]byte
		if _, err := rand.Read(raw[:]); err != nil {
			t.Fatal(err)
		}
		return hex.EncodeToString(raw[:])
	}
	route := func(status string, hops []string) []byte {
		value, err := model.NewL0Payload("route", "e2e-route", id(), 1, model.L0RouteFields{
			AddressFamily: "ipv4", ASNProvenance: "UNAVAILABLE", ASNs: make([]uint32, len(hops)),
			DurationMS: 812, EndpointAlias: "e2e-backend-a", Hops: hops, PathStatus: status})
		if err != nil {
			t.Fatal(err)
		}
		return value.GetValue()
	}
	hostPayload := func(health string, count uint64) []byte {
		value, err := model.NewL0Payload("host", "e2e-osquery", id(), 1, model.L0HostFields{
			Basis: "SNAPSHOT", Count: count, Health: health, Publisher: "osquery", Table: "processes"})
		if err != nil {
			t.Fatal(err)
		}
		return value.GetValue()
	}
	start := time.Now()
	steps := []struct {
		sensor  *sensor
		payload []byte
		at      time.Duration
	}{
		{sensors[0], route("INCOMPLETE", []string{hop("192.0.2.1"), "-"}), 0},
		{sensors[1], hostPayload("UNAVAILABLE", 0), 500 * time.Millisecond},
		{sensors[0], route("COMPLETE", []string{hop("192.0.2.1"), hop("192.0.2.10")}), 30 * time.Second},
		{sensors[1], hostPayload("READY", 42), 31 * time.Second},
	}
	files := []string{}
	for _, step := range steps {
		path, err := step.sensor.spool.Emit(step.payload, start.Add(step.at))
		if err != nil {
			t.Fatal(err)
		}
		files = append(files, path)
	}
	record, err := json.MarshalIndent(map[string]any{"host_id": host, "sensors": enrollment, "files": files,
		"produced_by": "AntiFlock model.NewL0Payload + collectors.BLU4Spool"}, "", "  ")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(out, "producer.json"), append(record, '\n'), 0o600); err != nil {
		t.Fatal(err)
	}
	fmt.Println("BLU4 e2e producer wrote", len(files), "observations to", out)
}
