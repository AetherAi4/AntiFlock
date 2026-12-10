package collectors

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/DBarr3/AntiFlock/internal/model"
)

const routeCaptureSchema = "antiflock.blu4-route-target/v1"

type routeCapture struct {
	Statement json.RawMessage `json:"statement"`
	Signature string          `json:"signature"`
}

// Each signature binds a single target sample to its admitted cycle. All fields
// come from the validated L0 payload or the local BLU4 enrollment.
func (s *BLU4Spool) writeRouteCaptures(payloads [][]byte, aggregate string) error {
	captures := make([]routeCapture, 0, len(payloads))
	for _, payload := range payloads {
		var observation model.L0Observation
		if err := json.Unmarshal(payload, &observation); err != nil {
			return err
		}
		var route model.L0RouteFields
		if err := json.Unmarshal(observation.Fields, &route); err != nil {
			return err
		}
		// The inventory admits 63-bit generations. Decimal text preserves the
		// entire range even for readers using JSON's portable integer limit.
		statement, err := model.BLU4Canonical(map[string]any{
			"schema": routeCaptureSchema, "host_id": s.host,
			"capture_origin": observation.CaptureOrigin, "observation_id": observation.ObservationID,
			"endpoint_alias": route.EndpointAlias, "address_family": route.AddressFamily,
			"inventory_generation": strconv.FormatUint(observation.ResourceGeneration, 10),
			"path_status":          route.PathStatus, "aggregate_digest": aggregate,
			"facts_digest": fmt.Sprintf("sha256:%x", sha256.Sum256(payload)),
		})
		if err != nil {
			return err
		}
		signature := ed25519.Sign(s.key, append([]byte(routeCaptureSchema+"\x00"), statement...))
		captures = append(captures, routeCapture{statement, base64.RawURLEncoding.EncodeToString(signature)})
	}
	raw, err := json.Marshal(captures)
	if err != nil {
		return err
	}
	dir := filepath.Join(s.dir, "route-targets")
	if err := os.Mkdir(dir, 0700); err != nil && !errors.Is(err, os.ErrExist) {
		return err
	}
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0077 != 0 {
		return errors.New("BLU4 route captures require a private directory")
	}
	path := filepath.Join(dir, strings.TrimPrefix(aggregate, "sha256:")+".json")
	return publishCaptureBundle(path, raw)
}

// A crash can leave a bundle before the aggregate or spool state is committed.
// Reuse identical bytes. A conflicting retry must never replace signed evidence.
func publishCaptureBundle(path string, raw []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".pending-*")
	if err != nil {
		return err
	}
	defer os.Remove(f.Name())
	if _, err := f.Write(raw); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if err := os.Link(f.Name(), path); !errors.Is(err, os.ErrExist) {
		return err
	}
	existing, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	if !bytes.Equal(existing, raw) {
		return errors.New("conflicting BLU4 target captures for one aggregate")
	}
	return nil
}
