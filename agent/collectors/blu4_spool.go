package collectors

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"sync"
	"time"

	"github.com/DBarr3/AntiFlock/internal/model"
)

var blu4SpoolOrigin = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$`)

// BLU4Spool turns each enrolled L0 payload into a BLU4 contract v1 blu4.observation/v1 and writes
// it to a private local directory. Each capture origin's observations form a chain: the first is a
// root, each later one names the previous envelope digest as parent with a generation one higher.
// A receiver reads the spool. Nothing here sends anything anywhere.
type BLU4Spool struct {
	dir  string
	host string
	key  ed25519.PrivateKey
	mu   sync.Mutex
}

type blu4Head struct {
	Generation uint64 `json:"generation"`
	Head       string `json:"head"`
	Plane      string `json:"plane,omitempty"`
	LastAtMS   uint64 `json:"last_at_ms,omitempty"`
}

// BLU4HealthRule is the sensor kit heartbeat rule (Predator docs/research/blu4-sensor-kit-v1.md). A
// heartbeat says the sensor is running, not what it saw: quiet when every check passed, firing when one
// failed, never healthy, so a receiver can never count it as host evidence.
const BLU4HealthRule = "blu4.sensor-health"

// BLU4StopRule is the sensor's signed clean stop (Predator docs/research/blu4-stop-records-v1.md, Lane 113): the
// last observation in each origin's chain when the agent is told to stop. Always quiet, never healthy, so it is never
// host evidence. A coverage map shows the cell stopped, with this record's time; a sensor that goes silent without
// one stays blind.
const BLU4StopRule = "blu4.sensor-stop"

// NewBLU4Spool requires an existing private directory (no group or other permissions).
func NewBLU4Spool(dir, hostID string, key ed25519.PrivateKey) (*BLU4Spool, error) {
	info, err := os.Lstat(dir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0o077 != 0 {
		return nil, errors.New("BLU4 spool must be an existing private directory")
	}
	if len(key) != ed25519.PrivateKeySize {
		return nil, errors.New("BLU4 spool requires the node Ed25519 key")
	}
	if _, _, err := model.SealBLU4Observation(key, "probe", model.BLU4Observation{
		Generation: 1, ObservationID: "probe", HostID: hostID, Plane: "route", RuleID: "probe",
		State: "healthy", FactsDigest: "sha256:" + fmt.Sprintf("%064x", 0),
	}); err != nil {
		return nil, errors.New("BLU4 spool host ID is not a contract identifier")
	}
	return &BLU4Spool{dir: dir, host: hostID, key: key}, nil
}

// Emit seals one L0 payload as the next observation of its capture origin and returns the file.
// It is a cycle of one payload; an agent that probes several targets per cycle calls EmitCycle.
func (s *BLU4Spool) Emit(payload []byte, at time.Time) (string, error) {
	written, err := s.EmitCycle([][]byte{payload}, at)
	if err != nil {
		return "", err
	}
	return written[0], nil
}

// EmitCycle seals one collection cycle: exactly one observation per capture origin and plane,
// whatever the number of targets behind it. Contract v1 has no field that tells two targets apart,
// so a receiver reads a sensor's newest observation as its whole report for the host and rule. The
// state is firing if any target in the cycle failed, citing the worst target's payload (its
// observation ID and facts digest), and healthy otherwise, citing the first target's. Ties go to
// the earlier payload, so the collector's target order decides and the choice is reproducible.
//
// Every payload is checked before anything is written: a cycle with a bad payload writes nothing,
// so the plane goes quiet rather than reporting a state that may have skipped the failing target.
// It returns the files written, in the order the origins first appear in payloads.
func (s *BLU4Spool) EmitCycle(payloads [][]byte, at time.Time) ([]string, error) {
	type pick struct {
		origin        string
		plane         string
		payload       []byte
		severity      int
		routePayloads [][]byte
	}
	var order []string
	picks := map[string]*pick{}
	for _, payload := range payloads {
		var l0 model.L0Observation
		if json.Unmarshal(payload, &l0) != nil || !blu4SpoolOrigin.MatchString(l0.CaptureOrigin) {
			return nil, errors.New("BLU4 spool needs an L0 payload with a capture origin")
		}
		severity, err := model.BLU4L0Severity(payload)
		if err != nil {
			return nil, err
		}
		key := l0.CaptureOrigin + "\x00" + l0.SourceType
		current, seen := picks[key]
		if !seen {
			order = append(order, key)
			picks[key] = &pick{origin: l0.CaptureOrigin, plane: l0.SourceType, payload: payload, severity: severity}
		} else if severity > current.severity {
			current.payload, current.severity = payload, severity
		}
		if l0.SourceType == "route" {
			picks[key].routePayloads = append(picks[key].routePayloads, payload)
		}
	}
	if len(order) == 0 {
		return nil, errors.New("BLU4 spool cycle has no L0 payload")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	statePath := filepath.Join(s.dir, "state.json")
	state, err := s.readState(statePath)
	if err != nil {
		return nil, err
	}
	written := make([]string, 0, len(order))
	for _, key := range order {
		chosen := picks[key]
		previous := state[chosen.origin]
		var parent *string
		if previous.Head != "" {
			parent = &previous.Head
		}
		generation := previous.Generation + 1
		envelope, digest, err := model.BLU4FromL0(s.key, s.host, chosen.payload, parent, generation, uint64(at.UnixMilli()))
		if err != nil {
			return written, err
		}
		// Publish the evidence first. Readers must admit the matching aggregate
		// before using a target capture; a partial write cannot clear a vote.
		if len(chosen.routePayloads) > 0 {
			if err := s.writeRouteCaptures(chosen.routePayloads, digest); err != nil {
				return written, err
			}
		}
		name := filepath.Join(s.dir, fmt.Sprintf("%s-%020d.json", chosen.origin, generation))
		if err := blu4WriteFile(name, envelope); err != nil {
			return written, err
		}
		state[chosen.origin] = blu4Head{
			Generation: generation, Head: digest, Plane: chosen.plane,
			LastAtMS: max(previous.LastAtMS, uint64(at.UnixMilli())),
		}
		// The state is written after the envelope: a crash between the two reuses the generation and
		// overwrites the orphaned file, so generations still rise strictly along the chain.
		if err := s.writeState(statePath, state); err != nil {
			return written, err
		}
		written = append(written, name)
	}
	return written, nil
}

// EmitHealth writes one heartbeat for every capture origin that has emitted at least once, as the next
// observation in that origin's chain. checks maps a check name to whether it passed. The agent calls it
// once per collection cycle, so a coverage map over this spool uses an interval of twice the agent's.
// The check results stay in the spool directory; only their digest is signed.
func (s *BLU4Spool) EmitHealth(checks map[string]bool, at time.Time, intervalMS uint64) ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	statePath := filepath.Join(s.dir, "state.json")
	state, err := s.readState(statePath)
	if err != nil {
		return nil, err
	}
	origins := make([]string, 0, len(state))
	for origin, head := range state {
		if head.Plane != "" && head.Head != "" {
			origins = append(origins, origin)
		}
	}
	sort.Strings(origins)
	var written []string
	for _, origin := range origins {
		previous := state[origin]
		atMS, clockOK := uint64(at.UnixMilli()), true
		if atMS < previous.LastAtMS {
			atMS, clockOK = previous.LastAtMS, false
		}
		results := map[string]any{"clock_monotonic": blu4Pass(clockOK)}
		quiet := clockOK
		for name, ok := range checks {
			results[name] = blu4Pass(ok)
			quiet = quiet && ok
		}
		facts, err := model.BLU4Canonical(map[string]any{
			"schema": "blu4.sensor-health-facts/v1", "sensor_id": origin, "host_id": s.host,
			"interval_ms": intervalMS, "checks": results,
		})
		if err != nil {
			return written, err
		}
		// Not a .json name: readers of the spool take every .json file but state.json as an envelope.
		if err := blu4WriteFile(filepath.Join(s.dir, origin+".health-facts"), facts); err != nil {
			return written, err
		}
		sum := sha256.Sum256(facts)
		healthState := "firing"
		if quiet {
			healthState = "quiet"
		}
		parent := previous.Head
		generation := previous.Generation + 1
		envelope, digest, err := model.SealBLU4Observation(s.key, origin, model.BLU4Observation{
			Parent: &parent, Generation: generation, ObservationID: fmt.Sprintf("health-%d", generation),
			HostID: s.host, Plane: previous.Plane, RuleID: BLU4HealthRule, State: healthState, AtMS: atMS,
			FactsDigest: "sha256:" + hex.EncodeToString(sum[:]),
		})
		if err != nil {
			return written, err
		}
		name := filepath.Join(s.dir, fmt.Sprintf("%s-%020d.json", origin, generation))
		if err := blu4WriteFile(name, envelope); err != nil {
			return written, err
		}
		state[origin] = blu4Head{Generation: generation, Head: digest, Plane: previous.Plane, LastAtMS: atMS}
		if err := s.writeState(statePath, state); err != nil {
			return written, err
		}
		written = append(written, name)
	}
	return written, nil
}

// EmitStop writes one signed stop record for every capture origin that has emitted at least once, as the next
// observation in that origin's chain, and returns the files. reason is a short word kept in the private facts
// (clean-shutdown). Calling it again appends another stop: each is a real stop of the agent.
func (s *BLU4Spool) EmitStop(reason string, at time.Time) ([]string, error) {
	if !blu4SpoolOrigin.MatchString(reason) {
		return nil, errors.New("BLU4 stop reason must be a short identifier")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	statePath := filepath.Join(s.dir, "state.json")
	state, err := s.readState(statePath)
	if err != nil {
		return nil, err
	}
	origins := make([]string, 0, len(state))
	for origin, head := range state {
		if head.Plane != "" && head.Head != "" {
			origins = append(origins, origin)
		}
	}
	sort.Strings(origins)
	var written []string
	for _, origin := range origins {
		previous := state[origin]
		atMS := uint64(at.UnixMilli())
		if atMS < previous.LastAtMS {
			atMS = previous.LastAtMS // the chain's time never goes back
		}
		facts, err := model.BLU4Canonical(map[string]any{
			"schema": "blu4.sensor-stop-facts/v1", "sensor_id": origin, "host_id": s.host, "reason": reason,
		})
		if err != nil {
			return written, err
		}
		// Not a .json name: readers of the spool take every .json file but state.json as an envelope.
		if err := blu4WriteFile(filepath.Join(s.dir, origin+".stop-facts"), facts); err != nil {
			return written, err
		}
		sum := sha256.Sum256(facts)
		parent := previous.Head
		generation := previous.Generation + 1
		envelope, digest, err := model.SealBLU4Observation(s.key, origin, model.BLU4Observation{
			Parent: &parent, Generation: generation, ObservationID: fmt.Sprintf("stop-%d", generation),
			HostID: s.host, Plane: previous.Plane, RuleID: BLU4StopRule, State: "quiet", AtMS: atMS,
			FactsDigest: "sha256:" + hex.EncodeToString(sum[:]),
		})
		if err != nil {
			return written, err
		}
		name := filepath.Join(s.dir, fmt.Sprintf("%s-%020d.json", origin, generation))
		if err := blu4WriteFile(name, envelope); err != nil {
			return written, err
		}
		state[origin] = blu4Head{Generation: generation, Head: digest, Plane: previous.Plane, LastAtMS: atMS}
		if err := s.writeState(statePath, state); err != nil {
			return written, err
		}
		written = append(written, name)
	}
	return written, nil
}

func blu4Pass(ok bool) string {
	if ok {
		return "pass"
	}
	return "fail"
}

func (s *BLU4Spool) readState(statePath string) (map[string]blu4Head, error) {
	state := map[string]blu4Head{}
	if raw, err := os.ReadFile(statePath); err == nil {
		if json.Unmarshal(raw, &state) != nil {
			return nil, errors.New("BLU4 spool state is unreadable")
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, errors.New("BLU4 spool state is unreadable")
	}
	return state, nil
}

func (s *BLU4Spool) writeState(statePath string, state map[string]blu4Head) error {
	encoded, err := json.Marshal(state)
	if err != nil {
		return err
	}
	return blu4WriteFile(statePath, encoded)
}

func blu4WriteFile(path string, content []byte) error {
	file, err := os.CreateTemp(filepath.Dir(path), ".blu4-*")
	if err != nil {
		return errors.New("write BLU4 spool")
	}
	defer os.Remove(file.Name())
	if _, err := file.Write(content); err != nil || file.Chmod(0o600) != nil || file.Sync() != nil {
		file.Close()
		return errors.New("write BLU4 spool")
	}
	if file.Close() != nil || os.Rename(file.Name(), path) != nil {
		return errors.New("write BLU4 spool")
	}
	return nil
}
