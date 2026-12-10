package model

import (
	"bytes"
	"crypto/ed25519"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"regexp"
	"sort"
	"strconv"
	"unicode/utf8"
)

// BLU4ObservationSchema is the BLU4 contract v1 observation schema. The contract is
// AetherAi4/Predator docs/research/blu4-contract-v1.md; internal/model/testdata/blu4-contract-v1
// pins its vectors and blu4_observation_test.go fails on any byte difference.
const BLU4ObservationSchema = "blu4.observation/v1"

const (
	blu4Limit   = 32768
	blu4MaxSafe = 1<<53 - 1
)

var (
	blu4ID         = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._:/@-]{0,127}$`)
	blu4Digest     = regexp.MustCompile(`^sha256:[0-9a-f]{64}$`)
	blu4PairDomain = []byte("blu4.key-pair/v1\x00")
	errBLU4        = errors.New("invalid BLU4 observation")
)

// BLU4Observation is the statement of a blu4.observation/v1. Parent is nil for a root.
type BLU4Observation struct {
	Parent        *string
	Generation    uint64
	ObservationID string
	HostID        string
	Plane         string
	RuleID        string
	State         string
	AtMS          uint64
	FactsDigest   string
}

// BLU4Canonical encodes a value with the ATL4S v2 canonical JSON rule the BLU4 contract reuses:
// members sorted by code point, no insignificant whitespace, integers only, and every character
// outside U+0020..U+007E escaped as a lowercase \u escape (short escapes for \b \t \n \f \r).
// It accepts string, uint64, int, nil, []string, []any and map[string]any.
func BLU4Canonical(value any) ([]byte, error) {
	var out bytes.Buffer
	if err := blu4Encode(&out, value); err != nil {
		return nil, err
	}
	return out.Bytes(), nil
}

func blu4Encode(out *bytes.Buffer, value any) error {
	switch v := value.(type) {
	case nil:
		out.WriteString("null")
	case string:
		return blu4String(out, v)
	case uint64:
		if v > blu4MaxSafe {
			return errBLU4
		}
		out.WriteString(strconv.FormatUint(v, 10))
	case int:
		if v < -blu4MaxSafe || v > blu4MaxSafe {
			return errBLU4
		}
		out.WriteString(strconv.Itoa(v))
	case []string:
		items := make([]any, len(v))
		for i := range v {
			items[i] = v[i]
		}
		return blu4Encode(out, items)
	case []any:
		out.WriteByte('[')
		for i, item := range v {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := blu4Encode(out, item); err != nil {
				return err
			}
		}
		out.WriteByte(']')
	case map[string]any:
		keys := make([]string, 0, len(v))
		for key := range v {
			keys = append(keys, key)
		}
		// Byte order equals code-point order for valid UTF-8.
		sort.Strings(keys)
		out.WriteByte('{')
		for i, key := range keys {
			if i > 0 {
				out.WriteByte(',')
			}
			if err := blu4String(out, key); err != nil {
				return err
			}
			out.WriteByte(':')
			if err := blu4Encode(out, v[key]); err != nil {
				return err
			}
		}
		out.WriteByte('}')
	default:
		return errBLU4
	}
	return nil
}

func blu4String(out *bytes.Buffer, s string) error {
	if !utf8.ValidString(s) {
		return errBLU4
	}
	out.WriteByte('"')
	for _, r := range s {
		switch {
		case r == '"':
			out.WriteString(`\"`)
		case r == '\\':
			out.WriteString(`\\`)
		case r == '\b':
			out.WriteString(`\b`)
		case r == '\t':
			out.WriteString(`\t`)
		case r == '\n':
			out.WriteString(`\n`)
		case r == '\f':
			out.WriteString(`\f`)
		case r == '\r':
			out.WriteString(`\r`)
		case r >= 0x20 && r <= 0x7e:
			out.WriteRune(r)
		case r > 0xffff:
			r -= 0x10000
			fmt.Fprintf(out, `\u%04x\u%04x`, 0xd800+(r>>10), 0xdc00+(r&0x3ff))
		default:
			fmt.Fprintf(out, `\u%04x`, r)
		}
	}
	out.WriteByte('"')
	return nil
}

// BLU4KeyFingerprint is the contract's key fingerprint for a signer with one Ed25519 key.
func BLU4KeyFingerprint(public ed25519.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(public)
	if err != nil || len(der) != 44 {
		return "", errBLU4
	}
	hash := sha256.New()
	hash.Write(blu4PairDomain)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(der)))
	hash.Write(length[:])
	hash.Write(der)
	return "sha256:" + hex.EncodeToString(hash.Sum(nil)), nil
}

// SealBLU4Observation validates the statement and signs it as sensor signer. It returns the
// canonical envelope bytes and their envelope digest (what a hold's parent and evidence cite).
func SealBLU4Observation(key ed25519.PrivateKey, signer string, obs BLU4Observation) ([]byte, string, error) {
	if len(key) != ed25519.PrivateKeySize || !blu4ID.MatchString(signer) || !blu4ID.MatchString(obs.ObservationID) ||
		!blu4ID.MatchString(obs.HostID) || !blu4ID.MatchString(obs.RuleID) || !blu4Digest.MatchString(obs.FactsDigest) ||
		obs.Generation < 1 || obs.Generation > blu4MaxSafe || obs.AtMS > blu4MaxSafe ||
		(obs.Parent != nil && !blu4Digest.MatchString(*obs.Parent)) {
		return nil, "", errBLU4
	}
	switch obs.Plane {
	case "edge", "host", "route", "app":
	default:
		return nil, "", errBLU4
	}
	switch obs.State {
	case "firing", "quiet", "healthy":
	default:
		return nil, "", errBLU4
	}
	fingerprint, err := BLU4KeyFingerprint(key.Public().(ed25519.PublicKey))
	if err != nil {
		return nil, "", err
	}
	var parent any
	if obs.Parent != nil {
		parent = *obs.Parent
	}
	statement := map[string]any{
		"schema": BLU4ObservationSchema, "signer": signer, "signer_key_fingerprint": fingerprint,
		"parent": parent, "generation": obs.Generation, "observation_id": obs.ObservationID,
		"host_id": obs.HostID, "plane": obs.Plane, "rule_id": obs.RuleID, "state": obs.State,
		"at_ms": obs.AtMS, "facts_digest": obs.FactsDigest,
	}
	encoded, err := BLU4Canonical(statement)
	if err != nil {
		return nil, "", err
	}
	message := append([]byte(BLU4ObservationSchema+"\x00"), encoded...)
	signature := base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, message))
	envelope, err := BLU4Canonical(map[string]any{
		"signatures": map[string]any{"Ed25519": signature}, "statement": statement,
	})
	if err != nil || len(envelope) > blu4Limit {
		return nil, "", errBLU4
	}
	sum := sha256.Sum256(envelope)
	return envelope, "sha256:" + hex.EncodeToString(sum[:]), nil
}

// BLU4L0Severity ranks one enrolled antiflock.l0-observation/v1 payload for the l0.health rule.
// Zero is healthy; anything above zero is firing, and a higher number is a worse failure:
//
//	route: COMPLETE 0, INCOMPLETE 1, FAILED 2.
//	host:  READY 0, UNAVAILABLE 2.
//	app:   HTTP 200..399 0, anything else 2.
//
// A sensor that probes several targets in one cycle uses it to report one state for the cycle: the
// worst target's (see BLU4Spool.EmitCycle).
func BLU4L0Severity(payload []byte) (int, error) {
	if validateL0(payload) != nil {
		return 0, errBLU4
	}
	var obs L0Observation
	if json.Unmarshal(payload, &obs) != nil {
		return 0, errBLU4
	}
	return blu4L0Severity(obs)
}

func blu4L0Severity(obs L0Observation) (int, error) {
	switch obs.SourceType {
	case "route":
		var f L0RouteFields
		if json.Unmarshal(obs.Fields, &f) != nil {
			return 0, errBLU4
		}
		switch f.PathStatus {
		case "COMPLETE":
			return 0, nil
		case "INCOMPLETE":
			return 1, nil
		}
		return 2, nil
	case "host":
		var f L0HostFields
		if json.Unmarshal(obs.Fields, &f) != nil {
			return 0, errBLU4
		}
		if f.Health == "READY" {
			return 0, nil
		}
		return 2, nil
	case "app":
		var f L0AppFields
		if json.Unmarshal(obs.Fields, &f) != nil {
			return 0, errBLU4
		}
		if f.HTTPStatus >= 200 && f.HTTPStatus < 400 {
			return 0, nil
		}
		return 2, nil
	}
	return 0, errBLU4
}

// BLU4FromL0 maps one enrolled antiflock.l0-observation/v1 payload to a blu4.observation/v1.
// The signer is the payload's capture origin, the plane its source type, and the payload bytes
// stay with the producer: only their SHA-256 is public, as facts_digest.
//
// Every L0 source reports the one rule l0.health, so independent planes can agree about a host.
// The state is healthy when BLU4L0Severity is zero and firing otherwise.
func BLU4FromL0(key ed25519.PrivateKey, hostID string, payload []byte, parent *string, generation, atMS uint64) ([]byte, string, error) {
	if validateL0(payload) != nil {
		return nil, "", errBLU4
	}
	var obs L0Observation
	if json.Unmarshal(payload, &obs) != nil {
		return nil, "", errBLU4
	}
	severity, err := blu4L0Severity(obs)
	if err != nil {
		return nil, "", err
	}
	state := "firing"
	if severity == 0 {
		state = "healthy"
	}
	sum := sha256.Sum256(payload)
	return SealBLU4Observation(key, obs.CaptureOrigin, BLU4Observation{
		Parent: parent, Generation: generation, ObservationID: obs.ObservationID, HostID: hostID,
		Plane: obs.SourceType, RuleID: "l0.health", State: state, AtMS: atMS,
		FactsDigest: "sha256:" + hex.EncodeToString(sum[:]),
	})
}
