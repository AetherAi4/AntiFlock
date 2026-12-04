package model

import (
	"bytes"
	"encoding/json"
	"errors"
	"regexp"

	"google.golang.org/protobuf/types/known/wrapperspb"
)

const L0ObservationKind = "telemetry.l0_observed"
const L0ObservationSchema = "antiflock.l0-observation/v1"

var (
	l0ID     = regexp.MustCompile("^[A-Za-z0-9][A-Za-z0-9._-]{0,127}$")
	l0Digest = regexp.MustCompile("^sha256:[0-9a-f]{64}$")
	errL0    = errors.New("invalid L0 observation metadata")
)

// L0Observation is operator-private. It carries only enumerated facts and
// opaque identity and path commitments, never command lines or raw addresses.
type L0Observation struct {
	CaptureOrigin      string          `json:"capture_origin"`
	Fields             json.RawMessage `json:"fields"`
	ObservationID      string          `json:"observation_id"`
	ResourceGeneration uint64          `json:"resource_generation"`
	Schema             string          `json:"schema"`
	SourceType         string          `json:"source_type"`
}

type L0RouteFields struct {
	AddressFamily string   `json:"address_family"`
	ASNProvenance string   `json:"asn_provenance"`
	ASNs          []uint32 `json:"asns"`
	DurationMS    uint64   `json:"duration_ms"`
	EndpointAlias string   `json:"endpoint_alias"`
	Hops          []string `json:"hops"`
	PathStatus    string   `json:"path_status"`
}

type L0HostFields struct {
	Basis     string `json:"basis"`
	Count     uint64 `json:"count"`
	Health    string `json:"health"`
	Publisher string `json:"publisher"`
	Table     string `json:"table"`
}

type L0AppFields struct {
	DurationMS uint64 `json:"duration_ms"`
	HTTPStatus uint64 `json:"http_status"`
	Probe      string `json:"probe"`
}

// NewL0Payload validates the exact bytes that the existing envelope signs.
func NewL0Payload(source, origin, id string, generation uint64, fields any) (*wrapperspb.BytesValue, error) {
	facts, err := json.Marshal(fields)
	if err != nil {
		return nil, errL0
	}
	value, err := json.Marshal(L0Observation{origin, facts, id, generation, L0ObservationSchema, source})
	if err != nil || validateL0(value) != nil {
		return nil, errL0
	}
	return wrapperspb.Bytes(value), nil
}

func l0Decode(value []byte, target any) bool {
	if json.Unmarshal(value, target) != nil {
		return false
	}
	canonical, err := json.Marshal(target)
	return err == nil && bytes.Equal(value, canonical)
}

func validateL0(value []byte) error {
	var obs L0Observation
	if len(value) > 4096 || !l0Decode(value, &obs) || obs.Schema != L0ObservationSchema ||
		!l0ID.MatchString(obs.CaptureOrigin) || !l0ID.MatchString(obs.ObservationID) ||
		obs.ResourceGeneration == 0 || obs.ResourceGeneration > 1<<63-1 {
		return errL0
	}
	switch obs.SourceType {
	case "route":
		var f L0RouteFields
		if !l0Decode(obs.Fields, &f) || (f.AddressFamily != "ipv4" && f.AddressFamily != "ipv6") ||
			(f.ASNProvenance != "UNAVAILABLE" && !l0Digest.MatchString(f.ASNProvenance)) || f.DurationMS > 15000 || !l0ID.MatchString(f.EndpointAlias) ||
			f.Hops == nil || len(f.Hops) > 16 || f.ASNs == nil || len(f.ASNs) != len(f.Hops) {
			return errL0
		}
		for index, hop := range f.Hops {
			if (hop != "-" && !l0Digest.MatchString(hop)) ||
				((hop == "-" || f.ASNProvenance == "UNAVAILABLE") && f.ASNs[index] != 0) {
				return errL0
			}
		}
		switch f.PathStatus {
		case "COMPLETE":
			if len(f.Hops) == 0 || f.Hops[len(f.Hops)-1] == "-" {
				return errL0
			}
		case "INCOMPLETE":
			if len(f.Hops) == 0 {
				return errL0
			}
		case "FAILED":
			if len(f.Hops) != 0 {
				return errL0
			}
		default:
			return errL0
		}
	case "host":
		var f L0HostFields
		if !l0Decode(obs.Fields, &f) || !l0ID.MatchString(f.Publisher) || f.Count > 1_000_000 ||
			(f.Health != "READY" && f.Health != "UNAVAILABLE") || (f.Health == "UNAVAILABLE" && f.Count != 0) {
			return errL0
		}
		bases := map[string]string{
			"process_events": "EVENT", "processes": "SNAPSHOT", "listening_ports": "SNAPSHOT",
			"user_events": "EVENT", "file_events": "EVENT",
		}
		if expected, ok := bases[f.Table]; !ok || expected != f.Basis {
			return errL0
		}
	case "app":
		var f L0AppFields
		if !l0Decode(obs.Fields, &f) || f.Probe != "https" || f.DurationMS > 60000 ||
			(f.HTTPStatus != 0 && (f.HTTPStatus < 100 || f.HTTPStatus > 599)) {
			return errL0
		}
	default:
		return errL0
	}
	return nil
}
