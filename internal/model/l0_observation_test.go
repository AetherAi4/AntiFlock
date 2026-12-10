package model

import (
	"bytes"
	"testing"

	"google.golang.org/protobuf/proto"
)

func TestL0PayloadProfile(t *testing.T) {
	for _, test := range []struct {
		source string
		fields any
	}{
		{"route", L0RouteFields{"ipv4", "UNAVAILABLE", []uint32{}, 10, "fixture-backend-a", []string{}, "FAILED"}},
		{"host", L0HostFields{"EVENT", 0, "READY", "fixture-audit", "process_events"}},
		{"app", L0AppFields{10, 200, "https"}},
	} {
		payload, err := NewL0Payload(test.source, "fixture-origin", "fixture-observation", 1, test.fields)
		if err != nil {
			t.Fatal(err)
		}
		wire, err := proto.MarshalOptions{Deterministic: true}.Marshal(payload)
		if err != nil {
			t.Fatal(err)
		}
		typeURL := "type.googleapis.com/google.protobuf.BytesValue"
		if err := validateEventPayload(L0ObservationKind, typeURL, wire, SensitivityOperatorPrivate); err != nil {
			t.Fatal(err)
		}
		if err := validateEventPayload(L0ObservationKind, typeURL, wire, SensitivityPublic); err == nil {
			t.Fatal("L0 metadata was accepted as public")
		}
		bad := bytes.Replace(payload.Value, []byte(`"resource_generation":1`), []byte(`"resource_generation":1,"resource_generation":1`), 1)
		if err := validateL0(bad); err == nil {
			t.Fatal("duplicate resource generation was accepted")
		}
	}
}
