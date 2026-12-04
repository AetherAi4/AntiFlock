package collectors

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/DBarr3/AntiFlock/internal/model"
	"google.golang.org/protobuf/types/known/wrapperspb"
)

const fixtureL0Inventory = `{"capture_origin":"fixture-route","generation":1,"targets":[{"address":"192.0.2.10","alias":"fixture-backend-a"},{"address":"2001:db8::10","alias":"fixture-backend-a"},{"address":"198.51.100.10","alias":"fixture-backend-b"}]}`

func TestL0RouteSeparateFamiliesAndFailure(t *testing.T) {
	c, err := NewL0RouteCollector([]byte(fixtureL0Inventory))
	if err != nil {
		t.Fatal(err)
	}
	c.probe = func(_ context.Context, target l0RouteTarget) ([]byte, error) {
		switch {
		case target.alias == "fixture-backend-b":
			return nil, errors.New("fixture probe failure")
		case target.family == "ipv6":
			return []byte("traceroute to fixture\n 1  *\n 2  2001:db8::10  1.000 ms\n"), nil
		default:
			return []byte("traceroute to fixture\n 1  192.0.2.1  0.500 ms\n 2  192.0.2.10  1.000 ms\n"), nil
		}
	}
	rows, err := c.Collect(context.Background())
	if err != nil || len(rows) != 3 {
		t.Fatalf("three samples required, got %d, err %v", len(rows), err)
	}
	for i, want := range []struct{ family, status string }{
		{"ipv4", "COMPLETE"}, {"ipv6", "COMPLETE"}, {"ipv4", "FAILED"},
	} {
		var row model.L0Observation
		var facts model.L0RouteFields
		raw := rows[i].Payload.(*wrapperspb.BytesValue).Value
		if err := json.Unmarshal(raw, &row); err != nil {
			t.Fatal(err)
		}
		if err := json.Unmarshal(row.Fields, &facts); err != nil {
			t.Fatal(err)
		}
		if row.SourceType != "route" || row.CaptureOrigin != "fixture-route" ||
			facts.AddressFamily != want.family || facts.PathStatus != want.status ||
			facts.ASNProvenance != "UNAVAILABLE" || (i == 1 && facts.Hops[0] != "-") {
			t.Fatalf("unexpected fixture route %d: %#v", i, facts)
		}
		if strings.Contains(string(raw), "192.0.2.") || strings.Contains(string(raw), "2001:db8") {
			t.Fatal("signed projection retained raw addressing")
		}
	}
}

func TestL0RouteRefusesDuplicateAndUnapprovedInventory(t *testing.T) {
	for _, input := range []string{
		strings.Replace(fixtureL0Inventory, "198.51.100.10", "127.0.0.1", 1),
		strings.Replace(fixtureL0Inventory, "2001:db8::10", "192.0.2.20", 1),
		strings.Replace(fixtureL0Inventory, "fixture-backend-b", "fixture-backend-a", 1),
		strings.Replace(fixtureL0Inventory, `"generation":1`, `"generation":1,"generation":2`, 1),
	} {
		if _, err := NewL0RouteCollector([]byte(input)); err == nil {
			t.Fatal("invalid route inventory was accepted")
		}
	}
}
