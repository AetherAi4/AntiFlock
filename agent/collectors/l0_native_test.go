package collectors

import (
	"encoding/json"
	"strings"
	"testing"
	"time"
)

func TestNativeProjectsFreshAndRefusesConflict(t *testing.T) {
	c := L0NativeCollector{generation: 1, deployment: "test", node: "node", origins: map[string]string{"host": "osquery", "app": "https"}}
	now := time.Unix(1800, 0)
	row := nativeCapture{Fields: json.RawMessage(`{"duration_ms":2,"http_status":204,"probe":"https"}`), ObservedNS: now.UnixNano(), ID: strings.Repeat("a", 64)}
	rows, stamps, err := c.project("app", []nativeCapture{row}, nil, now)
	if err != nil || len(rows) != 1 {
		t.Fatal("fresh measurement rejected", err)
	}
	rows, _, err = c.project("app", []nativeCapture{row}, stamps, now)
	if err != nil || len(rows) != 0 {
		t.Fatal("replayed native measurement")
	}
	row.ID = strings.Repeat("b", 64)
	if _, _, err = c.project("app", []nativeCapture{row}, stamps, now); err == nil {
		t.Fatal("conflicting capture admitted")
	}
	if _, _, err = c.project("app", []nativeCapture{row}, nil, now.Add(2*time.Minute)); err == nil {
		t.Fatal("stale capture admitted")
	}
}
