package main

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"strings"
	"testing"

	"github.com/najuaircrack/terrabpf/internal/rules"
)

func TestPlanAndCheckStdin(t *testing.T) {
	const policy = "table inet edge { chain ingress { type filter hook ingress priority 0; policy accept; name deny udp dport 5353 drop; } }"
	var out bytes.Buffer
	if err := run(context.Background(), []string{"plan", "--json", "-"}, strings.NewReader(policy), &out); err != nil {
		t.Fatal(err)
	}
	var plan rules.Compiled
	if err := json.Unmarshal(out.Bytes(), &plan); err != nil {
		t.Fatal(err)
	}
	if plan.Family != "inet" || plan.Entries != 1 || plan.Rules[0].Name != "deny" {
		t.Fatalf("unexpected plan: %+v", plan)
	}
	out.Reset()
	if err := run(context.Background(), []string{"check", "-"}, strings.NewReader(policy), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), plan.Generation) {
		t.Fatalf("check fingerprint differs from plan: %s", &out)
	}
}

func TestCommandReportsBadInput(t *testing.T) {
	var out bytes.Buffer
	err := run(context.Background(), []string{"check", "-"}, strings.NewReader("no"), &out)
	if err == nil || !strings.Contains(err.Error(), "-:1:1:") || out.Len() != 0 {
		t.Fatalf("unexpected result: %q %v", &out, err)
	}
}

type failingWriter struct{}

func (failingWriter) Write([]byte) (int, error) {
	return 0, errors.New("stdout unavailable")
}

func TestCheckReturnsWriteFailure(t *testing.T) {
	err := run(context.Background(), []string{"check", "-"}, strings.NewReader(
		"table ip x { chain in { type filter hook ingress priority 0; policy accept; } }"),
		failingWriter{})
	if err == nil || !strings.Contains(err.Error(), "stdout unavailable") {
		t.Fatalf("unexpected error: %v", err)
	}
}
