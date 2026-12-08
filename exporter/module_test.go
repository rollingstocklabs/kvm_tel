package main

import (
	"fmt"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// fixtureSnapshot supplies every capability and the complete counter set for
// one attached probe. Values deliberately need not add up: the kernel reads
// counters independently while events continue to arrive.
func fixtureSnapshot(enabledProbe string) string {
	var snapshot strings.Builder
	snapshot.WriteString("schema 3\n")
	for _, probe := range probes {
		attached := probe.name == enabledProbe
		capability := 0
		if attached {
			capability = 1
		}
		fmt.Fprintf(&snapshot, "capability %s %d\n", probe.name, capability)
		if attached {
			for _, event := range probe.events {
				fmt.Fprintf(&snapshot, "counter %s 42\n", event.name)
			}
		}
	}
	snapshot.WriteString("complete 1\n")
	return snapshot.String()
}

// Invalid snapshots must fail as a unit. Publishing their apparently valid
// fields would turn broken or missing instrumentation into plausible telemetry.
func TestModuleRejectsCorruption(t *testing.T) {
	valid := fixtureSnapshot("mmio")
	cases := []struct {
		name     string
		snapshot string
	}{
		{name: "empty input", snapshot: ""},
		{name: "old protocol", snapshot: "kvm_tel_schema_version 1\n"},
		{name: "duplicate counter", snapshot: strings.Replace(valid, "complete 1", "counter mmio_total 1\ncomplete 1", 1)},
		{name: "negative counter", snapshot: strings.Replace(valid, "42", "-1", 1)},
		{name: "non-numeric counter", snapshot: strings.Replace(valid, "42", "NaN", 1)},
		{name: "integer overflow", snapshot: strings.Replace(valid, "42", "18446744073709551616", 1)},
		{name: "missing attached counter", snapshot: strings.Replace(valid, "counter mmio_total 42\n", "", 1)},
		{name: "missing capability", snapshot: strings.Replace(valid, "capability exit 0\n", "", 1)},
		{name: "counter for unattached probe", snapshot: strings.Replace(valid, "capability mmio 1", "capability mmio 0", 1)},
		{name: "missing completion marker", snapshot: strings.TrimSuffix(valid, "complete 1\n")},
		{name: "missing final newline", snapshot: strings.TrimSuffix(valid, "\n")},
		{name: "data after completion", snapshot: valid + "counter exits_total 1\n"},
		{name: "oversized input", snapshot: valid + strings.Repeat("#\n", 40000)},
		{name: "previous schema 2 module", snapshot: strings.Replace(valid, "schema 3", "schema 2", 1)},
		{name: "unknown future schema", snapshot: strings.Replace(valid, "schema 3", "schema 4", 1)},
		{name: "unknown counter", snapshot: strings.Replace(valid, "complete 1", "counter unexpected 0\ncomplete 1", 1)},
		{name: "duplicate capability", snapshot: strings.Replace(valid, "complete 1", "capability exit 0\ncomplete 1", 1)},
		{name: "no attached probes", snapshot: fixtureSnapshot("")},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := readModule(strings.NewReader(test.snapshot)); err == nil {
				t.Fatal("accepted a corrupt snapshot")
			}
		})
	}
}

// MMIO is not universally exported. A valid snapshot containing another probe
// must be usable, and approximate totals must not trigger false parse failures.
func TestModuleAcceptsIndependentProbes(t *testing.T) {
	for _, probeName := range []string{"mmio", "exit", "msr", "fast_mmio", "cr", "nested_vmexit_inject"} {
		t.Run(probeName, func(t *testing.T) {
			snapshot, err := readModule(strings.NewReader(fixtureSnapshot(probeName)))
			if err != nil {
				t.Fatalf("valid snapshot rejected: %v", err)
			}
			if !snapshot.capabilities[probeName] {
				t.Fatalf("attached probe %s was not reported", probeName)
			}
		})
	}
}

// A collector must distinguish unavailable instrumentation from a genuine zero
// count, and a failed later scrape must not keep earlier counter samples alive.
func TestModuleCollectorMissingAndOptional(t *testing.T) {
	path := filepath.Join(t.TempDir(), "snapshot")
	writeFixture(t, path, fixtureSnapshot("exit"))
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(newModuleCollector(path))
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}

	foundExitCounter := false
	for _, family := range families {
		if family.GetName() == "kvm_tel_exits_total" {
			foundExitCounter = true
		}
		if family.GetName() == "kvm_tel_mmio_total" {
			t.Fatal("fabricated an unsupported MMIO counter")
		}
	}
	if !foundExitCounter {
		t.Fatal("attached exit counter is missing")
	}

	writeFixture(t, path, "garbage")
	families, err = registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "kvm_tel_telemetry_up" && family.Metric[0].Gauge.GetValue() != 0 {
			t.Fatal("corrupt snapshot was reported healthy")
		}
		if family.GetName() == "kvm_tel_exits_total" {
			t.Fatal("stale exit counter survived a failed scrape")
		}
	}
}

// An operator reading telemetry_up=0 needs to know whether the module is absent
// or present but unreadable. A mismatched module/exporter pair is the most
// common cause, so the rejection must name the schema rather than "invalid".
func TestModuleFailureIsDiagnosable(t *testing.T) {
	directory := t.TempDir()
	missing := filepath.Join(directory, "absent")
	if got := gatherGauge(t, newModuleCollector(missing), "kvm_tel_telemetry_available"); got != 0 {
		t.Fatalf("absent module reported available: %v", got)
	}

	present := filepath.Join(directory, "snapshot")
	writeFixture(t, present, strings.Replace(fixtureSnapshot("exit"), "schema 3", "schema 2", 1))
	collector := newModuleCollector(present)
	if got := gatherGauge(t, collector, "kvm_tel_telemetry_available"); got != 1 {
		t.Fatalf("present module reported unavailable: %v", got)
	}
	if got := gatherGauge(t, collector, "kvm_tel_telemetry_up"); got != 0 {
		t.Fatalf("schema 2 snapshot reported up: %v", got)
	}

	_, err := readModule(strings.NewReader(strings.Replace(fixtureSnapshot("exit"), "schema 3", "schema 2", 1)))
	if err == nil || !strings.Contains(err.Error(), `"schema 2"`) || !strings.Contains(err.Error(), `"schema 3"`) {
		t.Fatalf("schema mismatch error does not name both schemas: %v", err)
	}
}

// gatherGauge returns the single value of an unlabeled gauge from one collection.
func gatherGauge(t *testing.T, collector prometheus.Collector, name string) float64 {
	t.Helper()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(collector)
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == name {
			return family.Metric[0].Gauge.GetValue()
		}
	}
	t.Fatalf("metric %s missing", name)
	return 0
}

// Arbitrary input may return an error, but must never panic or bypass the
// bounded-reader checks. Valid and incomplete seeds cover both parser paths.
func FuzzModuleParser(f *testing.F) {
	f.Add(fixtureSnapshot("mmio"))
	f.Add("schema 3\ncomplete 1\n")
	f.Fuzz(func(t *testing.T, input string) {
		_, _ = readModule(strings.NewReader(input))
	})
}
