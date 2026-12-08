package main

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// A lab run brackets its workload with two snapshots. Each must contain the
// health gauges as explicit values, so a failed source is visible in a diff.
func TestSnapshotIncludesHealthAndCounters(t *testing.T) {
	path := filepath.Join(t.TempDir(), "kvm_tel")
	writeFixture(t, path, fixtureSnapshot("exit"))
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(newModuleCollector(path), newDebugfsCollector(filepath.Join(t.TempDir(), "absent")))

	var output bytes.Buffer
	if err := writeSnapshot(&output, registry); err != nil {
		t.Fatal(err)
	}
	for _, want := range []string{
		"kvm_tel_telemetry_up 1\n",
		"kvm_tel_exits_total 42\n",
		"kvm_tel_debugfs_up 0\n",
		"kvm_tel_debugfs_available 0\n",
	} {
		if !strings.Contains(output.String(), want) {
			t.Fatalf("snapshot lacks %q:\n%s", want, output.String())
		}
	}
	if strings.Contains(output.String(), "go_goroutines") {
		t.Fatal("snapshot includes exporter runtime noise")
	}
}
