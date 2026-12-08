package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
	dto "github.com/prometheus/client_model/go"
)

func memoryFixture(t *testing.T, root, path, text string) {
	t.Helper()
	target := filepath.Join(root, path)
	if err := os.MkdirAll(filepath.Dir(target), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(target, []byte(text), 0600); err != nil {
		t.Fatal(err)
	}
}

func memoryGather(t *testing.T, procRoot, sysRoot string) map[string]*dto.MetricFamily {
	t.Helper()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(newMemoryCollector(procRoot, sysRoot))
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	out := make(map[string]*dto.MetricFamily)
	for _, family := range families {
		out[family.GetName()] = family
	}
	return out
}

func memoryValue(t *testing.T, families map[string]*dto.MetricFamily, name, label, value string) float64 {
	t.Helper()
	family, ok := families[name]
	if !ok {
		t.Fatalf("missing %s", name)
	}
	for _, sample := range family.Metric {
		match := label == ""
		for _, labelPair := range sample.Label {
			if labelPair.GetName() == label && labelPair.GetValue() == value {
				match = true
			}
		}
		if match {
			if sample.Counter != nil {
				return sample.Counter.GetValue()
			}
			return sample.Gauge.GetValue()
		}
	}
	t.Fatalf("missing sample %s{%s=%s}", name, label, value)
	return 0
}

// Missing hardware and kernel interfaces must report unavailable coverage rather
// than fabricated zero activity or healthy memory.
func TestMemorySourcesAbsent(t *testing.T) {
	procRoot, sysRoot := t.TempDir(), t.TempDir()
	families := memoryGather(t, procRoot, sysRoot)
	for _, source := range []string{"ksm", "edac", "memory"} {
		for _, status := range []string{"available", "success"} {
			if memoryValue(t, families, "kvm_tel_host_source_"+status, "source", source) != 0 {
				t.Fatalf("%s %s unexpectedly true", source, status)
			}
		}
	}
	for name := range families {
		if !strings.HasPrefix(name, "kvm_tel_host_source_") {
			t.Fatalf("fabricated metric %s", name)
		}
	}
	// An empty EDAC directory is not evidence that the hardware exposes ECC reports.
	if err := os.MkdirAll(filepath.Join(sysRoot, "devices/system/edac/mc"), 0700); err != nil {
		t.Fatal(err)
	}
	families = memoryGather(t, procRoot, sysRoot)
	if memoryValue(t, families, "kvm_tel_host_source_available", "source", "edac") != 0 {
		t.Fatal("empty EDAC treated as available")
	}
}

// Check units, counter types and hardware labels together. Stopping KSM must not
// hide pages that remain shared, and optional settings may be absent.
func TestMemorySourcesValidAndOptional(t *testing.T) {
	procRoot, sysRoot := t.TempDir(), t.TempDir()
	memoryFixture(t, procRoot, "meminfo", "MemTotal: 100 kB\nHardwareCorrupted: 8 kB\n")
	memoryFixture(t, sysRoot, "kernel/mm/ksm/run", "0\n")
	memoryFixture(t, sysRoot, "kernel/mm/ksm/pages_shared", "17\n")
	memoryFixture(t, sysRoot, "kernel/mm/ksm/full_scans", "33\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc0/ce_count", "2\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc0/ue_count", "0\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc0/seconds_since_reset", "9\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc1/ce_count", "3\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc1/ue_count", "1\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc_bad/ce_count", "NaN\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc5", "not a directory")
	families := memoryGather(t, procRoot, sysRoot)
	for _, source := range []string{"ksm", "edac", "memory"} {
		for _, status := range []string{"available", "success"} {
			if memoryValue(t, families, "kvm_tel_host_source_"+status, "source", source) != 1 {
				t.Fatalf("%s %s unexpectedly false", source, status)
			}
		}
	}
	if memoryValue(t, families, "kvm_tel_host_hardware_corrupted_bytes", "", "") != 8192 {
		t.Fatal("wrong kB conversion")
	}
	if memoryValue(t, families, "kvm_tel_host_ksm_run", "", "") != 0 || memoryValue(t, families, "kvm_tel_host_ksm_pages_shared", "", "") != 17 {
		t.Fatal("stopped KSM lost existing sharing data")
	}
	if memoryValue(t, families, "kvm_tel_host_edac_corrected_errors_total", "controller", "mc1") != 3 {
		t.Fatal("wrong controller count")
	}
	if len(families["kvm_tel_host_edac_corrected_errors_total"].Metric) != 2 {
		t.Fatal("invalid controller label")
	}
	if _, ok := families["kvm_tel_host_ksm_use_zero_pages"]; ok {
		t.Fatal("fabricated optional setting")
	}
	if families["kvm_tel_host_ksm_full_scans_total"].GetType() != dto.MetricType_COUNTER {
		t.Fatal("scan metric is not a counter")
	}
}

// One malformed attribute must lower source health while preserving unrelated
// valid values; corruption must never be converted into an apparently valid zero.
func TestMemoryMalformedPartialResults(t *testing.T) {
	procRoot, sysRoot := t.TempDir(), t.TempDir()
	memoryFixture(t, procRoot, "meminfo", "HardwareCorrupted: 18446744073709551615 kB\n")
	memoryFixture(t, sysRoot, "kernel/mm/ksm/run", "7\n")
	memoryFixture(t, sysRoot, "kernel/mm/ksm/pages_shared", "4\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc0/ce_count", "-1\n")
	memoryFixture(t, sysRoot, "devices/system/edac/mc/mc0/ue_count", "5\n")
	families := memoryGather(t, procRoot, sysRoot)
	for _, source := range []string{"ksm", "edac", "memory"} {
		if memoryValue(t, families, "kvm_tel_host_source_available", "source", source) != 1 {
			t.Fatalf("%s not available", source)
		}
		if memoryValue(t, families, "kvm_tel_host_source_success", "source", source) != 0 {
			t.Fatalf("%s corruption accepted", source)
		}
	}
	if memoryValue(t, families, "kvm_tel_host_ksm_pages_shared", "", "") != 4 || memoryValue(t, families, "kvm_tel_host_edac_uncorrected_errors_total", "controller", "mc0") != 5 {
		t.Fatal("lost good partial result")
	}
	for _, name := range []string{"kvm_tel_host_hardware_corrupted_bytes", "kvm_tel_host_ksm_run", "kvm_tel_host_edac_corrected_errors_total"} {
		if _, ok := families[name]; ok {
			t.Fatalf("emitted invalid value %s", name)
		}
	}
	// Existing unreadable/malformed attributes must fail health, not vanish silently.
	memoryFixture(t, sysRoot, "kernel/mm/ksm/pages_shared", strings.Repeat("1", 257))
	families = memoryGather(t, procRoot, sysRoot)
	if _, ok := families["kvm_tel_host_ksm_pages_shared"]; ok {
		t.Fatal("accepted oversized attribute")
	}
}

// Only the documented kB field is accepted, and absence is different from a
// malformed or duplicated field.
func TestMemoryCorruptedField(t *testing.T) {
	for _, input := range []string{"HardwareCorrupted: 1 MB", "HardwareCorrupted: -1 kB", "HardwareCorrupted: NaN kB", "HardwareCorrupted: 0 kB\nHardwareCorrupted: 1 kB"} {
		if _, found, err := memoryCorruptedBytes([]byte(input)); err == nil || !found {
			t.Fatalf("accepted %q", input)
		}
	}
	if _, found, err := memoryCorruptedBytes([]byte("MemTotal: 100 kB\n")); found || err != nil {
		t.Fatal("absent field should be unsupported")
	}
}
