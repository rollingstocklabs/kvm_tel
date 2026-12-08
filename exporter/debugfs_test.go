package main

import (
	"path/filepath"
	"testing"
)

// Debugfs varies between kernels. Missing optional files are acceptable, but
// an empty directory or a corrupt existing statistic must not appear healthy.
func TestDebugStatsHealth(t *testing.T) {
	directory := t.TempDir()
	if _, err := readStats(directory); err == nil {
		t.Fatal("empty debugfs directory was reported healthy")
	}

	writeFixture(t, filepath.Join(directory, "exits"), "123\n")
	writeFixture(t, filepath.Join(directory, "not_allowed"), "NaN")
	values, err := readStats(directory)
	if err != nil {
		t.Fatalf("valid allowlisted statistic rejected: %v", err)
	}
	if len(values) != 1 || values["exits"] != 123 {
		t.Fatalf("unexpected allowlist result: %v", values)
	}

	// Keep the independent good sample while reporting the partial failure.
	writeFixture(t, filepath.Join(directory, "mmu_cache_miss"), "NaN")
	values, err = readStats(directory)
	if err == nil || values["exits"] != 123 {
		t.Fatalf("partial failure lost good data or health failure: %v, %v", values, err)
	}
}

// The per-VM view must read only KVM's <pid>-<fd> directories, in a stable
// order, and honor its cap while still reporting how many VMs exist.
func TestPerVMStatsSelectionAndCap(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "exits"), "100\n")
	writeFixture(t, filepath.Join(root, "900-12", "exits"), "3\n")
	writeFixture(t, filepath.Join(root, "80-11", "exits"), "1\n")
	writeFixture(t, filepath.Join(root, "80-11", "mmu_recycled"), "7\n")
	writeFixture(t, filepath.Join(root, "80-10", "exits"), "2\n")
	// Not a VM directory: debugfs may hold other entries.
	writeFixture(t, filepath.Join(root, "vcpu0", "exits"), "999\n")

	vms, seen, listError, readError := readPerVMStats(root, 2)
	if listError != nil || readError != nil {
		t.Fatalf("unexpected errors: %v, %v", listError, readError)
	}
	if seen != 3 {
		t.Fatalf("saw %d VMs, want 3", seen)
	}
	if len(vms) != 2 || vms[0].name != "80-10" || vms[1].name != "80-11" {
		t.Fatalf("unexpected order or cap: %+v", vms)
	}
	if vms[1].values["mmu_recycled"] != 7 {
		t.Fatalf("per-VM MMU statistic lost: %+v", vms[1])
	}
}

// A corrupt statistic in a live VM lowers per-VM success without hiding the
// healthy VMs, and does not affect the host aggregate's health.
func TestPerVMCorruptionLowersOnlyPerVMHealth(t *testing.T) {
	root := t.TempDir()
	writeFixture(t, filepath.Join(root, "exits"), "100\n")
	writeFixture(t, filepath.Join(root, "10-1", "exits"), "NaN\n")
	writeFixture(t, filepath.Join(root, "11-1", "exits"), "5\n")

	collector := newDebugfsCollector(root).withPerVM(8)
	if got := gatherGauge(t, collector, "kvm_tel_debugfs_up"); got != 1 {
		t.Fatalf("aggregate health lowered by per-VM failure: %v", got)
	}
	if got := gatherGauge(t, collector, "kvm_tel_debugfs_vm_success"); got != 0 {
		t.Fatalf("corrupt per-VM statistic reported healthy: %v", got)
	}
	if got := gatherGauge(t, collector, "kvm_tel_debugfs_vms"); got != 2 {
		t.Fatalf("VM count %v, want 2", got)
	}
}

// Permission problems are the usual reason for debugfs_up=0. Availability must
// separate "KVM debugfs absent" from "present but unreadable or empty".
func TestDebugfsAvailabilityDistinguishesAbsence(t *testing.T) {
	root := t.TempDir()
	if got := gatherGauge(t, newDebugfsCollector(filepath.Join(root, "absent")), "kvm_tel_debugfs_available"); got != 0 {
		t.Fatalf("absent debugfs reported available: %v", got)
	}
	collector := newDebugfsCollector(root)
	if got := gatherGauge(t, collector, "kvm_tel_debugfs_available"); got != 1 {
		t.Fatalf("present debugfs reported unavailable: %v", got)
	}
	if got := gatherGauge(t, collector, "kvm_tel_debugfs_up"); got != 0 {
		t.Fatalf("empty debugfs reported up: %v", got)
	}
}
