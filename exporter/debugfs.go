package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"

	"github.com/prometheus/client_golang/prometheus"
)

// Only these known aggregate values are exported. Reading every debugfs file
// would expose unstable names and could accidentally descend into per-VM data.
var debugStats = []string{
	"mmu_shadow_zapped", "mmu_pte_write", "mmu_pde_zapped", "mmu_flooded",
	"mmu_recycled", "mmu_cache_miss", "mmu_unsync", "mmu_shadow_pages",
	"pages_4k", "pages_2m", "pages_1g", "nx_lpage_splits",
	"pf_taken", "pf_fixed", "pf_emulate", "pf_spurious", "pf_fast", "pf_guest",
	"tlb_flush", "invlpg", "exits", "io_exits", "mmio_exits", "signal_exits",
	"irq_window_exits", "nmi_window_exits", "halt_exits", "irq_exits",
	"insn_emulation", "insn_emulation_fail", "hypercalls",
	"irq_injections", "nmi_injections", "nested_run",
}

// KVM names each per-VM debugfs directory "<creating process ID>-<VM file
// descriptor>". Nothing else in the KVM debugfs root matches this pattern.
var vmDirectoryName = regexp.MustCompile(`^([0-9]+)-([0-9]+)$`)

var errNoStatistics = errors.New("no supported statistics")

func readStats(path string) (map[string]uint64, error) {
	entries, err := os.ReadDir(path)
	if err != nil {
		return nil, err
	}
	present := make(map[string]bool)
	for _, entry := range entries {
		present[entry.Name()] = true
	}

	values := make(map[string]uint64)
	var collectionError error
	for _, name := range debugStats {
		if !present[name] {
			// Supported files differ between kernel versions.
			continue
		}
		data, err := readBoundedFile(filepath.Join(path, name), 128)
		if err != nil {
			collectionError = err
			continue
		}
		value, err := parseUintText(data)
		if err != nil {
			collectionError = fmt.Errorf("%s: %w", name, err)
			continue
		}
		values[name] = value
	}
	if len(values) == 0 {
		return values, errNoStatistics
	}
	// Keep successful independent values, but lower health if any existing
	// allowlisted file failed. Missing coverage must not look like success.
	return values, collectionError
}

type vmStats struct {
	name   string
	values map[string]uint64
}

// readPerVMStats returns VMs ordered by creating process ID, then descriptor,
// so a capped scrape keeps a stable selection while VMs persist. A VM that
// exits during the scrape is skipped: its directory disappearing is ordinary
// teardown, not a collection failure. listError means the root could not be
// listed, so the VM count is unknown; readError reports individual VM failures.
func readPerVMStats(root string, limit int) (vms []vmStats, seen int, listError, readError error) {
	entries, listError := os.ReadDir(root)
	if listError != nil {
		return nil, 0, listError, nil
	}
	type vmName struct {
		name    string
		pid, fd uint64
	}
	var names []vmName
	for _, entry := range entries {
		match := vmDirectoryName.FindStringSubmatch(entry.Name())
		if match == nil || !entry.IsDir() {
			continue
		}
		pid, pidErr := strconv.ParseUint(match[1], 10, 32)
		fd, fdErr := strconv.ParseUint(match[2], 10, 32)
		if pidErr != nil || fdErr != nil {
			continue
		}
		names = append(names, vmName{name: entry.Name(), pid: pid, fd: fd})
	}
	sort.Slice(names, func(i, j int) bool {
		if names[i].pid != names[j].pid {
			return names[i].pid < names[j].pid
		}
		return names[i].fd < names[j].fd
	})

	for _, vm := range names {
		if len(vms) >= limit {
			break
		}
		path := filepath.Join(root, vm.name)
		values, err := readStats(path)
		if err != nil {
			if _, statError := os.Stat(path); os.IsNotExist(statError) {
				continue
			}
			readError = fmt.Errorf("%s: %w", vm.name, err)
		}
		if len(values) > 0 {
			vms = append(vms, vmStats{name: vm.name, values: values})
		}
	}
	return vms, len(names), nil, readError
}

type debugfsCollector struct {
	path      string
	up        *prometheus.Desc
	available *prometheus.Desc
	stat      *prometheus.Desc
	failures  *failureLog

	perVM         bool
	perVMLimit    int
	vmStat        *prometheus.Desc
	vmCount       *prometheus.Desc
	vmSuccess     *prometheus.Desc
	perVMFailures *failureLog
}

func newDebugfsCollector(path string) *debugfsCollector {
	return &debugfsCollector{
		path: path,
		up: prometheus.NewDesc(
			"kvm_tel_debugfs_up", "At least one supported statistic read with no supported-file errors.", nil, nil),
		available: prometheus.NewDesc(
			"kvm_tel_debugfs_available", "KVM debugfs directory exists; 1 with up=0 usually means permission denied.", nil, nil),
		stat: prometheus.NewDesc(
			"kvm_tel_debugfs_stat", "Host aggregate snapshot; may decrease at VM teardown. Do not use rate() on this gauge.", []string{"stat"}, nil),
		failures: &failureLog{source: "debugfs " + path},
	}
}

// withPerVM enables the opt-in per-VM view. The vm label is KVM's own
// "<pid>-<fd>" directory name: unique among live VMs, reused after process ID
// wraparound, and new for every VM. Each short-lived VM therefore creates new
// series, which is why this is disabled by default and capped.
func (collector *debugfsCollector) withPerVM(limit int) *debugfsCollector {
	collector.perVM = true
	collector.perVMLimit = limit
	collector.vmStat = prometheus.NewDesc(
		"kvm_tel_debugfs_vm_stat", "Per-VM KVM statistic snapshot from <pid>-<fd> debugfs directories; series end when the VM exits.", []string{"vm", "stat"}, nil)
	collector.vmCount = prometheus.NewDesc(
		"kvm_tel_debugfs_vms", "Per-VM debugfs directories present this scrape, including any beyond the export limit.", nil, nil)
	collector.vmSuccess = prometheus.NewDesc(
		"kvm_tel_debugfs_vm_success", "Every listed per-VM directory was read without errors, ignoring VMs that exited during the scrape.", nil, nil)
	collector.perVMFailures = &failureLog{source: "debugfs per-VM " + collector.path}
	return collector
}

func (collector *debugfsCollector) Describe(descriptions chan<- *prometheus.Desc) {
	descriptions <- collector.up
	descriptions <- collector.available
	descriptions <- collector.stat
	if collector.perVM {
		descriptions <- collector.vmStat
		descriptions <- collector.vmCount
		descriptions <- collector.vmSuccess
	}
}

func (collector *debugfsCollector) Collect(metrics chan<- prometheus.Metric) {
	values, err := readStats(collector.path)
	collector.failures.observe(err)
	metrics <- prometheus.MustNewConstMetric(collector.up, prometheus.GaugeValue, boolValue(err == nil))
	available := err == nil || !os.IsNotExist(err)
	metrics <- prometheus.MustNewConstMetric(collector.available, prometheus.GaugeValue, boolValue(available))
	for name, value := range values {
		metrics <- prometheus.MustNewConstMetric(collector.stat, prometheus.GaugeValue, float64(value), name)
	}
	if !collector.perVM || !available {
		return
	}

	vms, seen, listError, readError := readPerVMStats(collector.path, collector.perVMLimit)
	vmError := listError
	if vmError == nil {
		vmError = readError
	}
	collector.perVMFailures.observe(vmError)
	metrics <- prometheus.MustNewConstMetric(collector.vmSuccess, prometheus.GaugeValue, boolValue(vmError == nil))
	if listError != nil {
		// The count is unknown, not zero.
		return
	}
	metrics <- prometheus.MustNewConstMetric(collector.vmCount, prometheus.GaugeValue, float64(seen))
	for _, vm := range vms {
		for name, value := range vm.values {
			metrics <- prometheus.MustNewConstMetric(collector.vmStat, prometheus.GaugeValue, float64(value), vm.name, name)
		}
	}
}
