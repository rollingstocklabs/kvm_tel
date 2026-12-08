package main

import (
	"fmt"
	"io"
	"os"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

type eventSpec struct {
	name string
	help string
}

type probeSpec struct {
	name   string
	events []eventSpec
}

// This catalog mirrors the kernel module's schema. It deliberately excludes
// arbitrary kernel-provided names, keeping both compatibility and labels bounded.
var probes = []probeSpec{
	{
		name: "mmio",
		events: []eventSpec{
			{name: "mmio_total", help: "KVM MMIO trace events; requests and completions are separate events."},
			{name: "mmio_read_requests_total", help: "KVM MMIO read request trace events."},
			{name: "mmio_read_completed_total", help: "KVM MMIO read completion trace events."},
			{name: "mmio_writes_total", help: "KVM MMIO write trace events."},
			{name: "mmio_unknown_total", help: "KVM MMIO trace events with an unrecognized type."},
		},
	},
	{
		name: "exit",
		events: []eventSpec{
			{name: "exits_total", help: "KVM hardware guest exit trace events; not userspace exits."},
		},
	},
	{
		name: "nested_vmenter",
		events: []eventSpec{
			{name: "nested_vmenter_attempts_total", help: "Nested entry attempts, not guaranteed successful entries."},
		},
	},
	{
		name: "nested_vmexit",
		events: []eventSpec{
			{name: "nested_vmexit_observed_total", help: "Nested exit handling events, not paired with entry attempts."},
		},
	},
	{
		name: "nested_vmenter_failed",
		events: []eventSpec{
			{name: "nested_vmenter_failed_total", help: "Nested entry consistency-check failures (VMX and SVM checks); not hardware VM-entry failures."},
		},
	},
	{
		name: "msr",
		events: []eventSpec{
			{name: "msr_total", help: "Traced MSR accesses including faults; excludes hardware passthrough."},
			{name: "msr_reads_total", help: "Traced MSR reads including faults."},
			{name: "msr_writes_total", help: "Traced MSR writes including faults."},
			{name: "msr_exceptions_total", help: "Traced MSR accesses that raised an exception; not proof of attack."},
			{name: "msr_efer_total", help: "Traced EFER reads and writes."},
			{name: "msr_speculation_control_total", help: "Traced SPEC_CTRL, PRED_CMD, FLUSH_CMD and AMD VIRT_SPEC_CTRL accesses."},
			{name: "msr_virtualization_control_total", help: "Traced FEATURE_CONTROL, VMX capability, AMD VM_CR and VM_HSAVE_PA accesses."},
			{name: "msr_syscall_entry_total", help: "Traced SYSENTER, STAR, LSTAR, CSTAR and SYSCALL_MASK accesses; often passed through untraced."},
		},
	},
	{
		name: "page_fault",
		events: []eventSpec{
			{name: "page_faults_total", help: "KVM page fault trace events; not guest process page faults."},
		},
	},
	{
		name: "shadow_page_role_mismatch",
		events: []eventSpec{
			{name: "shadow_page_role_mismatch_total", help: "Same-GFN shadow child lookups with incompatible roles; not proof of attack."},
		},
	},
	{
		name: "fast_mmio",
		events: []eventSpec{
			{name: "fast_mmio_total", help: "VMX fast-MMIO bus writes (such as virtio doorbells) that bypass the kvm_mmio trace event."},
		},
	},
	{
		name: "cr",
		events: []eventSpec{
			{name: "cr_reads_total", help: "Traced, intercepted guest control-register reads."},
			{name: "cr_writes_total", help: "Traced, intercepted guest control-register writes of any register."},
			{name: "cr0_writes_total", help: "Traced, intercepted guest CR0 writes."},
			{name: "cr3_writes_total", help: "Traced, intercepted guest CR3 writes; usually not intercepted with EPT/NPT."},
			{name: "cr4_writes_total", help: "Traced, intercepted guest CR4 writes."},
			{name: "cr8_writes_total", help: "Traced, intercepted guest CR8 (task priority) writes."},
		},
	},
	{
		name: "nested_vmexit_inject",
		events: []eventSpec{
			{name: "nested_vmexit_injected_total", help: "Nested exits reflected from L2 to the L1 hypervisor; a subset of nested exit handling."},
		},
	},
}

// snapshotSchema is the only module record format this exporter accepts.
const snapshotSchema = "schema 3"

type moduleSnapshot struct {
	capabilities map[string]bool
	counters     map[string]uint64
}

// readModule validates the whole snapshot before the collector publishes it.
// An attached probe must provide every counter; an unattached probe provides none.
func readModule(reader io.Reader) (*moduleSnapshot, error) {
	data, err := readBounded(reader, 65536)
	if err != nil {
		return nil, err
	}
	if len(data) == 0 || data[len(data)-1] != '\n' {
		return nil, fmt.Errorf("incomplete snapshot")
	}

	lines := strings.Split(strings.TrimSuffix(string(data), "\n"), "\n")
	if lines[0] != snapshotSchema {
		return nil, fmt.Errorf("unsupported snapshot header %q; this exporter reads %q", truncate(lines[0], 32), snapshotSchema)
	}
	if len(lines) < 3 || lines[len(lines)-1] != "complete 1" {
		return nil, fmt.Errorf("incomplete snapshot")
	}

	knownProbes := make(map[string]bool)
	knownEvents := make(map[string]bool)
	for _, probe := range probes {
		knownProbes[probe.name] = true
		for _, event := range probe.events {
			knownEvents[event.name] = true
		}
	}

	snapshot := &moduleSnapshot{
		capabilities: make(map[string]bool),
		counters:     make(map[string]uint64),
	}
	for _, line := range lines[1 : len(lines)-1] {
		fields := strings.Fields(line)
		if len(fields) != 3 {
			return nil, fmt.Errorf("invalid record %q", truncate(line, 64))
		}
		recordType, name := fields[0], fields[1]
		value, err := parseUintText([]byte(fields[2]))
		if err != nil {
			return nil, fmt.Errorf("invalid value for %q: %w", truncate(name, 64), err)
		}

		switch recordType {
		case "capability":
			if !knownProbes[name] || value > 1 {
				return nil, fmt.Errorf("unknown capability or value for %q", truncate(name, 64))
			}
			if _, exists := snapshot.capabilities[name]; exists {
				return nil, fmt.Errorf("duplicate capability %q", name)
			}
			snapshot.capabilities[name] = value == 1
		case "counter":
			if !knownEvents[name] {
				return nil, fmt.Errorf("unknown counter %q", truncate(name, 64))
			}
			if _, exists := snapshot.counters[name]; exists {
				return nil, fmt.Errorf("duplicate counter %q", name)
			}
			snapshot.counters[name] = value
		default:
			return nil, fmt.Errorf("unknown record type %q", truncate(recordType, 32))
		}
	}

	if err := snapshot.validateCapabilities(); err != nil {
		return nil, err
	}
	return snapshot, nil
}

func (snapshot *moduleSnapshot) validateCapabilities() error {
	activeProbes := 0
	for _, probe := range probes {
		attached, declared := snapshot.capabilities[probe.name]
		if !declared {
			return fmt.Errorf("missing capability %s", probe.name)
		}
		if attached {
			activeProbes++
		}
		for _, event := range probe.events {
			_, counterPresent := snapshot.counters[event.name]
			if counterPresent != attached {
				return fmt.Errorf("counter/capability mismatch for %s", event.name)
			}
		}
	}
	if activeProbes == 0 {
		return fmt.Errorf("no active probes")
	}
	// Counter totals are not checked against their components: CPU sums are
	// approximate snapshots, and events can occur between individual reads.
	return nil
}

type moduleCollector struct {
	path          string
	up            *prometheus.Desc
	pathAvailable *prometheus.Desc
	available     *prometheus.Desc
	events        map[string]*prometheus.Desc
	failures      *failureLog
}

func newModuleCollector(path string) *moduleCollector {
	collector := &moduleCollector{
		path: path,
		up: prometheus.NewDesc(
			"kvm_tel_telemetry_up", "Complete valid module snapshot read during this scrape.", nil, nil),
		pathAvailable: prometheus.NewDesc(
			"kvm_tel_telemetry_available", "Module snapshot path exists; 0 usually means the module is not loaded.", nil, nil),
		available: prometheus.NewDesc(
			"kvm_tel_probe_available", "Probe attached in the validated module snapshot.", []string{"probe"}, nil),
		events:   make(map[string]*prometheus.Desc),
		failures: &failureLog{source: "module snapshot " + path},
	}
	for _, probe := range probes {
		for _, event := range probe.events {
			collector.events[event.name] = prometheus.NewDesc("kvm_tel_"+event.name, event.help, nil, nil)
		}
	}
	return collector
}

func (collector *moduleCollector) Describe(descriptions chan<- *prometheus.Desc) {
	descriptions <- collector.up
	descriptions <- collector.pathAvailable
	descriptions <- collector.available
	for _, description := range collector.events {
		descriptions <- description
	}
}

func (collector *moduleCollector) Collect(metrics chan<- prometheus.Metric) {
	var snapshot *moduleSnapshot
	file, err := os.Open(collector.path)
	pathAvailable := !os.IsNotExist(err)
	if err == nil {
		// Parser failures return nil. A failed scrape must never reuse values
		// from an earlier successful scrape or publish a partial snapshot.
		snapshot, err = readModule(file)
		file.Close()
	}
	collector.failures.observe(err)

	metrics <- prometheus.MustNewConstMetric(collector.up, prometheus.GaugeValue, boolValue(snapshot != nil))
	metrics <- prometheus.MustNewConstMetric(collector.pathAvailable, prometheus.GaugeValue, boolValue(pathAvailable))
	for _, probe := range probes {
		available := snapshot != nil && snapshot.capabilities[probe.name]
		metrics <- prometheus.MustNewConstMetric(
			collector.available, prometheus.GaugeValue, boolValue(available), probe.name)
		if !available {
			continue
		}
		for _, event := range probe.events {
			metrics <- prometheus.MustNewConstMetric(
				collector.events[event.name], prometheus.CounterValue, float64(snapshot.counters[event.name]))
		}
	}
}
