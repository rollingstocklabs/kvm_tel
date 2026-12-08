package main

import (
	"fmt"
	"math"
	"os"
	"path/filepath"
	"regexp"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// These are host observations, not guest attribution or Rowhammer detection.
// No reads of guest memory, pagemap, firmware registers, or raw trace streams.
type memoryMetric struct {
	file string
	desc *prometheus.Desc
	kind prometheus.ValueType
}

type memoryCollector struct {
	procRoot, sysRoot                           string
	ksm                                         []memoryMetric
	corrected, uncorrected, resetAge, corrupted *prometheus.Desc
	available, success                          *prometheus.Desc
}

func newMemoryCollector(procRoot, sysRoot string) prometheus.Collector {
	collector := &memoryCollector{
		procRoot:    procRoot,
		sysRoot:     sysRoot,
		corrected:   prometheus.NewDesc("kvm_tel_host_edac_corrected_errors_total", "Correctable errors reported by EDAC; resets on controller counter reset or driver reload. Not an attack signature.", []string{"controller"}, nil),
		uncorrected: prometheus.NewDesc("kvm_tel_host_edac_uncorrected_errors_total", "Uncorrectable errors reported by EDAC; resets on controller counter reset or driver reload. Fatal errors may prevent a final scrape.", []string{"controller"}, nil),
		resetAge:    prometheus.NewDesc("kvm_tel_host_edac_seconds_since_reset", "Seconds since this EDAC controller's counters were reset.", []string{"controller"}, nil),
		corrupted:   prometheus.NewDesc("kvm_tel_host_hardware_corrupted_bytes", "Memory the host kernel currently identifies as hardware corrupted; not an event count or cause attribution.", nil, nil),
		available:   prometheus.NewDesc("kvm_tel_host_source_available", "Host source interface is present; zero means unsupported or absent, not zero activity.", []string{"source"}, nil),
		success:     prometheus.NewDesc("kvm_tel_host_source_success", "At least one supported value read and no existing supported-file read or parse failures in this scrape.", []string{"source"}, nil),
	}
	for _, metric := range []struct {
		file, name, help string
		kind             prometheus.ValueType
	}{
		{
			file: "run",
			name: "run",
			help: "KSM mode: 0 stopped, 1 merging, 2 unmerging. Stopped does not mean existing shared pages were removed.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "pages_shared",
			name: "pages_shared",
			help: "Shared pages used by host KSM; page count, not bytes.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "pages_sharing",
			name: "pages_sharing",
			help: "Additional mappings sharing host KSM pages; excludes separate zero-page accounting.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "pages_unshared",
			name: "pages_unshared",
			help: "Unique pages repeatedly checked by host KSM.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "pages_volatile",
			name: "pages_volatile",
			help: "Host KSM pages changing too frequently to retain in a tree.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "full_scans",
			name: "full_scans_total",
			help: "Completed KSM scans across mergeable areas; resets when kernel KSM accounting resets.",
			kind: prometheus.CounterValue,
		},
		{
			file: "merge_across_nodes",
			name: "merge_across_nodes",
			help: "Whether KSM is configured to merge identical pages across NUMA nodes.",
			kind: prometheus.GaugeValue,
		},
		{
			file: "use_zero_pages",
			name: "use_zero_pages",
			help: "Whether KSM is configured to use kernel zero pages for zero-filled mergeable pages.",
			kind: prometheus.GaugeValue,
		},
	} {
		collector.ksm = append(collector.ksm, memoryMetric{
			file: metric.file,
			desc: prometheus.NewDesc("kvm_tel_host_ksm_"+metric.name, metric.help, nil, nil),
			kind: metric.kind,
		})
	}
	return collector
}

func (collector *memoryCollector) Describe(ch chan<- *prometheus.Desc) {
	for _, metric := range collector.ksm {
		ch <- metric.desc
	}
	for _, description := range []*prometheus.Desc{collector.corrected, collector.uncorrected, collector.resetAge, collector.corrupted, collector.available, collector.success} {
		ch <- description
	}
}

func (collector *memoryCollector) health(ch chan<- prometheus.Metric, source string, available, success bool) {
	ch <- prometheus.MustNewConstMetric(collector.available, prometheus.GaugeValue, boolValue(available), source)
	ch <- prometheus.MustNewConstMetric(collector.success, prometheus.GaugeValue, boolValue(success), source)
}

func (collector *memoryCollector) Collect(ch chan<- prometheus.Metric) {
	collector.collectKSM(ch)
	collector.collectEDAC(ch)
	collector.collectCorrupted(ch)
}

func memoryReadUint(path string) (uint64, error) {
	data, err := readBoundedFile(path, 256)
	if err != nil {
		return 0, err
	}
	return parseUintText(data)
}

func (collector *memoryCollector) collectKSM(ch chan<- prometheus.Metric) {
	directory := filepath.Join(collector.sysRoot, "kernel/mm/ksm")
	info, err := os.Stat(directory)
	if err != nil || !info.IsDir() {
		collector.health(ch, "ksm", !os.IsNotExist(err), false)
		return
	}
	successfulReads := 0
	readFailed := false
	for _, metric := range collector.ksm {
		value, err := memoryReadUint(filepath.Join(directory, metric.file))
		if os.IsNotExist(err) {
			continue
		}
		if err != nil {
			readFailed = true
			continue
		}
		if (metric.file == "run" && value > 2) || ((metric.file == "merge_across_nodes" || metric.file == "use_zero_pages") && value > 1) {
			readFailed = true
			continue
		}
		successfulReads++
		ch <- prometheus.MustNewConstMetric(metric.desc, metric.kind, float64(value))
	}
	collector.health(ch, "ksm", true, successfulReads > 0 && !readFailed)
}

var memoryControllerName = regexp.MustCompile(`^mc[0-9]+$`)

func (collector *memoryCollector) collectEDAC(ch chan<- prometheus.Metric) {
	directory := filepath.Join(collector.sysRoot, "devices/system/edac/mc")
	entries, err := os.ReadDir(directory)
	if err != nil {
		collector.health(ch, "edac", !os.IsNotExist(err), false)
		return
	}
	successfulReads := 0
	controllers := 0
	readFailed := false
	for _, entry := range entries {
		if !memoryControllerName.MatchString(entry.Name()) {
			continue
		}
		path := filepath.Join(directory, entry.Name())
		// Real sysfs devices may be represented by symlinks; require a directory target.
		info, err := os.Stat(path)
		if err != nil {
			readFailed = true
			continue
		}
		if !info.IsDir() {
			continue
		}
		controllers++
		for _, metric := range []memoryMetric{
			{file: "ce_count", desc: collector.corrected, kind: prometheus.CounterValue},
			{file: "ue_count", desc: collector.uncorrected, kind: prometheus.CounterValue},
			{file: "seconds_since_reset", desc: collector.resetAge, kind: prometheus.GaugeValue},
		} {
			value, err := memoryReadUint(filepath.Join(path, metric.file))
			if os.IsNotExist(err) {
				if metric.file != "seconds_since_reset" {
					readFailed = true
				}
				continue
			}
			if err != nil {
				readFailed = true
				continue
			}
			successfulReads++
			ch <- prometheus.MustNewConstMetric(metric.desc, metric.kind, float64(value), entry.Name())
		}
	}
	collector.health(ch, "edac", controllers > 0 || readFailed, successfulReads > 0 && !readFailed)
}

// memoryCorruptedBytes returns presence separately from value: a kernel without
// the field has unknown coverage, not a verified zero bytes of corruption.
func memoryCorruptedBytes(data []byte) (uint64, bool, error) {
	found := false
	var bytes uint64
	for _, line := range strings.Split(string(data), "\n") {
		fields := strings.Fields(line)
		if len(fields) == 0 || fields[0] != "HardwareCorrupted:" {
			continue
		}
		if found {
			return 0, true, fmt.Errorf("duplicate HardwareCorrupted field")
		}
		found = true
		if len(fields) != 3 || fields[2] != "kB" {
			return 0, true, fmt.Errorf("invalid HardwareCorrupted field")
		}
		value, err := parseUintText([]byte(fields[1]))
		if err != nil {
			return 0, true, err
		}
		if value > math.MaxUint64/1024 {
			return 0, true, fmt.Errorf("HardwareCorrupted overflow")
		}
		bytes = value * 1024
	}
	return bytes, found, nil
}

func (collector *memoryCollector) collectCorrupted(ch chan<- prometheus.Metric) {
	data, err := readBoundedFile(filepath.Join(collector.procRoot, "meminfo"), 65536)
	if err != nil {
		collector.health(ch, "memory", !os.IsNotExist(err), false)
		return
	}
	value, found, err := memoryCorruptedBytes(data)
	if err == nil && found {
		ch <- prometheus.MustNewConstMetric(collector.corrupted, prometheus.GaugeValue, float64(value))
	}
	collector.health(ch, "memory", found, found && err == nil)
}
