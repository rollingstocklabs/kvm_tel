package main

import (
	"os"
	"path/filepath"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

type nestingCollector struct {
	root                        string
	enabled, available, success *prometheus.Desc
}

func newNestingCollector(root string) *nestingCollector {
	labels := []string{"backend"}
	return &nestingCollector{
		root:      root,
		enabled:   prometheus.NewDesc("kvm_tel_nested_enabled", "Live KVM backend nested virtualization setting.", labels, nil),
		available: prometheus.NewDesc("kvm_tel_nested_source_available", "Whether the parameter path was openable or reported an error other than absence.", labels, nil),
		success:   prometheus.NewDesc("kvm_tel_nested_source_success", "Whether the backend parameter was read and parsed this scrape.", labels, nil),
	}
}

func (c *nestingCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.enabled
	ch <- c.available
	ch <- c.success
}

func (c *nestingCollector) Collect(ch chan<- prometheus.Metric) {
	for _, backend := range []string{"amd", "intel"} {
		data, err := readBoundedFile(filepath.Join(c.root, "module", "kvm_"+backend, "parameters", "nested"), 64)
		success := false
		if err == nil {
			var enabled bool
			switch strings.TrimSpace(string(data)) {
			case "1", "Y":
				enabled, success = true, true
			case "0", "N":
				success = true
			}
			if success {
				ch <- prometheus.MustNewConstMetric(c.enabled, prometheus.GaugeValue, boolValue(enabled), backend)
			}
		}
		ch <- prometheus.MustNewConstMetric(c.available, prometheus.GaugeValue, boolValue(!os.IsNotExist(err)), backend)
		ch <- prometheus.MustNewConstMetric(c.success, prometheus.GaugeValue, boolValue(success), backend)
	}
}
