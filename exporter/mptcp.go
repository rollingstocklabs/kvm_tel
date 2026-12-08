package main

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"github.com/prometheus/client_golang/prometheus"
)

// All values in this allowlist are cumulative, not MPCurrEstab (a gauge).
var mptcpStats = []string{
	"MPCapableSYNRX", "MPCapableACKRX", "MPJoinSynRx", "MPJoinAckRx",
	"MPJoinNoTokenFound", "MPJoinSynAckHMacFailure", "MPJoinAckHMacFailure",
	"MPJoinRejected", "MPRstRx", "MPRstTx",
}
var errNoMPTCP = errors.New("MPTcpExt statistics unavailable")

// parseMPTCP pairs a named header row with its value row, then selects only
// known cumulative fields. TCP and other protocol sections are ignored.
func parseMPTCP(data []byte) (map[string]uint64, error) {
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	var out map[string]uint64
	for i := 0; i < len(lines); i++ {
		header := strings.Fields(lines[i])
		if len(header) == 0 || header[0] != "MPTcpExt:" {
			continue
		}
		if out != nil || i+1 >= len(lines) {
			return nil, fmt.Errorf("duplicate or incomplete MPTcpExt section")
		}
		i++
		values := strings.Fields(lines[i])
		if len(header) < 2 || len(header) != len(values) || values[0] != "MPTcpExt:" {
			return nil, fmt.Errorf("MPTcpExt field mismatch")
		}
		all := map[string]uint64{}
		for j, name := range header[1:] {
			if _, exists := all[name]; exists {
				return nil, fmt.Errorf("duplicate MPTcpExt field")
			}
			n, err := parseUintText([]byte(values[j+1]))
			if err != nil {
				return nil, err
			}
			all[name] = n
		}
		out = map[string]uint64{}
		for _, name := range mptcpStats {
			if n, exists := all[name]; exists {
				out[name] = n
			}
		}
	}
	if len(out) == 0 {
		return nil, errNoMPTCP
	}
	return out, nil
}

type mptcpCollector struct {
	root                              string
	enabled, stat, available, success *prometheus.Desc
}

func newMPTCPCollector(procRoot string) *mptcpCollector {
	return &mptcpCollector{
		root:      procRoot,
		enabled:   prometheus.NewDesc("kvm_tel_mptcp_enabled", "MPTCP socket creation enabled in the observed network namespace; not listener or vulnerability status.", nil, nil),
		stat:      prometheus.NewDesc("kvm_tel_mptcp_events_total", "Allowlisted namespace-local MPTCP events; not an exploit signature.", []string{"event"}, nil),
		available: prometheus.NewDesc("kvm_tel_mptcp_source_available", "MPTCP source exists in the observed network namespace.", []string{"source"}, nil),
		success:   prometheus.NewDesc("kvm_tel_mptcp_source_success", "MPTCP source was successfully parsed this scrape.", []string{"source"}, nil),
	}
}

func (c *mptcpCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.enabled
	ch <- c.stat
	ch <- c.available
	ch <- c.success
}

func (c *mptcpCollector) health(ch chan<- prometheus.Metric, source string, available, success bool) {
	ch <- prometheus.MustNewConstMetric(c.available, prometheus.GaugeValue, boolValue(available), source)
	ch <- prometheus.MustNewConstMetric(c.success, prometheus.GaugeValue, boolValue(success), source)
}

func (c *mptcpCollector) Collect(metrics chan<- prometheus.Metric) {
	c.collectEnabled(metrics)
	c.collectEvents(metrics)
}

func (c *mptcpCollector) collectEnabled(metrics chan<- prometheus.Metric) {
	path := filepath.Join(c.root, "sys/net/mptcp/enabled")
	data, err := readBoundedFile(path, 64)
	available := !os.IsNotExist(err)
	success := false
	if err == nil {
		value, parseError := parseUintText(data)
		if parseError == nil && value <= 1 {
			success = true
			metrics <- prometheus.MustNewConstMetric(c.enabled, prometheus.GaugeValue, float64(value))
		}
	}
	c.health(metrics, "sysctl", available, success)
}

func (c *mptcpCollector) collectEvents(metrics chan<- prometheus.Metric) {
	path := filepath.Join(c.root, "net/netstat")
	data, err := readBoundedFile(path, 1<<20)
	available := !os.IsNotExist(err)
	success := false
	if err == nil {
		values, parseError := parseMPTCP(data)
		if errors.Is(parseError, errNoMPTCP) {
			// /proc/net/netstat can exist without any MPTCP interface.
			available = false
		}
		if parseError == nil {
			success = true
			for name, value := range values {
				metrics <- prometheus.MustNewConstMetric(c.stat, prometheus.CounterValue, float64(value), name)
			}
		}
	}
	c.health(metrics, "netstat", available, success)
}
