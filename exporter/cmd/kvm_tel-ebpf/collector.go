package main

import "github.com/prometheus/client_golang/prometheus"

type counterMap interface {
	Lookup(key, valueOut interface{}) error
}

type exitCollector struct {
	counts counterMap
	count  *prometheus.Desc
	up     *prometheus.Desc
}

func newExitCollector(counts counterMap) *exitCollector {
	return &exitCollector{
		counts: counts,
		count: prometheus.NewDesc(
			"kvm_tel_ebpf_exits_total",
			"Hardware KVM exit trace events by bounded category since this collector started.",
			[]string{"category"}, nil,
		),
		up: prometheus.NewDesc(
			"kvm_tel_ebpf_up",
			"Whether all BPF map values were read successfully.",
			nil, nil,
		),
	}
}

func (c *exitCollector) Describe(ch chan<- *prometheus.Desc) {
	ch <- c.count
	ch <- c.up
}

func (c *exitCollector) Collect(ch chan<- prometheus.Metric) {
	values := make([]uint64, len(categories))
	good := true
	for i := range categories {
		var perCPU []uint64
		key := uint32(i)
		if err := c.counts.Lookup(&key, &perCPU); err != nil {
			good = false
			break
		}
		for _, n := range perCPU {
			values[i] += n
		}
	}
	if !good {
		ch <- prometheus.MustNewConstMetric(c.up, prometheus.GaugeValue, 0)
		return
	}
	ch <- prometheus.MustNewConstMetric(c.up, prometheus.GaugeValue, 1)
	for i, value := range values {
		ch <- prometheus.MustNewConstMetric(c.count, prometheus.CounterValue, float64(value), categories[i])
	}
}
