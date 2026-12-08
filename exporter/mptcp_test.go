package main

import (
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// Headers and values must stay aligned. In particular, a gauge such as
// MPCurrEstab must never be exported as one of the allowlisted event counters.
func TestMPTCPParser(t *testing.T) {
	valid := "TcpExt: A\n" +
		"TcpExt: 7\n" +
		"MPTcpExt: MPCapableSYNRX MPJoinAckHMacFailure MPCurrEstab\n" +
		"MPTcpExt: 42 3 2\n"
	values, err := parseMPTCP([]byte(valid))
	if err != nil || len(values) != 2 || values["MPCapableSYNRX"] != 42 {
		t.Fatalf("unexpected parsed counters: %v, error: %v", values, err)
	}

	cases := []struct {
		name  string
		input string
	}{
		{name: "absent section", input: ""},
		{name: "missing value row", input: "MPTcpExt: MPCapableSYNRX\n"},
		{name: "wrong row type", input: "MPTcpExt: MPCapableSYNRX\nTcpExt: 3\n"},
		{name: "negative counter", input: "MPTcpExt: MPCapableSYNRX\nMPTcpExt: -1\n"},
		{name: "duplicate field", input: "MPTcpExt: MPCapableSYNRX MPCapableSYNRX\nMPTcpExt: 1 2\n"},
		{name: "duplicate section", input: valid + valid},
	}
	for _, test := range cases {
		t.Run(test.name, func(t *testing.T) {
			if _, err := parseMPTCP([]byte(test.input)); err == nil {
				t.Fatal("accepted an invalid MPTCP section")
			}
		})
	}
}

// The collector must tolerate an unsupported kernel, expose only supported
// counters, and stop emitting old values when a subsequent scrape is malformed.
func TestMPTCPCollector(t *testing.T) {
	root := t.TempDir()
	registry := prometheus.NewPedanticRegistry()
	registry.MustRegister(newMPTCPCollector(root))
	if _, err := registry.Gather(); err != nil {
		t.Fatal(err)
	}

	writeFixture(t, filepath.Join(root, "sys/net/mptcp/enabled"), "1\n")
	netstatPath := filepath.Join(root, "net/netstat")
	writeFixture(t, netstatPath, "MPTcpExt: MPJoinRejected MPCurrEstab\nMPTcpExt: 2 4\n")
	families, err := registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	foundCounter := false
	for _, family := range families {
		if family.GetName() != "kvm_tel_mptcp_events_total" {
			continue
		}
		foundCounter = true
		if len(family.Metric) != 1 || family.Metric[0].Counter.GetValue() != 2 {
			t.Fatal("unexpected counter value or an extra non-counter field")
		}
	}
	if !foundCounter {
		t.Fatal("supported event counter is missing")
	}

	writeFixture(t, netstatPath, "MPTcpExt: MPJoinRejected\nMPTcpExt: NaN\n")
	families, err = registry.Gather()
	if err != nil {
		t.Fatal(err)
	}
	for _, family := range families {
		if family.GetName() == "kvm_tel_mptcp_events_total" {
			t.Fatal("stale or corrupt event survived a failed scrape")
		}
	}
}
