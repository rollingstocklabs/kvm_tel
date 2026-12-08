package main

import (
	"path/filepath"
	"testing"

	"github.com/prometheus/client_golang/prometheus"
)

// A backend can disappear or become unreadable between scrapes. Only a
// successfully parsed value can describe its current nesting setting.
func TestNestingScrapes(t *testing.T) {
	root := t.TempDir()
	reg := prometheus.NewPedanticRegistry()
	reg.MustRegister(newNestingCollector(root))
	for _, test := range []struct {
		input string
		want  float64 // -1 means the setting must be omitted.
	}{{"", -1}, {"Y", 1}, {"0", 0}, {"N", 0}, {"1", 1}, {"unknown", -1}} {
		if test.input != "" {
			writeFixture(t, filepath.Join(root, "module/kvm_amd/parameters/nested"), test.input+"\n")
		}
		families, err := reg.Gather()
		if err != nil {
			t.Fatal(err)
		}
		found := false
		for _, family := range families {
			for _, m := range family.Metric {
				amd := m.Label[0].GetValue() == "amd"
				var want float64
				switch family.GetName() {
				case "kvm_tel_nested_enabled":
					if !amd || test.want < 0 {
						t.Fatalf("unexpected setting for %q", test.input)
					}
					found, want = true, test.want
				case "kvm_tel_nested_source_success":
					want = boolValue(amd && test.want >= 0)
				case "kvm_tel_nested_source_available":
					want = boolValue(amd && test.input != "")
				}
				if m.Gauge.GetValue() != want {
					t.Fatalf("%s for %q: want %v", family.GetName(), test.input, want)
				}
			}
		}
		if found != (test.want >= 0) {
			t.Fatal("setting presence mismatch")
		}
	}
}
