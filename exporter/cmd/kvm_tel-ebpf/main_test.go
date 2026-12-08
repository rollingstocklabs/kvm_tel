package main

import (
	"bytes"
	"encoding/binary"
	"errors"
	"strings"
	"testing"

	"github.com/cilium/ebpf/asm"
	"github.com/prometheus/client_golang/prometheus"
)

func TestTraceOffsetsRequiresCompatibleUnambiguousFields(t *testing.T) {
	valid := "field:unsigned int exit_reason; offset:8; size:4; signed:0;\nfield:u32 isa; offset:24; size:4; signed:0;\n"
	for _, tc := range []struct {
		name, text string
		valid      bool
	}{
		{"valid kernel format", valid, true},
		{"missing ISA", strings.Split(valid, "\n")[0], false},
		{"duplicate reason", valid + strings.Split(valid, "\n")[0], false},
		{"wrong field size", strings.Replace(valid, "size:4", "size:8", 1), false},
		{"signed reason", strings.Replace(valid, "signed:0", "signed:1", 1), false},
		{"overlapping fields", strings.Replace(valid, "offset:24", "offset:8", 1), false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			a, b, err := traceOffsets(strings.NewReader(tc.text))
			if (err == nil) != tc.valid {
				t.Fatalf("offsets %d %d, err %v", a, b, err)
			}
			if tc.valid && (a != 8 || b != 24) {
				t.Fatalf("unexpected offsets %d %d", a, b)
			}
		})
	}
}

type fakeMap struct{ fail bool }

func (m fakeMap) Lookup(key, out interface{}) error {
	if m.fail {
		return errors.New("map unavailable")
	}
	*out.(*[]uint64) = []uint64{uint64(*key.(*uint32)), 1}
	return nil
}

// A failed map read must not emit a partial set of plausible zero counters.
func TestCollectorDoesNotPublishPartialCountersOnReadFailure(t *testing.T) {
	for _, fail := range []bool{false, true} {
		r := prometheus.NewRegistry()
		r.MustRegister(&exitCollector{counts: fakeMap{fail: fail}, count: prometheus.NewDesc("kvm_tel_ebpf_exits_total", "exits", []string{"category"}, nil), up: prometheus.NewDesc("kvm_tel_ebpf_up", "health", nil, nil)})
		families, err := r.Gather()
		if err != nil {
			t.Fatal(err)
		}
		for _, f := range families {
			if f.GetName() == "kvm_tel_ebpf_exits_total" && (fail || len(f.Metric) != len(categories)) {
				t.Fatalf("unexpected counters: %v", f)
			}
			if f.GetName() == "kvm_tel_ebpf_up" && f.Metric[0].Gauge.GetValue() != map[bool]float64{true: 0, false: 1}[fail] {
				t.Fatalf("unexpected health: %v", f)
			}
		}
	}
}

// Equivalent guest work must land in the same category on both vendors. The
// benign smoke guest's MMIO produced "memory" on AMD; on Intel the same MMIO
// arrives as EPT misconfiguration and previously fell into "other".
func TestExitCategoriesMatchAcrossVendors(t *testing.T) {
	for _, tc := range []struct {
		name        string
		isa, reason uint32
		want        string
	}{
		{"Intel EPT violation", isaVMX, 48, "memory"},
		{"Intel MMIO via EPT misconfiguration", isaVMX, 49, "memory"},
		{"AMD nested page fault", isaSVM, 0x400, "memory"},
		{"Intel MSR write", isaVMX, 32, "msr"},
		{"AMD MSR", isaSVM, 0x7c, "msr"},
		{"Intel failed VM entry flag", isaVMX, 0x80000021, "other"},
		{"unknown ISA", 3, 48, "other"},
		{"AMD code on Intel", isaVMX, 0x400, "other"},
	} {
		if got := classifyExit(tc.isa, tc.reason); got != tc.want {
			t.Errorf("%s: got %s, want %s", tc.name, got, tc.want)
		}
	}
	// Every table category must have a counter slot in the BPF map.
	known := map[string]bool{}
	for _, category := range categories {
		known[category] = true
	}
	for _, class := range append(append([]exitClass{}, vmxExitClasses...), svmExitClasses...) {
		if !known[class.category] {
			t.Errorf("category %s has no map slot", class.category)
		}
	}
}

// The generated program must assemble: every category label and jump target
// resolves, and every category has a counting stub. This catches table edits
// that would otherwise fail only when root loads the program on a real host.
func TestCategoryProgramAssembles(t *testing.T) {
	instructions := categoryInstructions(8, 24, 3)
	var buffer bytes.Buffer
	if err := instructions.Marshal(&buffer, binary.LittleEndian); err != nil {
		t.Fatalf("program does not assemble: %v", err)
	}
	symbols, err := instructions.SymbolOffsets()
	if err != nil {
		t.Fatal(err)
	}
	for _, label := range append([]string{"vmx", "svm", "count", "done"}, categories...) {
		if _, ok := symbols[label]; !ok {
			t.Errorf("missing label %s", label)
		}
	}
	if instructions[len(instructions)-1].OpCode != asm.Return().OpCode {
		t.Error("program does not end with return")
	}
}
