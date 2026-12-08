package main

import "github.com/cilium/ebpf/asm"

var categories = []string{"other", "interrupt", "io", "halt", "memory", "cpuid", "msr"}

// KVM ISA values from arch/x86/kvm/trace.h.
const (
	isaVMX = 1
	isaSVM = 2
)

// exitClass maps one architectural exit code to a bounded category.
type exitClass struct {
	code     int32
	category string
}

// The "memory" category is second-level address translation on both vendors.
// Intel reports emulated MMIO mostly as EPT misconfiguration (49), not EPT
// violation (48); AMD reports both as nested page faults (0x400). Without 49,
// identical MMIO workloads appeared as "memory" on AMD but "other" on Intel.
var vmxExitClasses = []exitClass{
	{1, "interrupt"}, // EXIT_REASON_EXTERNAL_INTERRUPT
	{30, "io"},       // EXIT_REASON_IO_INSTRUCTION
	{12, "halt"},     // EXIT_REASON_HLT
	{48, "memory"},   // EXIT_REASON_EPT_VIOLATION
	{49, "memory"},   // EXIT_REASON_EPT_MISCONFIG
	{10, "cpuid"},    // EXIT_REASON_CPUID
	{31, "msr"},      // EXIT_REASON_MSR_READ
	{32, "msr"},      // EXIT_REASON_MSR_WRITE
}

var svmExitClasses = []exitClass{
	{0x060, "interrupt"}, // SVM_EXIT_INTR
	{0x07b, "io"},        // SVM_EXIT_IOIO
	{0x078, "halt"},      // SVM_EXIT_HLT
	{0x400, "memory"},    // SVM_EXIT_NPF
	{0x072, "cpuid"},     // SVM_EXIT_CPUID
	{0x07c, "msr"},       // SVM_EXIT_MSR
}

// classifyExit is the reference for the generated BPF program. VMX reasons
// with flag bits set (failed entry, bus lock, enclave) do not equal a basic
// code and therefore count as "other", as do unknown ISAs and codes.
func classifyExit(isa, reason uint32) string {
	var classes []exitClass
	switch isa {
	case isaVMX:
		classes = vmxExitClasses
	case isaSVM:
		classes = svmExitClasses
	default:
		return "other"
	}
	for _, class := range classes {
		if uint32(class.code) == reason {
			return class.category
		}
	}
	return "other"
}

// categoryInstructions compiles the same tables into BPF. Unknown codes and
// unknown ISAs go to other; no guest address, process identity or raw code is saved.
func categoryInstructions(reasonOffset, isaOffset int16, countsFD int) asm.Instructions {
	instructions := asm.Instructions{
		asm.LoadMem(asm.R2, asm.R1, reasonOffset, asm.Word),
		asm.LoadMem(asm.R3, asm.R1, isaOffset, asm.Word),
		asm.JEq.Imm(asm.R3, isaVMX, "vmx"),
		asm.JEq.Imm(asm.R3, isaSVM, "svm"),
		asm.Ja.Label("other"),
	}
	for _, table := range []struct {
		symbol  string
		classes []exitClass
	}{
		{symbol: "vmx", classes: vmxExitClasses},
		{symbol: "svm", classes: svmExitClasses},
	} {
		for index, class := range table.classes {
			jump := asm.JEq.Imm(asm.R2, class.code, class.category)
			if index == 0 {
				jump = jump.WithSymbol(table.symbol)
			}
			instructions = append(instructions, jump)
		}
		instructions = append(instructions, asm.Ja.Label("other"))
	}
	for index, category := range categories {
		instructions = append(instructions,
			asm.Mov.Imm(asm.R2, int32(index)).WithSymbol(category),
			asm.Ja.Label("count"),
		)
	}
	// Store the bounded category index as the stack key for the per-CPU map.
	instructions = append(instructions,
		asm.StoreMem(asm.R10, -4, asm.R2, asm.Word).WithSymbol("count"),
		// Look up the counter and skip the increment if the entry is absent.
		asm.LoadMapPtr(asm.R1, countsFD),
		asm.Mov.Reg(asm.R2, asm.R10),
		asm.Add.Imm(asm.R2, -4),
		asm.FnMapLookupElem.Call(),
		asm.JEq.Imm(asm.R0, 0, "done"),
		// Increment only the selected CPU's value.
		asm.LoadMem(asm.R1, asm.R0, 0, asm.DWord),
		asm.Add.Imm(asm.R1, 1),
		asm.StoreMem(asm.R0, 0, asm.R1, asm.DWord),
		asm.Mov.Imm(asm.R0, 0).WithSymbol("done"),
		asm.Return(),
	)
	return instructions
}
