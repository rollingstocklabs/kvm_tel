#!/usr/bin/env python3
"""Protect probe selection boundaries before compiling kernel code.

These fixtures describe exported symbols and trace declarations, not a complete
kernel tree. They verify fail-closed selection and source preservation; real
kernel builds still have to verify callback types and symbol compatibility.
"""
import importlib.util
from pathlib import Path
import tempfile
import unittest

SCRIPT_PATH = Path(__file__).resolve().parent.parent / "scripts/trace-declarations.py"
MODULE_SPEC = importlib.util.spec_from_file_location("configure", SCRIPT_PATH)
configure_module = importlib.util.module_from_spec(MODULE_SPEC)
MODULE_SPEC.loader.exec_module(configure_module)


class ProbeConfigurationTests(unittest.TestCase):
    def setUp(self):
        self.temporary_directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary_directory.cleanup)
        fixture_directory = Path(self.temporary_directory.name)
        self.symbol_table = fixture_directory / "Module.symvers"
        self.trace_header = fixture_directory / "trace.h"

    def write_exported_probes(self, *probe_names):
        """Model modpost's exported tracepoint records, without a kernel build."""
        records = []
        for name in probe_names:
            records.append(f"0x1234 __tracepoint_{name} kvm EXPORT_SYMBOL_GPL\n")
        self.symbol_table.write_text("".join(records))

    def test_baseline_records_selected_probe_and_source_hash(self):
        """A common-header probe needs no full source tree, but needs provenance."""
        self.write_exported_probes("kvm_mmio")

        header, manifest = configure_module.configure(self.symbol_table)

        self.assertIn("HAVE_KVM_MMIO", header)
        self.assertEqual(manifest["selected_probes"], ["kvm_mmio"])
        self.assertEqual(len(manifest["symvers_sha256"]), 64)
        self.assertIsNone(manifest["trace_header_sha256"])

    def test_extended_export_alone_does_not_invent_a_callback_signature(self):
        """A symbol name cannot tell us the function arguments required by KVM."""
        self.write_exported_probes("kvm_exit")

        with self.assertRaisesRegex(ValueError, "no usable exported probe"):
            configure_module.configure(self.symbol_table)

    def test_extended_probes_do_not_require_an_mmio_export(self):
        """Missing one optional export must not discard other usable probes."""
        self.write_exported_probes("kvm_exit", "kvm_msr")
        self.trace_header.write_text(
            "#define TRACE_EVENT_KVM_EXIT(name) \\\n"
            "TRACE_EVENT(name, TP_PROTO(struct kvm_vcpu *vcpu, u32 isa), "
            "TP_ARGS(vcpu, isa), ignored)\n"
            "TRACE_EVENT_KVM_EXIT(kvm_exit);\n"
            "TRACE_EVENT(kvm_msr, "
            "TP_PROTO(unsigned write, u32 ecx, u64 data, bool exception), "
            "TP_ARGS(write, ecx, data, exception), ignored)\n"
        )

        header, manifest = configure_module.configure(self.symbol_table, self.trace_header)

        self.assertNotIn("HAVE_KVM_MMIO", header)
        self.assertEqual(manifest["selected_probes"], ["kvm_exit", "kvm_msr"])
        self.assertIn("struct kvm_vcpu *vcpu, u32 isa", header)

    def test_target_signature_is_preserved_for_compiler_checks(self):
        """Do not rewrite an unfamiliar target signature to fit our callback."""
        self.write_exported_probes("kvm_page_fault")
        self.trace_header.write_text(
            "TRACE_EVENT(kvm_page_fault, TP_PROTO(u64 addr, u32 error), "
            "TP_ARGS(addr, error), ignored)"
        )

        header, _ = configure_module.configure(self.symbol_table, self.trace_header)

        self.assertIn("TP_PROTO(u64 addr, u32 error)", header)

    def test_malformed_selected_probe_stops_configuration(self):
        """An exported probe with unknown syntax must fail rather than be guessed."""
        self.write_exported_probes("kvm_exit")
        self.trace_header.write_text("TRACE_EVENT(kvm_exit, unsupported)")

        with self.assertRaisesRegex(ValueError, "unsupported or ambiguous"):
            configure_module.configure(self.symbol_table, self.trace_header)

    def test_duplicate_declarations_are_not_silently_chosen(self):
        """Ambiguous source may hide conditionals or ABI differences we cannot infer."""
        declaration = (
            "TRACE_EVENT(kvm_msr, TP_PROTO(u32 value), TP_ARGS(value), ignored)"
        )

        with self.assertRaisesRegex(ValueError, "ambiguous"):
            configure_module.declaration(declaration + declaration, "kvm_msr")

    def test_unexported_declarations_cannot_break_available_probes(self):
        """Syntax for a probe we cannot attach to is outside the selected build."""
        self.write_exported_probes("kvm_mmio")
        self.trace_header.write_text("TRACE_EVENT(kvm_exit, unsupported)")

        _, manifest = configure_module.configure(self.symbol_table, self.trace_header)

        self.assertEqual(manifest["selected_probes"], ["kvm_mmio"])

    def test_release_specific_prototype_becomes_one_line_callback_macro(self):
        """kvm_nested_vmexit_inject's exit_code is __u32 in 6.12 and __u64 in 7.3.

        Count-only callbacks are declared from the target's own prototype, so the
        macro must carry that exact text on a single preprocessor line.
        """
        self.write_exported_probes("kvm_nested_vmexit_inject")
        self.trace_header.write_text(
            "TRACE_EVENT(kvm_nested_vmexit_inject,\n"
            "\t    TP_PROTO(__u32 exit_code,\n"
            "\t\t     __u64 exit_info1, __u64 exit_info2,\n"
            "\t\t     __u32 exit_int_info, __u32 exit_int_info_err, __u32 isa),\n"
            "\t    TP_ARGS(exit_code, exit_info1, exit_info2,\n"
            "\t\t    exit_int_info, exit_int_info_err, isa),\n"
            "\tignored)\n"
        )

        header, manifest = configure_module.configure(self.symbol_table, self.trace_header)

        self.assertEqual(manifest["selected_probes"], ["kvm_nested_vmexit_inject"])
        self.assertIn(
            "#define KVM_TEL_PROTO_KVM_NESTED_VMEXIT_INJECT __u32 exit_code, "
            "__u64 exit_info1, __u64 exit_info2, __u32 exit_int_info, "
            "__u32 exit_int_info_err, __u32 isa\n",
            header,
        )

    def test_similarly_named_events_are_not_confused(self):
        """kvm_cr must not match kvm_cr_something; a wrong match changes the ABI."""
        self.write_exported_probes("kvm_cr")
        self.trace_header.write_text(
            "TRACE_EVENT(kvm_cr_other, TP_PROTO(int unrelated), TP_ARGS(unrelated), x)\n"
            "TRACE_EVENT(kvm_cr, TP_PROTO(unsigned int rw, unsigned int cr, "
            "unsigned long val), TP_ARGS(rw, cr, val), x)\n"
        )

        header, _ = configure_module.configure(self.symbol_table, self.trace_header)

        self.assertIn(
            "#define KVM_TEL_PROTO_KVM_CR unsigned int rw, unsigned int cr, unsigned long val",
            header,
        )
        self.assertNotIn("unrelated", header)

    def test_research_mode_requires_its_explicit_kernel_export(self):
        """An opt-in research build must not quietly omit its requested probe."""
        self.write_exported_probes("kvm_mmio")

        with self.assertRaisesRegex(ValueError, "patched kernel export"):
            configure_module.configure(self.symbol_table, role_mismatch=True)


if __name__ == "__main__":
    unittest.main()
