"""Require exact source matches before generating a kernel patch."""

import importlib.util
from pathlib import Path
import tempfile
import unittest


SCRIPT = Path(__file__).with_name("generate-patch.py")
spec = importlib.util.spec_from_file_location("generate_patch", SCRIPT)
generate_patch = importlib.util.module_from_spec(spec)
spec.loader.exec_module(generate_patch)


class GeneratePatchTests(unittest.TestCase):
    def test_import_and_generation_do_not_write_a_patch(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            for name, (before, _) in generate_patch.CHANGES.items():
                target = root / name
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_text(before)
            patch = generate_patch.generate_patch(root)
            self.assertIn("+TRACE_EVENT(kvm_shadow_page_role_mismatch,", patch)
            self.assertIn("+EXPORT_TRACEPOINT_SYMBOL_GPL(kvm_shadow_page_role_mismatch);", patch)
            self.assertFalse((root / "patches/telemetry.patch").exists())

    def test_ambiguous_kernel_source_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            name, (before, _) = next(iter(generate_patch.CHANGES.items()))
            target = root / name
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(before + before)
            with self.assertRaisesRegex(ValueError, "expected one exact source match"):
                generate_patch.generate_patch(root)


if __name__ == "__main__":
    unittest.main()
