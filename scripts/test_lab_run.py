"""Protect lab records when a source fails or a counter resets."""

import importlib.util
import os
from pathlib import Path
import signal
import sys
import tempfile
import unittest
from unittest import mock


SCRIPT = Path(__file__).with_name("lab-run.py")
spec = importlib.util.spec_from_file_location("lab_run", SCRIPT)
lab_run = importlib.util.module_from_spec(spec)
spec.loader.exec_module(lab_run)


class CounterDeltaTests(unittest.TestCase):
    def test_only_counter_series_get_deltas(self):
        before = """# TYPE events_total counter
# TYPE live_pages gauge
events_total{kind="steady"} 1.5e3
events_total{kind="reset"} 9
live_pages 20
"""
        after = """# TYPE events_total counter
# TYPE live_pages gauge
events_total{kind="steady"} 1.505e3
events_total{kind="reset"} 2
events_total{kind="new"} 1
live_pages 3
"""
        self.assertEqual(lab_run.counter_deltas(before, after), [
            'events_total{kind="steady"} 5',
            'events_total{kind="reset"} reset',
            'events_total{kind="new"} new',
        ])

    def test_failed_exporter_preserves_workload_status_and_coverage(self):
        with tempfile.TemporaryDirectory() as directory:
            output = Path(directory) / "run"
            missing_exporter = str(Path(directory) / "missing-exporter")
            with mock.patch.dict(os.environ, {"KVM_TEL_EXPORTER": missing_exporter}, clear=False), \
                    mock.patch.object(lab_run, "capture_kernel_log"):
                status = lab_run.main([
                    "-o", str(output), "--", sys.executable, "-c",
                    "import sys; print('ran'); sys.exit(7)",
                ])
            metadata = (output / "run.env").read_text()
            self.assertEqual(status, 7)
            self.assertIn("exit_status=7\n", metadata)
            self.assertIn("before_snapshot=failed\n", metadata)
            self.assertIn("after_snapshot=failed\n", metadata)
            self.assertIn("ran\n", (output / "command.out").read_text())
            self.assertFalse((output / "counter-deltas.txt").exists())

    def test_signal_termination_uses_shell_exit_status(self):
        with tempfile.TemporaryDirectory() as directory:
            status = lab_run.run_workload(Path(directory), [
                sys.executable, "-c",
                "import os, signal; os.kill(os.getpid(), signal.SIGTERM)",
            ])
            self.assertEqual(status, 128 + signal.SIGTERM)

    def test_snapshots_preserve_unavailable_source_and_report_reset(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            marker = root / "workload-complete"
            exporter = root / "fake-exporter"
            exporter.write_text(
                "#!/usr/bin/env python3\n"
                "import os\n"
                "from pathlib import Path\n"
                "value = 2 if Path(os.environ['KVM_TEL_TEST_MARKER']).exists() else 9\n"
                "print('# TYPE events_total counter')\n"
                "print(f'events_total {value}')\n"
                "print('# TYPE kvm_tel_host_source_available gauge')\n"
                "print('kvm_tel_host_source_available{source=\"edac\"} 0')\n"
            )
            exporter.chmod(0o755)
            output = root / "run"
            environment = {
                "KVM_TEL_EXPORTER": str(exporter),
                "KVM_TEL_TEST_MARKER": str(marker),
            }
            with mock.patch.dict(os.environ, environment, clear=False), \
                    mock.patch.object(lab_run, "capture_kernel_log"):
                status = lab_run.main([
                    "-o", str(output), "--", sys.executable, "-c",
                    f"from pathlib import Path; Path({str(marker)!r}).touch()",
                ])
            self.assertEqual(status, 0)
            self.assertIn('kvm_tel_host_source_available{source="edac"} 0',
                          (output / "before.prom").read_text())
            self.assertIn('kvm_tel_host_source_available{source="edac"} 0',
                          (output / "after.prom").read_text())
            self.assertEqual((output / "counter-deltas.txt").read_text(),
                             "events_total reset\n")


if __name__ == "__main__":
    unittest.main()
