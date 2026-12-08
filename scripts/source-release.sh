#!/bin/sh
# Explicit allowlist: never package local VM disks, cloud-init data or kernel trees.
set -eu
cd "$(dirname "$0")/.."
exec tar -czf "${1:-/tmp/kvm_tel-0.4.0.tar.gz}" \
 README.md LICENSE LICENSES AGENTS.md docs dkms.conf tests deploy .github .gitignore \
 module/Makefile module/kvm_tel.c module/test_configure.py scripts/trace-declarations.py \
 scripts/source-release.sh exporter/*.go exporter/cmd/kvm_tel-ebpf/*.go \
 exporter/go.mod exporter/go.sum patches/telemetry.patch scripts/generate-patch.py \
 scripts/lab-run.sh scripts/lab-run.py scripts/test_lab_run.py scripts/test_generate_patch.py
