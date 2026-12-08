# Test evidence and open limits

Record test results here with the exact kernel, build mode, and whether the module
was loaded. A compile result is not a runtime result.
Build checks ran on a shared build host; runtime checks used a disposable VM.

## Recorded results

| Target | Build | Runtime |
| --- | --- | --- |
| AlmaLinux 10 `6.12.0-211.69.1.el10_2.x86_64` development files | Baseline compiled | Not loaded into that stock kernel |
| Debian 13 `6.12.113+deb13-amd64` | Baseline lacked an exported MMIO tracepoint; extended build compiled with matching vendor source | No Debian guest runtime test |
| Fedora `7.2.9-310.t2.fc44.x86_64` development files | Baseline compiled | Not loaded into the physical host |
| Patched generic `7.2.9`, AlmaLinux userspace VM | Extended build compiled | Benign guest, scrapes, and unload/reload exercised in a disposable VM |
| Fedora `7.3.4-310.t2.fc44` development tree | Extended build compiled with target declarations | Not loaded |

The disposable VM smoke workload generated expected MMIO reads, writes, PIO
writes, and halts. Concurrent reload and scrape exercises produced complete
snapshots or expected proc-open gaps, with no observed malformed snapshots or
kernel warnings. Host-wide counts included unrelated guest activity. Short
nested-VM timing runs disagreed and establish no dependable overhead estimate.

## Remaining validation

- Load and exercise the module on stock target kernels and AMD hosts.
- Test CPU hotplug, longer stress, DKMS lifecycle, Secure Boot signing, and
  systemd activation separately.
- Positively validate the optional shadow-page role probe before making claims
  about its sensitivity. Fixture tests alone do not validate hardware ECC output.

## Public preparation (2026-12-08)

Documentation and GitHub CI were simplified without changing the snapshot
contract or telemetry implementation. `make -C module test` passed (10 tests).
Both smoke C programs compiled with `-Werror`; shell syntax and Python compilation
checks passed. With Go 1.24.13 and the pinned modules, `go test -race ./...` and
`go vet ./...` passed. Run hosted CI before publication.

The allowlisted source archive contained licenses, current source and docs, with
no generated objects or private CI workflows. A gitleaks scan of the extracted
archive found no leaks.

After moving the patch and generator into `patches/` and `scripts/`, the module
configuration tests, exporter race tests, and `go vet` passed again. The source
archive contained both moved files and the renamed evidence document.

The then-planned GitHub module path was verified locally with `go list -m`; both Go
executables built using pinned modules from a local proxy. Module tests, exporter
race tests, and vet passed again. No GitHub repository or hosted CI run was used
for that local check.

The readability refactor split the eBPF command without changing its tables or
instruction sequence, moved lab record processing to Python behind the existing
shell entry point, and made patch generation importable. Ten module configuration
tests, six Python script tests, `go test -race ./...`, and `go vet ./...` passed.
Both C smoke programs compiled with `-Werror`; no module, BPF program, or guest
was loaded for this refactor. The source archive includes the new files.

GitHub preparation preflight repeated the ten module tests, six Python tests,
Go race tests, vet, formatting check, and both C smoke builds successfully. The
allowlisted source archive contains 63 entries. No hosted GitHub CI or new
kernel/BPF runtime test has run for this preparation pass.

For the final `github.com/rollingstocklabs/kvm_tel/exporter` module path,
`go list -m`, `go test -race ./...`, and `go vet ./...` passed locally. The ten
module and six Python script tests and both C smoke builds also passed. These
checks do not establish a hosted CI or new kernel/BPF runtime result.

GitHub Actions [run 48154909232](https://github.com/rollingstocklabs/kvm_tel/actions/runs/48154909232)
passed on the clean public import (`f11a046`): exporter tests, race detector,
vet, C smoke builds, Alma baseline module build, and Debian extended module
build. Hosted CI did not load the module, attach eBPF, or run a guest.
