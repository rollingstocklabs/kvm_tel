# What the tests protect

The main goal is trustworthy telemetry: an operator should be able to distinguish
zero activity from missing coverage, failed reads and invalid data. The tests also
protect the host kernel and keep builds honest about compatibility.

## Behavioral goals

| Goal | Why it matters | How we check it |
| --- | --- | --- |
| Publish only complete module snapshots | Partial data can hide failed probes or manufacture apparent zeros | Parser cases for missing counters/capabilities, duplicates, unknown records, truncation and schema mismatch |
| Keep unsupported probes absent | No available signal is different from a supported signal at zero | Collector tests check capability state and omitted event series |
| Never retain stale samples after a failure | An old value must not look like a successful current scrape | Gather valid data, replace it with invalid data, then gather again |
| Reject malformed or oversized values | Kernel-shaped input still needs strict parsing | Bounded input, negative/NaN/overflow cases and fuzzing |
| Preserve useful partial file results | One bad sysfs attribute should not hide good unrelated values | Memory/debugfs tests retain valid values while lowering success |
| Keep units and metric types correct | Rates on gauges and kB/byte confusion produce misleading dashboards | HardwareCorrupted conversion and counter/gauge assertions |
| Treat unavailable hardware honestly | VMs often expose no physical ECC controller | Empty/absent EDAC fixtures must not emit fake error counters |
| Match MPTCP headers to their values | Shifted columns silently corrupt every statistic | Paired-row, duplicate-field, invalid-number and missing-section cases |
| Reject unsupported probe declarations | Compiling a guessed callback can crash a host | Python source-selection tests; C type checks and modpost in real builds |
| Declare release-varying callbacks from the target | `kvm_nested_vmexit_inject` changed `__u32` to `__u64` between 6.12 and 7.3 | Generator test with a multi-line 6.12 prototype; similarly named events are not confused |
| Explain a zero health gauge | Operators cannot fix what they cannot diagnose | Absent vs present availability; schema-mismatch error names both schemas; failure logging only on change |
| Attribute activity to one VM in a lab | Host-wide counts mix every guest | Per-VM directory selection, ordering, cap and per-VM-only health fixtures |
| Classify equivalent exits alike on both vendors | MMIO was `memory` on AMD but `other` on Intel | Cross-vendor table test and an assembly check of the generated BPF program |
| Bracket short lab runs exactly | A run can finish between scrapes | Snapshot output contains health gauges and counters, without runtime noise |
| Survive unloading while in use | Callbacks must not execute after module teardown | Disposable-VM workload/read/scrape/reload exercises |
| Count understandable guest activity | A counter increasing alone does not prove its meaning | A tiny guest issues known MMIO reads/writes, PIO writes and halts |

Tests explain the scenario they protect. Prefer descriptive fixtures and explicit
expected outcomes to tests that repeat implementation steps. A regression should
say which operator-visible behavior changed.

## Fast checks

From the repository root:

```sh
make -C module test
python3 -m unittest discover -s scripts -p 'test_*.py'
(cd exporter && go test -race ./...)
(cd exporter && go vet ./...)
```

Run parser fuzzing when changing the snapshot parser:

```sh
cd exporter
go test -run='^$' -fuzz=FuzzModuleParser -fuzztime=10s -parallel=4
```

Go fixtures use temporary proc/sysfs-shaped directories. They do not require root,
load modules, change KSM, create TCP listeners or inject memory errors. The Python
configuration tests use small symbol tables and trace declarations; they do not
substitute for an actual target-kernel compile.

## Kernel builds

Follow [build.md](build.md) for baseline and extended builds. A successful build
checks declarations, exported symbols and compiler compatibility. It does not
prove the module will load into a differently configured kernel or satisfy Secure
Boot. Record the target release, configuration, package/source versions and build
manifest with each result.

CI defines exporter tests, Python configuration tests, an Alma baseline build and
a Debian extended build. It does not load modules on hosted runners. CI definitions
are not evidence of a remote CI run until that run has actually completed.

## Benign guest smoke test

Use a disposable VM with nested KVM and the matching module loaded. The harness
creates a tiny real-mode guest; it does not run an exploit.

```sh
cc -O2 -Wall -Wextra -Werror tests/kvm-smoke.c -o /tmp/kvm_tel-smoke
cat /proc/kvm_tel
sudo /tmp/kvm_tel-smoke 1000
cat /proc/kvm_tel
```

Expected harness output:

```text
runs=1000 mmio_writes=1000 mmio_reads=1000 pio=1000 hlt=1000
```

Each iteration writes MMIO, reads MMIO, writes a PIO port, then halts. The harness
checks the observed exit kinds, addresses and totals. Runtime checks remain active
in builds using `-DNDEBUG`; they do not rely on assertions with side effects.

With MMIO collection attached, expect at least 1,000 writes, 1,000 read requests
and 1,000 read completions in the module deltas. The MMIO total counts trace events,
so it is at least 3,000 rather than 2,000. Other VMs can add events. If MMIO is
unavailable, the harness can still pass but it has not validated MMIO telemetry.

An optional variant reads the guest EFER MSR and writes back the unchanged
value once per iteration before running the same MMIO/PIO/halt checks:

```sh
cc -O2 -Wall -Wextra -Werror tests/kvm-msr-smoke.c -o /tmp/kvm_tel-msr-smoke
cat /proc/kvm_tel
/tmp/kvm_tel-msr-smoke 1000
cat /proc/kvm_tel
```

On a kernel with the MSR probe attached and EFER accesses intercepted by KVM,
compare the read and write deltas with the iteration count. Background VMs can
add events; an available probe alone does not guarantee every MSR is intercepted.
The workload changes only the disposable guest's EFER by writing its existing
value. A failed guest run is not evidence of successful MSR telemetry.

## Lifetime and performance testing

In a disposable VM, overlap guest execution with repeated proc reads and HTTP
scrapes while unloading/reloading the module. Missing proc entries during unload
are expected. Kernel warnings, malformed successful snapshots, crashed workloads
or failed HTTP scrapes need investigation. Counter resets on reload are expected.

For overhead, use the same workload in unloaded, baseline and extended modes,
rotate the order, repeat sufficiently long trials, and retain all results. The
short nested trials in the test record disagreed: they do not support a stable
percentage or a claim of negligible overhead. Do not compare percentages from
different workloads as if only the implementation changed.

## Limits of the evidence

The fixture suite proves parser/collector behavior, not physical ECC reporting,
Rowhammer detection, firmware integrity or MPTCP exploit recognition. A nonzero
nested counter is not positive validation of the shadow-role probe. That research
probe still needs an isolated deterministic test case.

Stock Alma/Debian runtime tests, AMD coverage, CPU hotplug, extended stress,
DKMS upgrades/uninstalls and Secure Boot signing remain distinct tasks. See [test evidence](test-evidence.md) for recorded results and remaining limits. Never summarize all of these as merely “tests pass.”

## Per-VM smoke measurements

Compile the smoke workload as above with the adjacent `kvm-smoke-stats.h`
header present. Run `/tmp/kvm_tel-smoke --stats 1000` in the disposable VM.
Both smoke variants accept the flag. The harness obtains binary stats FDs for
its VM and vCPU, takes the baseline before the first iteration and reads again
before teardown. The vCPU lines report event deltas over the measured interval.
The two VM peaks report the largest reverse-map size and lookup collision count
recorded for that VM. They count entries and collisions respectively. The VM
deltas for `mmu_shadow_zapped`, `mmu_recycled` and `mmu_cache_miss` record
shadow-MMU zap, reclaim and cache-miss activity. A benign real-mode guest on
EPT/NPT normally leaves them at zero, which is still a recorded observation.
The harness prints `scope=vm debugfs_name=<pid>-<fd>`, the same name that labels
`kvm_tel_debugfs_vm_stat` with `--debugfs.per-vm`. A missing
descriptor yields `available=0`; lack of kernel capability yields
`stats_available=0`. An incompatible descriptor or read error fails the run.
The normal deterministic exit checks run in both modes. Build with Linux UAPI
headers providing KVM_GET_STATS_FD.

## Lab run records

`scripts/lab-run.sh` starts the Python lab recorder, which wraps a workload with
before/after exporter snapshots, run identity and counter deltas (see
[lab triage](lab-triage.md)). Unit tests without KVM check that:

- a failing command's status is preserved;
- absent sources appear as explicit zero health gauges;
- counter deltas are computed correctly from Prometheus scientific notation;
- a counter that decreases is reported as `reset`.

CI also runs these Python tests and checks the wrapper's shell syntax.

## Extended build compile checks

The 0.4.0 module was compiled with GCC 16.2.1 against the Fedora
`7.3.4-310.t2.fc44` development tree (modpost included). Two extended builds
were checked. With upstream v7.3 `arch/x86/kvm/trace.h`, all ten stock probes
were selected. With the v6.12.48 header, the `__u32` prototype for
`kvm_nested_vmexit_inject` compiled. The 6.12 header does not match that kernel,
so that build only exercises macro generation and must never be loaded. Neither
build was loaded. These are compile results, not runtime support.
