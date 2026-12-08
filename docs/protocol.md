# Module snapshot schema 3

`/proc/kvm_tel` is a small text interface, not Prometheus exposition. The exporter
owns metric descriptions, types and HTTP behavior. Readers must validate a whole
snapshot before publishing its counters.

```text
schema 3
capability mmio 0
capability exit 1
capability nested_vmenter 0
capability nested_vmexit 0
capability nested_vmenter_failed 0
capability msr 0
capability page_fault 0
capability shadow_page_role_mismatch 0
capability fast_mmio 0
capability cr 0
capability nested_vmexit_inject 0
counter exits_total 123
complete 1
```

All eleven capabilities are mandatory, once each. At least one must be attached.
Every counter for an attached capability must appear exactly once; counters for
unattached capabilities must be absent. The catalog in `module/kvm_tel.c` and
`exporter/module.go` defines membership:

| Capability | Counters |
| --- | --- |
| `mmio` | total, read requests, read completions, writes, unknown |
| `msr` | total, reads, writes, exceptions, and four fixed MSR groups: EFER, speculation control, virtualization control, syscall entry |
| `cr` | reads, writes, and CR0/CR3/CR4/CR8 writes |
| Every other capability | one counter |

Values are unsigned decimal 64-bit integers. Capability values are 0 or 1.
`schema 3` must be the first line; `complete 1` must be the last, followed by a
newline. The exporter rejects unknown records/capabilities/counters, duplicate
records, missing fields, overflow, negative numbers, NaN, input over 64 KiB, and
incomplete snapshots. Incompatible future schemas require an explicit parser
update. Earlier schemas are not silently accepted; the rejection names both the
module's and the exporter's schema so a mismatched pair is easy to recognize.

## Schema history

| Schema | Module | Change |
| --- | --- | --- |
| 2 | 0.3.x | Eight capabilities |
| 3 | 0.4.0 | Added `fast_mmio`, `cr` and `nested_vmexit_inject`, and the four MSR group counters |

Upgrade the module and exporter together. A schema 2 module read by a schema 3
exporter yields `kvm_tel_telemetry_available 1` with `kvm_tel_telemetry_up 0`
and one log line explaining the mismatch.

## Lifetime and consistency

Capabilities reflect completed probe registration, not merely a build option.
All selected probes must attach successfully or module initialization fails and
unwinds previous attachments. The proc entry is created only after attachment;
it is removed before unregistering and synchronizing callbacks on unload.

Each counter is summed across possible CPUs, including offline CPUs. Aligned
64-bit per-CPU reads are used on x86_64. A snapshot is not a transaction across
CPUs or counters: totals and component sums can differ while events occur.
Do not reject such arithmetic differences. Counters reset on module reload.
Prometheus float64 representation loses unit precision above 2^53.

A malformed/unreadable snapshot yields `kvm_tel_telemetry_up=0`, no event samples,
and zero probe availability for that scrape. No stale event values are cached.
A disabled collector emits no metrics, distinguishing explicit disablement from
an enabled collector's missing interface.

## Access

The entry is mode 0444 by default. Proc entries are not namespaced, so any
local user or container that mounts procfs can poll host-wide KVM activity
timing. Shared hosts can load the module with `proc_mode=0440 proc_gid=<gid>`
(or `proc_mode=0400`) and grant the exporter that group. Other modes are refused
at load time, before any probe is attached.
