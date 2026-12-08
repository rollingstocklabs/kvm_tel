# Reading the metrics

Metrics are served at `/metrics`, normally on `127.0.0.1:9411`. Collector flags
control which sources are registered. A disabled collector emits no metrics.
An enabled collector with missing input reports its collection status.

## Check collection before interpreting activity

| Metric | Meaning |
| --- | --- |
| `kvm_tel_telemetry_available` | The module snapshot path exists; 0 usually means the module is not loaded |
| `kvm_tel_telemetry_up` | The complete module snapshot was read and validated |
| `kvm_tel_probe_available{probe="mmio"}` | This probe is attached in that valid snapshot |
| `kvm_tel_debugfs_available` | The KVM debugfs directory exists; 1 with `up` 0 usually means permission denied |
| `kvm_tel_debugfs_up` | At least one supported debugfs value was read with no supported-file errors |
| `kvm_tel_debugfs_vm_success` | With `--debugfs.per-vm`: every live VM directory was read without errors |
| `kvm_tel_host_source_available{source="edac"}` | This host interface is present; not a health verdict about the hardware |
| `kvm_tel_host_source_success{source="edac"}` | Supported values were read without errors this scrape |
| `kvm_tel_mptcp_source_available{source="netstat"}` | Supported MPTCP statistics are present in the observed namespace |
| `kvm_tel_mptcp_source_success{source="netstat"}` | Those statistics were parsed successfully |

Host sources are `ksm`, `edac` and `memory` (the HardwareCorrupted field).
MPTCP sources are `sysctl` and `netstat`. A zero availability value means no
observable coverage, not zero errors. An interface that exists but cannot be read
may be reported available with unsuccessful collection. Missing optional
attributes are omitted; malformed existing attributes lower source success.

A module snapshot is all-or-nothing. A missing counter for an attached probe
invalidates it, and no module event counters are emitted for that scrape. The
other collectors can publish good attributes while marking partial failure.

When a module or debugfs source fails, the exporter logs the reason once and
logs again only when the reason changes or collection recovers. Read the service
journal to learn why a health gauge is zero; the gauges remain the per-scrape
record.

## Module event counters

All names below have the prefix `kvm_tel_`. These are host-wide counters since
module load and can be used with `rate()` or `increase()`. Reloading resets them.

| Probe | Counter names without the prefix | Meaning |
| --- | --- | --- |
| `mmio` | `mmio_total`, `mmio_read_requests_total`, `mmio_read_completed_total`, `mmio_writes_total`, `mmio_unknown_total` | MMIO trace events, divided by event type |
| `exit` | `exits_total` | Hardware guest-exit trace events, not just returns to a userspace VMM |
| `msr` | `msr_total`, `msr_reads_total`, `msr_writes_total`, `msr_exceptions_total` | Traced MSR accesses and faults; hardware passthrough is not counted |
| `msr` | `msr_efer_total`, `msr_speculation_control_total`, `msr_virtualization_control_total`, `msr_syscall_entry_total` | Traced accesses to fixed MSR groups, reads and writes combined (see below) |
| `fast_mmio` | `fast_mmio_total` | Intel fast-MMIO bus writes, such as virtio doorbells, that never reach `mmio_*` |
| `cr` | `cr_reads_total`, `cr_writes_total`, `cr0_writes_total`, `cr3_writes_total`, `cr4_writes_total`, `cr8_writes_total` | Intercepted guest control-register accesses |
| `nested_vmexit_inject` | `nested_vmexit_injected_total` | Nested exits reflected from L2 to the L1 hypervisor |
| `page_fault` | `page_faults_total` | KVM page-fault trace events, not guest process page faults |
| `nested_vmenter` | `nested_vmenter_attempts_total` | Nested entry attempts, including attempts that may not succeed |
| `nested_vmexit` | `nested_vmexit_observed_total` | Nested exit-handling events, not paired transitions |
| `nested_vmenter_failed` | `nested_vmenter_failed_total` | Nested entry consistency-check failures; both nVMX and nSVM use this event |
| `shadow_page_role_mismatch` | `shadow_page_role_mismatch_total` | Optional patched research decision probe; not proof of attack |

One MMIO read can produce both a request and a completion event. A guest that
performs one write and one read can therefore contribute three to `mmio_total`.
MSR exceptions overlap the read/write categories. Totals and subtypes are sampled
at different instants; exact arithmetic equality is not guaranteed during activity.
Never divide nested exit counts by entry attempts to infer a failure ratio.

**MMIO coverage.** On Intel, KVM completes zero-length ioeventfd writes (common
for virtio doorbells) on a fast path that emits `kvm_fast_mmio` instead of
`kvm_mmio`. Those writes appear only in `fast_mmio_total`. AMD has no such path,
so the probe can be attached and stay at zero there. Add both families when
estimating guest MMIO on Intel.

**MSR groups.** Each traced access is counted in at most one group, and MSRs
outside the groups appear only in the totals. The groups are:

| Counter | MSRs |
| --- | --- |
| `msr_efer_total` | EFER |
| `msr_speculation_control_total` | SPEC_CTRL, PRED_CMD, FLUSH_CMD, AMD VIRT_SPEC_CTRL |
| `msr_virtualization_control_total` | FEATURE_CONTROL, VMX capability MSRs (BASIC through VMFUNC), AMD VM_CR, VM_HSAVE_PA |
| `msr_syscall_entry_total` | SYSENTER_CS/ESP/EIP, STAR, LSTAR, CSTAR, SYSCALL_MASK |

KVM passes many MSRs through to hardware, so their accesses are never traced.
For example, syscall-entry MSRs are usually passed through for 64-bit guests.
A zero group count therefore does not mean the guest never touched the register.
The raw MSR index is never exported.

**Control registers.** Only intercepted accesses are traced. With EPT/NPT, CR3
writes normally do not exit, and CR0/CR4 exits depend on guest/host masks. These
counters describe how often KVM handled a CR access, not every guest write.
`nested_vmexit_injected_total` counts L2 exits that KVM reflected to L1; it is a
subset of nested exit handling, not a count of all L2 exits.

## KVM debugfs snapshots

`kvm_tel_debugfs_stat{stat="..."}` is a **gauge**. Linux aggregates these values
from current VMs/vCPUs. Removing a VM can lower an aggregate even if its underlying
per-VM statistic was cumulative. This exporter does not reconstruct a monotonic
host history from those snapshots.

### Per-VM statistics (opt-in)

`--debugfs.per-vm` also reads the same allowlist from each live VM's debugfs
directory and exports `kvm_tel_debugfs_vm_stat{vm="<pid>-<fd>",stat="..."}`.
The `vm` label is KVM's own directory name: the creating process ID and the VM
file descriptor. The smoke harness prints this name with `--stats`. Each new VM
creates new series that end when it exits, so the option is disabled by default
and capped by `--debugfs.per-vm.max` (default 32). The lowest process IDs are
exported first. `kvm_tel_debugfs_vms` reports how many VMs exist, including any
beyond the cap. These are still gauges. Within one VM's lifetime the cumulative
statistics (for example `exits`, `mmu_recycled`) do not decrease, so `increase()`
over a window inside that lifetime is meaningful. Use this for lab attribution,
not as a long-lived production dimension. A process ID is not a tenant identity,
and process IDs are reused.

The fixed allowlist is:

```text
mmu_shadow_zapped mmu_pte_write mmu_pde_zapped mmu_flooded
mmu_recycled mmu_cache_miss mmu_unsync mmu_shadow_pages
pages_4k pages_2m pages_1g nx_lpage_splits
pf_taken pf_fixed pf_emulate pf_spurious pf_fast pf_guest
tlb_flush invlpg exits io_exits mmio_exits signal_exits
irq_window_exits nmi_window_exits halt_exits irq_exits
insn_emulation insn_emulation_fail hypercalls
irq_injections nmi_injections nested_run
```

Some names are unavailable on some kernels. Page statistics are page counts;
other values keep their kernel-defined event/count meaning. Do not add different
statistics together or interpret the common metric name as a common unit.

## Optional host-memory metrics

Enable with `--memory.enabled`.

| Metric | Type and interpretation |
| --- | --- |
| `kvm_tel_host_ksm_run` | Gauge: 0 stopped, 1 merging, 2 unmerging; stopped does not remove existing sharing |
| `kvm_tel_host_ksm_pages_shared` | Gauge: KSM shared pages |
| `kvm_tel_host_ksm_pages_sharing` | Gauge: additional mappings sharing KSM pages |
| `kvm_tel_host_ksm_pages_unshared` | Gauge: unique pages repeatedly checked |
| `kvm_tel_host_ksm_pages_volatile` | Gauge: pages changing too frequently to retain in a tree |
| `kvm_tel_host_ksm_full_scans_total` | Counter: completed KSM scans |
| `kvm_tel_host_ksm_merge_across_nodes` | Gauge: whether cross-NUMA merging is configured |
| `kvm_tel_host_ksm_use_zero_pages` | Gauge: whether zero-page merging is configured |
| `kvm_tel_host_hardware_corrupted_bytes` | Gauge: memory currently identified by Linux as corrupted |
| `kvm_tel_host_edac_corrected_errors_total{controller="mc0"}` | Counter: reported correctable errors since controller reset |
| `kvm_tel_host_edac_uncorrected_errors_total{controller="mc0"}` | Counter: reported uncorrectable errors since controller reset |
| `kvm_tel_host_edac_seconds_since_reset{controller="mc0"}` | Gauge: controller reset age |

KSM covers all eligible host applications, not just VMs. EDAC depends on platform,
firmware and driver support. Controller and DIMM totals are not both exported,
which avoids counting the same reports twice. Fatal errors can prevent a final
scrape. Error counters do not identify the cause or a responsible guest.

## Optional MPTCP metrics

Enable with `--mptcp.enabled`.

`kvm_tel_mptcp_enabled` reports permission to create MPTCP sockets, not whether a
listener exists. `kvm_tel_mptcp_events_total{event="..."}` exposes these cumulative
namespace-local fields:

```text
MPCapableSYNRX MPCapableACKRX MPJoinSynRx MPJoinAckRx
MPJoinNoTokenFound MPJoinSynAckHMacFailure MPJoinAckHMacFailure
MPJoinRejected MPRstRx MPRstTx
```

There are no remote-address labels. The exporter reads its observed `/proc/net`
view; it does not enter guest or container namespaces. Forwarded guest packets do
not make host counters a view of the guest TCP stack. Kernel field availability
varies. These counters are not an exploit signature.

## Prometheus examples

For Prometheus running on the same machine:

```yaml
scrape_configs:
  - job_name: kvm_tel
    static_configs:
      - targets: ["127.0.0.1:9411"]
```

A remote Prometheus instance needs an intentionally reachable listener and access
controls. Loopback on the Prometheus machine is not the target host's loopback.

```promql
# MMIO read requests per second, only while module collection is healthy.
rate(kvm_tel_mmio_read_requests_total[5m])
  and on(job, instance) (kvm_tel_telemetry_up == 1)

# Current aggregate shadow-page count. This is a snapshot, not a rate.
kvm_tel_debugfs_stat{stat="mmu_shadow_pages"}

# Find attached nested-entry probes; lack of a counter is not zero activity.
kvm_tel_probe_available{probe="nested_vmenter"}

# Reported correctable errors in the last hour, if the EDAC collector is enabled.
increase(kvm_tel_host_edac_corrected_errors_total[1h])
```

Check collector status alongside activity queries. Choose alert thresholds from
your own workload and operational policy; the project supplies no validated
attack thresholds. Go runtime and process self-metrics are also included by the
Prometheus client library.

## Nested virtualization configuration

Enable `--nesting.enabled` to read the AMD and Intel backend parameters under
`--sys.root` at each scrape. All three metrics are dimensionless gauges labeled
by backend. `kvm_tel_nested_enabled` reports the live module setting as 1 or 0.
It describes host configuration. Guest CPU feature exposure, activity and patch
status require independent evidence. `kvm_tel_nested_source_available` is 0
when the parameter path is missing. Other read errors leave availability at 1.
`kvm_tel_nested_source_success` is 1 only for a successful Boolean read.
A failed read suppresses the setting for that backend. Gauges retain no history
across scrapes and have no counter reset semantics.

## One-shot snapshots for lab runs

`kvm_tel-exporter --snapshot` gathers the enabled collectors once and prints them
in Prometheus text format. It omits Go runtime metrics and opens no listener. A
short lab run can finish between scrapes; bracketing it with two snapshots
records exactly that interval. `scripts/lab-run.sh` does this and also records
run identity and counter deltas. See [lab triage](lab-triage.md).
