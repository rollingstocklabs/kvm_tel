# Optional eBPF exit categories

`kvm_tel-ebpf` is an independent, experimental Prometheus exporter. It attaches
to the running kernel's `kvm:kvm_exit` tracepoint and counts hardware KVM exits
in per-CPU BPF maps. It complements the module's aggregate exit counter; it does
not require the module and does not attribute events to individual guests.

On x86, fixed Intel VMX and AMD SVM exit codes are grouped into `interrupt`,
`io`, `halt`, `memory`, `cpuid`, `msr`, and `other`. The `memory` category
covers second-level translation exits on both vendors: VMX EPT violations (48)
and EPT misconfigurations (49), and SVM nested page faults (0x400). Intel
reports most emulated MMIO as EPT misconfiguration, while AMD reports it as a
nested page fault. Earlier builds omitted 49, so the same MMIO workload
appeared as `memory` on AMD and `other` on Intel. It is not a count of guest
process page faults. Unrecognized ISAs, reasons, and flagged VMX reasons go to
`other`. These categories count hardware trace events, not necessarily exits
returned to userspace. The BPF program reads only the exit reason and ISA; it
stores no guest addresses, vCPU IDs, process identities, or guest memory.

`kvm_tel_ebpf_exits_total{category="..."}` is a host-wide counter in events,
summed across all CPUs. It resets when the collector restarts. The separate
`kvm_tel_ebpf_up` gauge is 1 only when all map reads succeeded; a failed map
read emits no exit counters for that scrape. If attachment fails, the process
exits and its HTTP endpoint is unavailable rather than reporting zero activity.
The tracepoint format is checked at startup for both required 32-bit unsigned
fields; incompatible or missing formats prevent attachment. Tracepoint event
semantics, kernel support, permissions and architecture mappings still require
validation for each target. This is not an attack detector.

Build with Go 1.23 or newer:

```sh
cd exporter
go build -o kvm_tel-ebpf ./cmd/kvm_tel-ebpf
sudo install -m 0755 kvm_tel-ebpf /usr/local/bin/kvm_tel-ebpf
sudo /usr/local/bin/kvm_tel-ebpf
```

The endpoint defaults to `127.0.0.1:9412/metrics`. Loading a tracing BPF program
usually needs elevated privileges and a kernel configured for BPF and tracepoints.
The supplied `deploy/kvm_tel-ebpf.service` is an optional service. It keeps
uid 0 to read the root-only tracefs format, but bounds its capabilities to
`CAP_BPF`, `CAP_PERFMON` and `CAP_SYS_RESOURCE`. Kernels older than 5.8 need
`CAP_SYS_ADMIN` instead. This hardened unit has been syntax-checked but not yet
started on a target. Limit access to its HTTP listener. It does not configure
Prometheus or open a firewall. `--web.listen-address` changes the listener
(the same flag name as the main exporter);
`--trace-format` selects a tracefs format file for environments where tracefs is
mounted elsewhere. The BPF link and maps are released when the process exits.

Example PromQL:

```promql
rate(kvm_tel_ebpf_exits_total[2m])
```

The classification tables live in Go and are compiled into the BPF program.
Unit tests check that both vendors' tables put equivalent work into the same
category, and that the generated program assembles. Neither check loads it.

For per-VM attribution use the exporter's `--debugfs.per-vm` statistics, which
include `exits`, `io_exits`, `mmio_exits` and `halt_exits` for each live VM, or
`perf kvm stat -p <pid>`. See [lab triage](lab-triage.md).

Do not assume process or cgroup membership is a VM identity. Per-VM labels,
identity lifecycle, migration and multi-VM processes remain unvalidated and are
not implemented. Test BPF loading and active workloads in a disposable VM first.
