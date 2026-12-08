# How kvm_tel works

The kernel module does the work that needs to happen at event time: incrementing
small per-CPU counters. Everything else—file parsing, metric descriptions, health
reporting and HTTP—belongs in the exporter.

## Kernel events

```mermaid
sequenceDiagram
    participant K as KVM
    participant P as Typed probe callback
    participant C as Per-CPU counters
    participant E as Exporter
    K->>P: Existing tracepoint fires
    P->>C: Increment a fixed counter
    P-->>K: Return
    E->>C: Read /proc/kvm_tel snapshot
    C-->>E: Capabilities and counter sums
    E->>E: Validate complete schema
    E-->>E: Publish metrics or collection failure
```

Callbacks do not allocate memory, format text, inspect guest memory or take a
shared lock. Each CPU has its own counters. A proc read sums all possible CPUs,
including offline CPUs so their earlier counts remain visible. Reads are atomic
for individual aligned 64-bit values on x86_64, but the entire snapshot is not a
transaction: two counters can reflect slightly different moments.

The module attaches selected probes before publishing its proc entry. If an
attachment fails, it unwinds the earlier attachments. On unload it removes the
proc entry, unregisters callbacks and waits for in-flight callbacks to finish.

## Build-time compatibility

```mermaid
flowchart TD
    Symbols[Target Module.symvers] --> Select[Select exported probes]
    Headers[Target development headers] --> Compile[Compile typed callbacks]
    Source[Matching vendor trace.h for extended build] --> Select
    Select --> Generated[Generated declarations and manifest]
    Generated --> Compile
    Compile --> Modpost[Check symbol dependencies]
    Modpost --> Module[kvm_tel.ko]
```

The baseline uses common declarations from installed development headers. The
extended build extracts only the declarations it needs from the exact target
vendor source. A symbol's presence does not prove its callback signature is
compatible; the compiler checks that separately. No untyped callback casts or
private-symbol lookups bypass these checks.

Most callbacks spell out their parameters. Three newer count-only or
name-only probes (`kvm_fast_mmio`, `kvm_cr`, `kvm_nested_vmexit_inject`) are
declared with a one-line `KVM_TEL_PROTO_<EVENT>` macro, which the generator copies
from the target's own `TP_PROTO`. Their argument types change between releases
(`kvm_nested_vmexit_inject`'s `exit_code` is `__u32` in 6.12 and `__u64` in 7.3),
so the target's text is the only correct declaration. `kvm_cr` reads `rw` and `cr`
by name, and a renamed argument still fails to compile.

The build manifest records inputs and chosen probes. It cannot establish that a
user supplied the right source. Kernel tracepoint internals are not a stable ABI;
DKMS rebuilds do not remove the need for compatibility tests.

## Independent exporter collectors

The exporter registers only enabled collectors. A module failure does not prevent
KVM debugfs or optional memory/MPTCP collection. Module snapshots are validated as
a whole; file-based collectors can retain successfully read values while reporting
failure for another supported attribute. No collector caches previous event values
as if they were fresh.

The exporter accepts a small, known set of names. Metric labels contain probe
names, allowlisted statistic names, source names or EDAC controller indexes.
There are no guest addresses, raw MSR numbers, socket addresses or VM names in
the series labels. The single exception is opt-in: `--debugfs.per-vm` adds KVM's
own `<pid>-<fd>` directory name as a `vm` label for lab attribution, capped by
`--debugfs.per-vm.max`. It is disabled by default because every VM creates new
series.

Module and debugfs collection failures are logged when their reason changes,
not on every scrape. `--snapshot` gathers the registered collectors once for
lab run records instead of serving HTTP.

## Finding the relevant code

| Area | Files |
| --- | --- |
| Counter catalog, callbacks and lifetime | [module/kvm_tel.c](../module/kvm_tel.c) |
| Probe selection and build evidence | [scripts/trace-declarations.py](../scripts/trace-declarations.py) |
| Snapshot validation and event metrics | [exporter/module.go](../exporter/module.go) |
| KVM aggregate statistics | [exporter/debugfs.go](../exporter/debugfs.go) |
| Memory sharing and reliability | [exporter/memory.go](../exporter/memory.go) |
| Network context | [exporter/mptcp.go](../exporter/mptcp.go) |
| Bounded input helpers and change-only failure logging | [exporter/io.go](../exporter/io.go) |
| CLI, HTTP server and `--snapshot` | [exporter/main.go](../exporter/main.go) |
| Nesting parameters | [exporter/nesting.go](../exporter/nesting.go) |
| eBPF trace format validation | [exporter/cmd/kvm_tel-ebpf/trace_format.go](../exporter/cmd/kvm_tel-ebpf/trace_format.go) |
| eBPF category tables and instructions | [exporter/cmd/kvm_tel-ebpf/program.go](../exporter/cmd/kvm_tel-ebpf/program.go) |
| eBPF metrics collection | [exporter/cmd/kvm_tel-ebpf/collector.go](../exporter/cmd/kvm_tel-ebpf/collector.go) |
| eBPF startup and resource lifetime | [exporter/cmd/kvm_tel-ebpf/main.go](../exporter/cmd/kvm_tel-ebpf/main.go) |
| Lab run records | [scripts/lab-run.sh](../scripts/lab-run.sh) |

See [the protocol](protocol.md) before changing either side of the module/exporter
contract, and [testing](test.md) for the behavior those changes must preserve.
