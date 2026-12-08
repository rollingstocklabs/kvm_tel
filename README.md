# kvm_tel

`kvm_tel` means **KVM telemetry**. It exports Linux KVM activity to Prometheus.
A kernel module counts selected KVM tracepoint events; a Go exporter reads its
`/proc/kvm_tel` snapshot and serves `/metrics`. The exporter can also read KVM
debugfs statistics without the module.

```mermaid
flowchart LR
    KVM -->|tracepoints| Module[kvm_tel module]
    Module -->|/proc/kvm_tel| Exporter[kvm_tel-exporter]
    KVM -->|debugfs statistics| Exporter
    Exporter -->|/metrics| Prometheus
```

The exporter works without the module. It reports unavailable probes through
`kvm_tel_probe_available` and omits their event counters instead of reporting
false zeros.

An optional [eBPF companion](docs/ebpf.md) exports KVM exit categories on a
separate listener. It runs independently of the module and main exporter.

The module targets x86_64 and needs development files for the exact target kernel.
Available tracepoints vary by kernel.

## Build

Requirements: Go 1.23+, Python 3, GCC, make, and matching kernel development files.

```sh
make -C module KDIR=/lib/modules/"$(uname -r)"/build
(cd exporter && go build -o kvm_tel-exporter .)
```

Test module loading in a disposable VM. After installing and loading it:

```sh
sudo make -C module KDIR=/lib/modules/"$(uname -r)"/build install
sudo depmod -a
sudo modprobe kvm_tel
./exporter/kvm_tel-exporter --debugfs.enabled=false
curl http://127.0.0.1:9411/metrics
```

The exporter listens on loopback by default. To use only existing KVM debugfs
statistics, build the exporter and run:

```sh
./exporter/kvm_tel-exporter --module.enabled=false
```

Debugfs collection needs read access to `/sys/kernel/debug/kvm`. See
[build and deployment](docs/build.md) for extended builds, service setup, and
access controls.

## Metrics

Example output from a host with the MMIO probe attached:

```prometheus
kvm_tel_telemetry_up 1
kvm_tel_probe_available{probe="mmio"} 1
kvm_tel_mmio_read_requests_total 1018
kvm_tel_debugfs_stat{stat="mmu_shadow_pages"} 0
```

- `kvm_tel_telemetry_up` reports whether a complete module snapshot was read.
- `kvm_tel_probe_available{probe="..."}` reports attached module probes.
- `kvm_tel_*_total` counts module tracepoint events since module load. Use
  Prometheus `rate()` for these counters.
- `kvm_tel_debugfs_stat{stat="..."}` sums statistics from current VMs. It is a
  gauge and may fall when a VM exits; do not apply `rate()` to it.

```promql
rate(kvm_tel_mmio_read_requests_total[5m])
```

## What this does not tell you

Module counters are host-wide and do not identify a guest. The optional per-VM
debugfs view is disabled by default. Activity and hardware error counters do not
identify attacks. See [metric definitions](docs/metrics.md) for units, scope,
resets, and queries.

## Documentation

- [Build and deployment](docs/build.md)
- [Metric definitions](docs/metrics.md)
- [Architecture](docs/architecture.md) and [snapshot protocol](docs/protocol.md)
- [Tests](docs/test.md)
- [Security and access limits](docs/security.md)
- [Optional eBPF companion](docs/ebpf.md)
- [Source release](docs/releasing.md)

## License

The Unlicense covers project files without a separate notice. The kernel module,
C smoke tests, and Linux patch retain GPL-2.0-only terms. See
[license details](LICENSES/README.md).
