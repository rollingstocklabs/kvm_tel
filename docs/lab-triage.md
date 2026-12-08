# Lab snapshots

`scripts/lab-run.sh` runs a command between two exporter snapshots and records
counter deltas. Use it in a disposable VM when correlating a known workload with
host-wide KVM telemetry. Other guests can contribute to the same counters.

The exporter supports a single snapshot without starting the HTTP server:

```sh
./exporter/kvm_tel-exporter --snapshot
```

The smoke VMM can print its own VM and vCPU statistics with `--stats` when the
kernel supports `KVM_GET_STATS_FD`:

```sh
cc -O2 -Wall -Wextra -Werror tests/kvm-smoke.c -o /tmp/kvm_tel-smoke
/tmp/kvm_tel-smoke --stats 1000
```

Compare `kvm_tel_probe_available` with any event counter before interpreting a
zero. Module counters reset on reload. Debugfs aggregates can fall when VMs exit.
These observations describe activity, not attack detection.
