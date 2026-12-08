# Source release

The public repository is `github.com/rollingstocklabs/kvm_tel`, matching
`exporter/go.mod`. Project-owned files use the Unlicense; the kernel module,
C smoke tests and Linux patch retain the [GPL-2.0-only exceptions](../LICENSES/README.md).

Run the checks in [test.md](test.md), then build and inspect the allowlisted archive:

```sh
scripts/source-release.sh /tmp/kvm_tel-0.4.0.tar.gz
tar -tzf /tmp/kvm_tel-0.4.0.tar.gz
```

The first GitHub push must come from a fresh Git checkout containing only the
public source import. Confirm it has one root commit and points to the intended
GitHub repository before pushing. Do not mirror the ChaosGejo history.

After pushing, wait for GitHub Actions to pass. Then tag that commit `v0.4.0` for
the project and `exporter/v0.4.0` for the Go module in `exporter/`. The
[Go module reference](https://go.dev/ref/mod#mapping-versions-to-commits) requires
the subdirectory prefix for a module below the repository root. Publish the source
archive and release notes with the project tag. Do not move either tag after
publication.

## Draft v0.4.0 release notes

Experimental x86_64 Linux KVM telemetry for Prometheus. The exporter reads a
versioned module snapshot and KVM debugfs statistics; it can also run without
the module. Optional collectors report nesting, memory and MPTCP context. A
separate eBPF companion groups KVM exits into bounded categories.

Local module configuration tests, exporter race tests, vet, Python script tests,
and C smoke-program compilation passed. The first
[hosted GitHub Actions run](https://github.com/rollingstocklabs/kvm_tel/actions/runs/48154909232)
also passed its exporter, Alma module, and Debian extended module jobs.
Disposable-VM runtime evidence is
limited to the kernels in [test evidence](test-evidence.md). The eBPF companion
and optional shadow-page role probe lack positive runtime validation. Module
binaries must be built for the exact target kernel; no universal `.ko` is supplied.
