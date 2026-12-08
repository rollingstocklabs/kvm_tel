# Build and deployment

Build the exporter first if you want to explore existing host statistics. Add the
kernel module when you need event counters that remain monotonic as VMs come and
go. All commands below assume the repository root unless stated otherwise.

## Choose a module build

| Build | Inputs | Result |
| --- | --- | --- |
| Baseline | Target kernel development files | Common-header MMIO probe, if exported |
| Extended | Development files plus matching vendor `arch/x86/kvm/trace.h` | Independently selected exported KVM probes |
| Research | Completed patched kernel build | Optional role-mismatch probe, in addition to selected stock probes |

The module is x86_64-only. Use the target's exact kernel release, architecture,
configuration and symbol table. A container supplies tools; it does not make its
own kernel the correct target for your host.

## Exporter

Use Go 1.23 or later; Go 1.24 was used for the recorded tests.

```sh
(cd exporter && go build -o kvm_tel-exporter .)
./exporter/kvm_tel-exporter --module.enabled=false --debugfs.enabled=false \
  --memory.enabled --mptcp.enabled
```

This mode needs no sidecar and normally no root privileges. Unsupported memory
or network interfaces are reported unavailable. The HTTP listener defaults to
`127.0.0.1:9411`; use `curl http://127.0.0.1:9411/metrics` to inspect it.

## Baseline module

Install Python 3, GCC, make and the development package matching the target kernel.
For a build targeting the running kernel, typical package commands are:

```sh
# AlmaLinux / RHEL / Fedora: kernel-headers alone is insufficient.
sudo dnf install gcc make python3 "kernel-devel-$(uname -r)"

# Debian / Ubuntu:
sudo apt-get install build-essential python3 "linux-headers-$(uname -r)"
```

Availability of older releases depends on distro repositories. Arch users need
the headers package for their selected kernel flavor. Installing headers is not
a promise that this kernel exports every desired tracepoint.

```sh
make -C module KDIR=/lib/modules/"$(uname -r)"/build
sudo make -C module KDIR=/lib/modules/"$(uname -r)"/build install
sudo depmod -a
sudo modprobe kvm_tel
cat /proc/kvm_tel
```

Load the appropriate KVM vendor module and enable hardware virtualization as your
host normally requires. Test experimental modules in a disposable VM first.
For a non-running target, replace `KDIR` with that kernel's development directory.

If no baseline probe is exported, configuration fails clearly. Use the extended
build or exporter-only collection; do not force-load a module or suppress modpost.

## Extended module

Obtain the exact vendor source corresponding to the target, including backports.
An upstream tree with the same major/minor number is not necessarily equivalent.

```sh
make -C module KDIR=/path/to/target/build EXTENDED=1 \
  KVM_TRACE_HEADER=/path/to/matching/source/arch/x86/kvm/trace.h
```

The generator selects exported probes, creates typed declarations and writes
`module/build-manifest.json`. The compiler checks callback signatures and modpost
checks symbol dependencies. The manifest records the target release, selected
probes and input hashes. It records provenance; it cannot prove the supplied source
is authentic or matches the target.

For the tested Debian 13 family, matching `linux-headers-amd64` and
`linux-source-6.12` packages provide the inputs. Confirm the corresponding package
versions before building:

```sh
dpkg-query -W linux-headers-amd64 linux-source-6.12
tar -xOf /usr/src/linux-source-6.12.tar.xz \
  linux-source-6.12/arch/x86/kvm/trace.h >/tmp/kvm-trace.h
make -C module KDIR=/lib/modules/"$(uname -r)"/build EXTENDED=1 \
  KVM_TRACE_HEADER=/tmp/kvm-trace.h
```

The tested Debian kernel omitted MMIO but supplied six extended probes. Probe
availability after loading is the source of truth for which counters exist.

Extended builds select each exported event independently, including
`kvm_fast_mmio`, `kvm_cr` and `kvm_nested_vmexit_inject` (added in 0.4.0). The
generator writes each target prototype into `KVM_TEL_PROTO_<EVENT>` macros.
These three callbacks use the macros because the argument types differ between
kernel releases.

## Research kernel

`patches/telemetry.patch` targets the inspected fixed upstream 7.2.9 source. It adds
instrumentation, not a security fix. Apply it only to the intended source, rebuild,
install and boot that kernel, then build the module against its completed build
with `ROLE_MISMATCH=1`. Combine it with `EXTENDED=1` as desired.

To regenerate the patch from a matching unmodified tree:

```sh
python3 scripts/generate-patch.py /path/to/linux-7.2.9 --output /tmp/telemetry.patch
```

The generator requires exact source matches and fails rather than guessing.
`modules_prepare` alone does not create the symbol versions needed by a
MODVERSIONS kernel. Follow [upstream external-module guidance](https://docs.kernel.org/kbuild/modules.html).

## Restrict snapshot access

`/proc/kvm_tel` is world-readable by default. Proc entries are not namespaced,
so on a shared host any local user or container can poll host-wide KVM activity.
To restrict it, create a group, load the module for that group and run the
exporter with it:

```sh
sudo groupadd --system kvm_tel
sudo modprobe kvm_tel proc_mode=0440 proc_gid="$(getent group kvm_tel | cut -d: -f3)"
sudo systemctl edit kvm_tel-exporter.service   # add: [Service] SupplementaryGroups=kvm_tel
```

Persist the parameters in `/etc/modprobe.d/kvm_tel.conf` as
`options kvm_tel proc_mode=0440 proc_gid=<gid>`. Modes other than 0444, 0440
and 0400 are refused at load time, before any probe attaches.

## Run as a service

The included systemd unit runs a proc-only exporter with an unprivileged dynamic
user. It does not load modules or grant debugfs access.

```sh
sudo install -m 0755 exporter/kvm_tel-exporter /usr/local/bin/kvm_tel-exporter
sudo install -m 0644 deploy/kvm_tel-exporter.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now kvm_tel-exporter.service
```

Use a service override if you intentionally enable optional collectors or change
the listener. Debugfs often requires additional read privileges; decide that
access explicitly. The unit has been syntax-checked; activation/lifecycle testing
is still a release task.

Useful flags:

| Flag | Default | Purpose |
| --- | --- | --- |
| `--web.listen-address` | `127.0.0.1:9411` | HTTP listener |
| `--module.enabled` | `true` | Read module snapshots |
| `--proc.path` | `/proc/kvm_tel` | Module snapshot path |
| `--debugfs.enabled` | `true` | Read allowlisted KVM statistics |
| `--debugfs.path` | `/sys/kernel/debug/kvm` | KVM statistics directory |
| `--debugfs.per-vm` | `false` | Also export each live VM's statistics with a `vm="<pid>-<fd>"` label |
| `--debugfs.per-vm.max` | `32` | Cap on VMs exported per scrape |
| `--nesting.enabled` | `false` | Live `kvm_intel`/`kvm_amd` nested parameters |
| `--snapshot` | `false` | Print one collection to stdout and exit (for lab run records) |
| `--memory.enabled` | `false` | KSM, EDAC and HardwareCorrupted context |
| `--mptcp.enabled` | `false` | MPTCP context |
| `--proc.root`, `--sys.root` | `/proc`, `/sys` | Optional collector views or fixtures |

Root flags do not override the module/debugfs paths and do not enter namespaces.
In a container, verify which network namespace `/proc/net` describes. Mounting
procfs alone is not a guarantee of host-network visibility.

## DKMS and signing

The supplied DKMS recipe builds the **baseline**, version 0.4.0. After installing
distro DKMS and placing the source-release contents in `/usr/src/kvm_tel-0.4.0`:

```sh
sudo dkms add -m kvm_tel -v 0.4.0
sudo dkms build -m kvm_tel -v 0.4.0 -k "$(uname -r)"
sudo dkms install -m kvm_tel -v 0.4.0 -k "$(uname -r)"
sudo modprobe kvm_tel
```

Extended DKMS would need a maintained matching-source provisioning step and is
not supplied. The baseline needs an exported `kvm_mmio` tracepoint. Kernels
without it, such as the tested Debian 13 kernel, fail baseline configuration,
and `AUTOINSTALL="yes"` would then report a DKMS build failure on every kernel
upgrade. On such hosts, do not register the DKMS package. Build the extended
module per kernel instead, or use exporter-only collection. DKMS rebuilds cannot repair an incompatible ABI. These lifecycle
commands have not yet been exercised by this project.

Secure Boot may require signing and enrolling a locally trusted key according to
your distro's procedure. See [DKMS signing documentation](https://github.com/dkms-project/dkms).
Do not disable verification by default or promise enterprise weak-updates/kABI
compatibility for private KVM tracepoints.

## Troubleshooting and migration

- **No usable exported probe:** use matching source for an extended build or use
  the exporter alone. Missing development files can also prevent configuration.
- **Callback/compiler error:** check exact source/header matching. Do not remove
  type checks to make a build succeed.
- **Module load error:** inspect kernel messages for release/symbol-version,
  signature, lockdown or configuration mismatch.
- **Collection health zero:** inspect the relevant file and permissions. Empty,
  malformed and unreadable data are not successful zero activity.
- **Missing optional metrics:** check availability. A VM may expose no EDAC,
  KSM, HardwareCorrupted or MPTCP interface.

Version 0.4.0 changes the module snapshot to schema 3. Upgrade the module and
exporter together. A mismatched pair reports `kvm_tel_telemetry_up 0` and
logs both schema names. Existing series keep their names, and the new probes
add series. The eBPF companion's `--listen-address` flag is now
`--web.listen-address`.

For recorded build and runtime results, see [test evidence](test-evidence.md).
For a distributable source archive and remaining release tasks, see
[releasing.md](releasing.md).
