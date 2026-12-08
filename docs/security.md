# Security and access limits

`kvm_tel` reports KVM activity and collection health. Its counters do not identify
an attack, vulnerability, or responsible guest. The optional EDAC and MPTCP
collectors report host or namespace context, not exploit evidence. A runtime
module cannot observe firmware execution before Linux starts.

`/proc/kvm_tel` is world-readable by default and is not namespaced. On a shared
host, use `proc_mode=0440 proc_gid=<gid>` and run the exporter in that group.
The optional `--debugfs.per-vm` mode includes a VM's `<pid>-<fd>` directory name
in a label; enable it only where that information is appropriate. See
[build and deployment](build.md#restrict-snapshot-access).

The HTTP listener defaults to `127.0.0.1:9411` and has no authentication. Give
external access only through a protected monitoring network. Debugfs requires
separate read permission. The exporter does not change guest, KSM, network, or
firmware state.

The optional shadow-page role probe requires a patched kernel. It has no positive
runtime validation and must not be used as an alert or proof of attack.
