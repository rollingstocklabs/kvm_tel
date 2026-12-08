# Licenses

The Unlicense in the repository root covers project files without a different
license notice. The following files remain under GPL-2.0-only:

- `module/kvm_tel.c`
- `tests/kvm-smoke.c`, `tests/kvm-msr-smoke.c`, and `tests/kvm-smoke-stats.h`
- `patches/telemetry.patch`, which modifies Linux kernel code

`module/kvm_tel.c` uses `MODULE_LICENSE("GPL")` for the kernel module loader;
that string does not replace its source license. Dependencies are downloaded at
build time and keep their own licenses. No dependency source is vendored here.
