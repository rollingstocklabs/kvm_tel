# Working on kvm_tel

Read README.md first, then docs/architecture.md and docs/test.md. Recorded
test evidence and remaining limits are in docs/test-evidence.md.

- Keep the tool small and read-only. Do not add attack-detection claims from generic counters.
- Use the name `kvm_tel`: module/proc path, `kvm_tel-exporter`, and `kvm_tel_` metric prefix.
- Keep kernel callbacks allocation-free, format-free and free of guest-memory reads.
- Preserve typed tracepoint registration and synchronized unload. Never guess private kernel ABIs.
- Update the module catalog, exporter parser, tests and docs together when changing the snapshot contract.
- Missing interfaces must not manufacture zero activity. Document each metric's units, scope and reset behavior.
- Prefer descriptive names and explicit control flow over compressed code. Explain what each test protects.
- Run `make -C module test` and, in exporter/, `go test -race ./...` and `go vet ./...`.
- Use matching kernel development files for builds. Run module-load and guest tests in a disposable VM; do not load experimental modules into a shared physical host by default.
- Keep kernel trees, VM disks, generated objects, private infrastructure details and credentials out of source releases. Use scripts/source-release.sh, then inspect the archive.
- Record new test evidence and limitations in docs/test-evidence.md. Do not turn compile-only success into a runtime-support claim.

Source layout: module/ is the kernel sidecar; exporter/ is Go collection and HTTP;
scripts/ selects typed probes and packages sources; tests/ holds the benign guest;
deploy/ has the systemd example; docs/ is the public documentation.
