#!/usr/bin/env python3
"""Select exported KVM probes and derive typed declarations from target source.

Common trace declarations come from the kernel's development headers. Extended
ones require the exact vendor source. This script checks syntax and exports; the
C compiler checks callback types. It cannot verify source provenance by itself.
"""
import argparse
import hashlib
import json
import os
from pathlib import Path
import re
import tempfile

EXTENDED = (
    "kvm_exit",
    "kvm_nested_vmexit",
    "kvm_nested_vmenter",
    "kvm_nested_vmenter_failed",
    "kvm_msr",
    "kvm_page_fault",
    "kvm_fast_mmio",
    "kvm_cr",
    "kvm_nested_vmexit_inject",
)


def declaration(source, name):
    """Preserve a selected target callback signature for the C compiler to check.

    Returns the generated declaration and a one-line prototype macro. Callbacks
    whose argument types vary between releases are declared with that macro, so
    they always take exactly the target's parameters.
    """
    # Only support the explicit known forms; do not guess callback arguments.
    source = re.sub(r"/\*.*?\*/|//[^\n]*", "", source, flags=re.S)
    source = source.replace("\\\n", "")
    target = name
    # KVM uses a shared macro body for ordinary and nested exit trace events.
    if re.search(r"TRACE_EVENT_KVM_EXIT\(\s*" + name + r"\s*\)", source):
        target = "name"
    matches = re.findall(
        r"TRACE_EVENT\(\s*" + target
        + r"\s*,\s*TP_PROTO\(([^()]*)\),\s*TP_ARGS\(([^()]*)\)", source)
    if len(matches) != 1:
        raise ValueError("unsupported or ambiguous trace declaration: " + name)
    prototype, arguments = matches[0]
    if not prototype.strip() or not arguments.strip():
        raise ValueError("empty trace declaration: " + name)
    one_line_prototype = " ".join(prototype.split())
    return (
        f"TRACE_EVENT({name}, TP_PROTO({prototype}), TP_ARGS({arguments}), "
        'TP_STRUCT__entry(), TP_fast_assign(), TP_printk(""));\n'
        f"#define KVM_TEL_PROTO_{name.upper()} {one_line_prototype}"
    )


def exports(path):
    """Read actual exports, rather than assuming trace events are module APIs."""
    names = set()
    for line in Path(path).read_text().splitlines():
        fields = line.split()
        if len(fields) >= 4 and fields[3].startswith("EXPORT_SYMBOL"):
            names.add(fields[1])
    return names


def configure(symvers, trace_header=None, role_mismatch=False):
    """Select usable probes and return generated declarations plus build evidence."""
    symbols = exports(symvers)
    selected = []
    declarations = []
    source = Path(trace_header).read_text() if trace_header else None
    # MMIO has a typed declaration in common development headers.
    if "__tracepoint_kvm_mmio" in symbols:
        selected.append("kvm_mmio")
    if source is not None:
        for name in EXTENDED:
            if "__tracepoint_" + name in symbols:
                declarations.append(declaration(source, name))
                selected.append(name)
    if role_mismatch:
        name = "kvm_shadow_page_role_mismatch"
        if "__tracepoint_" + name not in symbols:
            raise ValueError("ROLE_MISMATCH=1 requires the patched kernel export")
        selected.append(name)
    if not selected:
        raise ValueError("no usable exported probe; supply matching KVM_TRACE_HEADER "
                         "with EXTENDED=1, or use exporter-only collection")
    header = [
        "/* Generated: do not edit. */",
        "#ifndef KVM_TEL_TRACE_DECLARATIONS_H",
        "#define KVM_TEL_TRACE_DECLARATIONS_H",
    ]
    header += ["#define HAVE_" + name.upper() + " 1" for name in selected]
    header += declarations + ["#endif", ""]
    source_hash = None
    if source is not None:
        source_hash = hashlib.sha256(source.encode()).hexdigest()
    manifest = {
        "schema": 1,
        "selected_probes": selected,
        "symvers_sha256": hashlib.sha256(Path(symvers).read_bytes()).hexdigest(),
        "trace_header_sha256": source_hash,
    }
    release = Path(symvers).parent / "include/config/kernel.release"
    manifest["kernel_release"] = release.read_text().strip() if release.exists() else None
    return "\n".join(header), manifest


def atomic_write(path, data):
    """Replace a complete generated file without exposing a partially written one."""
    path = Path(path)
    # Avoid replacing an identical header: unnecessary rebuilds obscure checks.
    if path.exists() and path.read_text() == data:
        return
    with tempfile.NamedTemporaryFile(mode="w", dir=path.parent, delete=False) as temporary_file:
        temporary_file.write(data)
        temporary_path = temporary_file.name
    os.replace(temporary_path, path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--symvers", required=True)
    parser.add_argument("--trace-header")
    parser.add_argument("--role-mismatch", action="store_true")
    parser.add_argument("--output", required=True)
    parser.add_argument("--manifest", required=True)
    args = parser.parse_args()
    try:
        header, manifest = configure(args.symvers, args.trace_header, args.role_mismatch)
        atomic_write(args.output, header)
        atomic_write(args.manifest, json.dumps(manifest, indent=2) + "\n")
    except (OSError, ValueError) as exc:
        parser.exit(1, f"kvm_tel configure: {exc}\n")
    print("kvm_tel probes: " + ", ".join(manifest["selected_probes"]))


if __name__ == "__main__":
    main()
