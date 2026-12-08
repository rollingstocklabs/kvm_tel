#!/usr/bin/env python3
"""Generate telemetry.patch against the unpacked upstream kernel sources."""

import argparse
from difflib import unified_diff
from pathlib import Path

CHANGES = {
    "include/trace/events/kvm.h": (
        '\tTP_printk("mmu notifier test age hva: %#016lx", __entry->hva)\n);\n',
        '''\tTP_printk("mmu notifier test age hva: %#016lx", __entry->hva)
);

TRACE_EVENT(kvm_shadow_page_role_mismatch,
\tTP_PROTO(u32 vm_pid, u32 vcpu_id, u64 gfn, u32 old_role, u32 new_role),
\tTP_ARGS(vm_pid, vcpu_id, gfn, old_role, new_role),

\tTP_STRUCT__entry(
\t\t__field(u32, vm_pid)
\t\t__field(u32, vcpu_id)
\t\t__field(u64, gfn)
\t\t__field(u32, old_role)
\t\t__field(u32, new_role)
\t),

\tTP_fast_assign(
\t\t__entry->vm_pid = vm_pid;
\t\t__entry->vcpu_id = vcpu_id;
\t\t__entry->gfn = gfn;
\t\t__entry->old_role = old_role;
\t\t__entry->new_role = new_role;
\t),

\tTP_printk("vm_pid=%u vcpu=%u gfn=%llu old_role=0x%x new_role=0x%x",
\t\t  __entry->vm_pid, __entry->vcpu_id, __entry->gfn,
\t\t  __entry->old_role, __entry->new_role)
);
''',
    ),
    "arch/x86/kvm/mmu/mmu.c": (
        '''\tif (is_shadow_present_pte(*sptep) &&
\t    !is_large_pte(*sptep) &&
\t    spte_to_child_sp(*sptep) &&
\t    spte_to_child_sp(*sptep)->gfn == gfn &&
\t    spte_to_child_sp(*sptep)->role.word == role.word)
\t\treturn ERR_PTR(-EEXIST);

\treturn kvm_mmu_get_shadow_page(vcpu, gfn, role);
''',
        '''\tif (is_shadow_present_pte(*sptep) &&
\t    !is_large_pte(*sptep) &&
\t    spte_to_child_sp(*sptep) &&
\t    spte_to_child_sp(*sptep)->gfn == gfn &&
\t    spte_to_child_sp(*sptep)->role.word == role.word)
\t\treturn ERR_PTR(-EEXIST);

\tif (is_shadow_present_pte(*sptep) &&
\t    !is_large_pte(*sptep) &&
\t    spte_to_child_sp(*sptep) &&
\t    spte_to_child_sp(*sptep)->gfn == gfn &&
\t    spte_to_child_sp(*sptep)->role.word != role.word)
\t\ttrace_kvm_shadow_page_role_mismatch(
\t\t\tvcpu->kvm->userspace_pid,
\t\t\tvcpu->vcpu_id,
\t\t\tgfn,
\t\t\tspte_to_child_sp(*sptep)->role.word,
\t\t\trole.word);

\treturn kvm_mmu_get_shadow_page(vcpu, gfn, role);
''',
    ),
    "arch/x86/kvm/x86.c": (
        "EXPORT_TRACEPOINT_SYMBOL_GPL(kvm_nested_vmenter_failed);\n",
        "EXPORT_TRACEPOINT_SYMBOL_GPL(kvm_nested_vmenter_failed);\n"
        "EXPORT_TRACEPOINT_SYMBOL_GPL(kvm_shadow_page_role_mismatch);\n",
    ),
}

def generate_patch(kernel_source: Path) -> str:
    """Return the patch only when every target matches exactly once."""
    lines = [
        "From: kvm_tel research prototype\n",
        "Subject: [PATCH] KVM: x86: trace shadow page role reuse decisions\n",
        "\n",
        "Role mismatches are useful research telemetry, but are not themselves\n",
        "invariant failures: the fixed KVM path allocates a page with the requested\n",
        "role instead of reusing the incompatible child.\n",
        "\n",
    ]
    for name, (before, after) in CHANGES.items():
        old = (kernel_source / name).read_text()
        if old.count(before) != 1:
            raise ValueError(f"expected one exact source match in {name}")
        new = old.replace(before, after, 1)
        lines.extend(unified_diff(
            old.splitlines(keepends=True), new.splitlines(keepends=True),
            fromfile=f"a/{name}", tofile=f"b/{name}",
        ))
    return "".join(lines)


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kernel_source", type=Path, help="Unmodified matching Linux source tree")
    parser.add_argument("--output", type=Path, default=Path("patches/telemetry.patch"))
    args = parser.parse_args()
    try:
        patch = generate_patch(args.kernel_source)
    except (OSError, ValueError) as error:
        parser.exit(1, f"{error}\n")
    args.output.write_text(patch)


if __name__ == "__main__":
    main()
