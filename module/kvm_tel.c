// SPDX-License-Identifier: GPL-2.0
#include <linux/kvm_host.h>
#include <linux/module.h>
#include <linux/moduleparam.h>
#include <linux/percpu.h>
#include <linux/proc_fs.h>
#include <linux/seq_file.h>
#include <linux/tracepoint.h>
#include <linux/uidgid.h>
#include <asm/msr-index.h>
#include <trace/events/kvm.h>
#include "kvm_trace_declarations.h"

#ifndef CONFIG_X86_64
#error "kvm_tel currently supports x86_64 only"
#endif

/* Snapshot access. The default keeps the historical world-readable entry; a
 * shared host can restrict it to a monitoring group because proc entries are
 * visible in every container's procfs and expose host-wide activity timing. */
static ushort proc_mode = 0444;
module_param(proc_mode, ushort, 0444);
MODULE_PARM_DESC(proc_mode, "Mode of /proc/kvm_tel: 0444 (default), 0440 or 0400");
static uint proc_gid;
module_param(proc_gid, uint, 0444);
MODULE_PARM_DESC(proc_gid, "Group owning /proc/kvm_tel in the initial user namespace (default 0)");

enum probe_id {
	P_MMIO,
	P_EXIT,
	P_NESTED_ENTER,
	P_NESTED_EXIT,
	P_NESTED_FAILED,
	P_MSR,
	P_PAGE_FAULT,
	P_ROLE_MISMATCH,
	P_FAST_MMIO,
	P_CR,
	P_NESTED_INJECT,
	P_COUNT
};

/* This catalog is the versioned snapshot contract, including unavailable probes.
 * Counter names and probe membership must match the exporter schema. */
#define COUNTERS(X) \
	X(mmio_total, P_MMIO) \
	X(mmio_read_requests_total, P_MMIO) \
	X(mmio_read_completed_total, P_MMIO) \
	X(mmio_writes_total, P_MMIO) \
	X(mmio_unknown_total, P_MMIO) \
	X(exits_total, P_EXIT) \
	X(nested_vmenter_attempts_total, P_NESTED_ENTER) \
	X(nested_vmexit_observed_total, P_NESTED_EXIT) \
	X(nested_vmenter_failed_total, P_NESTED_FAILED) \
	X(msr_total, P_MSR) \
	X(msr_reads_total, P_MSR) \
	X(msr_writes_total, P_MSR) \
	X(msr_exceptions_total, P_MSR) \
	X(msr_efer_total, P_MSR) \
	X(msr_speculation_control_total, P_MSR) \
	X(msr_virtualization_control_total, P_MSR) \
	X(msr_syscall_entry_total, P_MSR) \
	X(page_faults_total, P_PAGE_FAULT) \
	X(shadow_page_role_mismatch_total, P_ROLE_MISMATCH) \
	X(fast_mmio_total, P_FAST_MMIO) \
	X(cr_reads_total, P_CR) \
	X(cr_writes_total, P_CR) \
	X(cr0_writes_total, P_CR) \
	X(cr3_writes_total, P_CR) \
	X(cr4_writes_total, P_CR) \
	X(cr8_writes_total, P_CR) \
	X(nested_vmexit_injected_total, P_NESTED_INJECT)

#define COUNTER_ENUM(name, probe) C_##name,
enum counter_id {
	COUNTERS(COUNTER_ENUM)
	C_COUNT
};
#undef COUNTER_ENUM

struct cpu_counters {
	u64 value[C_COUNT];
};
static DEFINE_PER_CPU(struct cpu_counters, counters);

/* Trace callbacks run with preemption disabled. Per-CPU increments avoid a
 * shared hot cache line; no allocation, formatting, or guest-memory access. */
#define COUNT(name) this_cpu_inc(counters.value[C_##name])

#ifdef HAVE_KVM_MMIO
static void probe_mmio(void *unused, int type, int len, u64 gpa, void *val)
{
	COUNT(mmio_total);
	switch (type) {
	case KVM_TRACE_MMIO_READ_UNSATISFIED:
		COUNT(mmio_read_requests_total);
		break;
	case KVM_TRACE_MMIO_READ:
		COUNT(mmio_read_completed_total);
		break;
	case KVM_TRACE_MMIO_WRITE:
		COUNT(mmio_writes_total);
		break;
	default:
		COUNT(mmio_unknown_total);
	}
}
#endif
#ifdef HAVE_KVM_EXIT
static void probe_exit(void *unused, struct kvm_vcpu *vcpu, u32 isa)
{
	COUNT(exits_total);
}
#endif
#ifdef HAVE_KVM_NESTED_VMENTER
static void probe_nested_vmenter(void *unused, u64 rip, u64 vmcb,
		u64 nested_rip, u32 int_ctl, u32 event_inj, bool tdp_enabled,
		u64 guest_tdp_pgd, u64 guest_cr3, u32 isa)
{
	COUNT(nested_vmenter_attempts_total);
}
#endif
#ifdef HAVE_KVM_NESTED_VMEXIT
static void probe_nested_vmexit(void *unused, struct kvm_vcpu *vcpu, u32 isa)
{
	COUNT(nested_vmexit_observed_total);
}
#endif
#ifdef HAVE_KVM_NESTED_VMENTER_FAILED
static void probe_nested_vmenter_failed(void *unused, const char *msg, u32 err)
{
	COUNT(nested_vmenter_failed_total);
}
#endif
#ifdef HAVE_KVM_MSR
/* Fixed MSR groups keep the index out of labels while separating the registers
 * most often relevant to virtualization research. Each access is counted in at
 * most one group; ungrouped MSRs appear only in the read/write totals. */
static void count_msr_group(u32 index)
{
	switch (index) {
	case MSR_EFER:
		COUNT(msr_efer_total);
		return;
	case MSR_IA32_SPEC_CTRL:
	case MSR_IA32_PRED_CMD:
	case MSR_IA32_FLUSH_CMD:
	case MSR_AMD64_VIRT_SPEC_CTRL:
		COUNT(msr_speculation_control_total);
		return;
	case MSR_IA32_FEAT_CTL:
	case MSR_VM_CR:
	case MSR_VM_HSAVE_PA:
		COUNT(msr_virtualization_control_total);
		return;
	case MSR_IA32_SYSENTER_CS:
	case MSR_IA32_SYSENTER_ESP:
	case MSR_IA32_SYSENTER_EIP:
	case MSR_STAR:
	case MSR_LSTAR:
	case MSR_CSTAR:
	case MSR_SYSCALL_MASK:
		COUNT(msr_syscall_entry_total);
		return;
	}
	/* VMX capability reporting MSRs form one architectural range. */
	if (index >= MSR_IA32_VMX_BASIC && index <= MSR_IA32_VMX_VMFUNC)
		COUNT(msr_virtualization_control_total);
}

static void probe_msr(void *unused, unsigned write, u32 ecx, u64 data,
		bool exception)
{
	COUNT(msr_total);
	if (write)
		COUNT(msr_writes_total);
	else
		COUNT(msr_reads_total);
	if (exception)
		COUNT(msr_exceptions_total);
	count_msr_group(ecx);
}
#endif
#ifdef HAVE_KVM_PAGE_FAULT
static void probe_page_fault(void *unused, struct kvm_vcpu *vcpu,
		u64 fault_address, u64 error_code)
{
	COUNT(page_faults_total);
}
#endif
#ifdef HAVE_KVM_SHADOW_PAGE_ROLE_MISMATCH
static void probe_shadow_page_role_mismatch(void *unused, u32 vm_pid,
		u32 vcpu_id, u64 gfn, u32 old_role, u32 new_role)
{
	COUNT(shadow_page_role_mismatch_total);
}
#endif

/* The probes below use the target's own TP_PROTO, emitted by the generator as
 * KVM_TEL_PROTO_<EVENT>. Their argument types differ between kernel releases
 * (for example kvm_nested_vmexit_inject's exit_code widened from __u32 to
 * __u64), so a hand-written list would break one target or the other. Count
 * only callbacks ignore all arguments; kvm_cr reads its arguments by the names
 * declared in the target source, so a renamed argument still fails to compile. */
#ifdef HAVE_KVM_FAST_MMIO
static void probe_fast_mmio(void *unused, KVM_TEL_PROTO_KVM_FAST_MMIO)
{
	COUNT(fast_mmio_total);
}
#endif
#ifdef HAVE_KVM_CR
static void probe_cr(void *unused, KVM_TEL_PROTO_KVM_CR)
{
	if (!rw) {
		COUNT(cr_reads_total);
		return;
	}
	COUNT(cr_writes_total);
	switch (cr) {
	case 0:
		COUNT(cr0_writes_total);
		break;
	case 3:
		COUNT(cr3_writes_total);
		break;
	case 4:
		COUNT(cr4_writes_total);
		break;
	case 8:
		COUNT(cr8_writes_total);
		break;
	}
}
#endif
#ifdef HAVE_KVM_NESTED_VMEXIT_INJECT
static void probe_nested_vmexit_inject(void *unused,
		KVM_TEL_PROTO_KVM_NESTED_VMEXIT_INJECT)
{
	COUNT(nested_vmexit_injected_total);
}
#endif

/* Typed wrappers preserve the kernel's register_trace callback type checks.
 * Never store an untyped callback and cast it into tracepoint_probe_register. */
#define PROBE_FUNCTIONS(name) \
	static int attach_##name(void) \
	{ \
		return register_trace_kvm_##name(probe_##name, NULL); \
	} \
	static void detach_##name(void) \
	{ \
		unregister_trace_kvm_##name(probe_##name, NULL); \
	}
#ifdef HAVE_KVM_MMIO
PROBE_FUNCTIONS(mmio)
#endif
#ifdef HAVE_KVM_EXIT
PROBE_FUNCTIONS(exit)
#endif
#ifdef HAVE_KVM_NESTED_VMENTER
PROBE_FUNCTIONS(nested_vmenter)
#endif
#ifdef HAVE_KVM_NESTED_VMEXIT
PROBE_FUNCTIONS(nested_vmexit)
#endif
#ifdef HAVE_KVM_NESTED_VMENTER_FAILED
PROBE_FUNCTIONS(nested_vmenter_failed)
#endif
#ifdef HAVE_KVM_MSR
PROBE_FUNCTIONS(msr)
#endif
#ifdef HAVE_KVM_PAGE_FAULT
PROBE_FUNCTIONS(page_fault)
#endif
#ifdef HAVE_KVM_SHADOW_PAGE_ROLE_MISMATCH
PROBE_FUNCTIONS(shadow_page_role_mismatch)
#endif
#ifdef HAVE_KVM_FAST_MMIO
PROBE_FUNCTIONS(fast_mmio)
#endif
#ifdef HAVE_KVM_CR
PROBE_FUNCTIONS(cr)
#endif
#ifdef HAVE_KVM_NESTED_VMEXIT_INJECT
PROBE_FUNCTIONS(nested_vmexit_inject)
#endif

struct probe {
	const char *name;
	int (*attach)(void);
	void (*detach)(void);
	bool attached;
};
#define PROBE(name) .attach = attach_##name, .detach = detach_##name
static struct probe probes[P_COUNT] = {
	[P_MMIO] = { .name = "mmio",
#ifdef HAVE_KVM_MMIO
		PROBE(mmio),
#endif
	},
	[P_EXIT] = { .name = "exit",
#ifdef HAVE_KVM_EXIT
		PROBE(exit),
#endif
	},
	[P_NESTED_ENTER] = { .name = "nested_vmenter",
#ifdef HAVE_KVM_NESTED_VMENTER
		PROBE(nested_vmenter),
#endif
	},
	[P_NESTED_EXIT] = { .name = "nested_vmexit",
#ifdef HAVE_KVM_NESTED_VMEXIT
		PROBE(nested_vmexit),
#endif
	},
	[P_NESTED_FAILED] = { .name = "nested_vmenter_failed",
#ifdef HAVE_KVM_NESTED_VMENTER_FAILED
		PROBE(nested_vmenter_failed),
#endif
	},
	[P_MSR] = { .name = "msr",
#ifdef HAVE_KVM_MSR
		PROBE(msr),
#endif
	},
	[P_PAGE_FAULT] = { .name = "page_fault",
#ifdef HAVE_KVM_PAGE_FAULT
		PROBE(page_fault),
#endif
	},
	[P_ROLE_MISMATCH] = { .name = "shadow_page_role_mismatch",
#ifdef HAVE_KVM_SHADOW_PAGE_ROLE_MISMATCH
		PROBE(shadow_page_role_mismatch),
#endif
	},
	[P_FAST_MMIO] = { .name = "fast_mmio",
#ifdef HAVE_KVM_FAST_MMIO
		PROBE(fast_mmio),
#endif
	},
	[P_CR] = { .name = "cr",
#ifdef HAVE_KVM_CR
		PROBE(cr),
#endif
	},
	[P_NESTED_INJECT] = { .name = "nested_vmexit_inject",
#ifdef HAVE_KVM_NESTED_VMEXIT_INJECT
		PROBE(nested_vmexit_inject),
#endif
	},
};

static const struct counter {
	const char *name;
	enum probe_id probe;
} counter_catalog[C_COUNT] = {
#define COUNTER_INFO(name, probe) [C_##name] = { #name, probe },
	COUNTERS(COUNTER_INFO)
#undef COUNTER_INFO
};

static u64 sum_counter(enum counter_id id)
{
	u64 sum = 0;
	int cpu;

	/* Include offline CPUs so CPU hotplug does not discard earlier counts.
	 * Aligned u64 reads are atomic on x86_64, but the CPU sum is approximate. */
	for_each_possible_cpu(cpu)
		sum += READ_ONCE(per_cpu(counters, cpu).value[id]);
	return sum;
}

/* Proc output happens at scrape time, outside the KVM event hot path. */
static int kvm_tel_show(struct seq_file *m, void *unused)
{
	int i;

	seq_puts(m, "schema 3\n");
	for (i = 0; i < P_COUNT; i++)
		seq_printf(m, "capability %s %u\n", probes[i].name,
			   probes[i].attached);
	for (i = 0; i < C_COUNT; i++)
		if (probes[counter_catalog[i].probe].attached)
			seq_printf(m, "counter %s %llu\n",
				   counter_catalog[i].name, sum_counter(i));
	seq_puts(m, "complete 1\n");
	return 0;
}

static int kvm_tel_open(struct inode *inode, struct file *file)
{
	return single_open(file, kvm_tel_show, NULL);
}

static const struct proc_ops kvm_tel_ops = {
	.proc_open = kvm_tel_open,
	.proc_read = seq_read,
	.proc_lseek = seq_lseek,
	.proc_release = single_release,
};

static void detach_probes(void)
{
	int i;

	for (i = P_COUNT - 1; i >= 0; i--)
		if (probes[i].attached) {
			probes[i].detach();
			probes[i].attached = false;
		}
	/* Callbacks must finish before module code or per-CPU storage can disappear. */
	tracepoint_synchronize_unregister();
}

static int __init kvm_tel_init(void)
{
	struct proc_dir_entry *entry;
	kgid_t group;
	int i, ret;

	/* Validate access settings before attaching anything, so a rejected
	 * parameter leaves no probe registered and needs no unwinding. */
	if (proc_mode != 0444 && proc_mode != 0440 && proc_mode != 0400) {
		pr_err("kvm_tel: proc_mode must be 0444, 0440 or 0400\n");
		return -EINVAL;
	}
	group = make_kgid(&init_user_ns, proc_gid);
	if (!gid_valid(group)) {
		pr_err("kvm_tel: invalid proc_gid %u\n", proc_gid);
		return -EINVAL;
	}

	for (i = 0; i < P_COUNT; i++) {
		if (!probes[i].attach)
			continue;
		ret = probes[i].attach();
		if (ret) {
			pr_err("kvm_tel: could not attach %s: %d\n",
			       probes[i].name, ret);
			goto fail;
		}
		probes[i].attached = true;
	}
	/* A readable snapshot must never advertise a half-attached probe set.
	 * The entry starts root-owned, so the group change only widens access
	 * to the configured group after creation. */
	entry = proc_create("kvm_tel", proc_mode, NULL, &kvm_tel_ops);
	if (!entry) {
		ret = -ENOMEM;
		goto fail;
	}
	proc_set_user(entry, GLOBAL_ROOT_UID, group);
	return 0;
fail:
	detach_probes();
	return ret;
}

static void __exit kvm_tel_exit(void)
{
	remove_proc_entry("kvm_tel", NULL);
	detach_probes();
}

module_init(kvm_tel_init);
module_exit(kvm_tel_exit);
MODULE_DESCRIPTION("kvm_tel: KVM aggregate event telemetry");
MODULE_LICENSE("GPL");
MODULE_VERSION("0.4.0");
