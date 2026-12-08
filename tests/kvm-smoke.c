/* SPDX-License-Identifier: GPL-2.0
 * Exercise a predictable, benign KVM guest to validate telemetry end to end.
 * Each iteration writes and reads one unmapped MMIO address, writes one PIO
 * port, then halts. Run in a disposable KVM-capable test VM. This is neither an
 * exploit workload nor a performance benchmark representative of normal guests.
 */
#include <errno.h>
#include <fcntl.h>
#include <linux/kvm.h>
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/ioctl.h>
#include <sys/mman.h>
#include <unistd.h>

#define GUEST_MEMORY_SIZE 4096
#define MMIO_ADDRESS 0x8000
#define PIO_PORT 0x80
#define DEFAULT_ITERATIONS 1000
#define MAX_ITERATIONS 1000000

struct guest {
	int kvm_fd;
	int vm_fd;
	int vcpu_fd;
	unsigned char *memory;
	struct kvm_run *run;
	size_t run_size;
};

struct exit_counts {
	unsigned mmio_writes;
	unsigned mmio_reads;
	unsigned pio_writes;
	unsigned halts;
};

static void fail_system_call(const char *operation)
{
	perror(operation);
	exit(EXIT_FAILURE);
}

/* Unlike assert(), checks and the operations they protect survive -DNDEBUG. */
static void require(bool condition, const char *message)
{
	if (!condition) {
		fprintf(stderr, "kvm-smoke: %s\n", message);
		exit(EXIT_FAILURE);
	}
}

#include "kvm-smoke-stats.h"

static unsigned parse_iterations(int argc, char **argv)
{
	char *end;
	unsigned long iterations;
	const char *digit;

	if (argc == 1)
		return DEFAULT_ITERATIONS;

	require(argc == 2, "usage: kvm-smoke [--stats] [iterations: 1..1000000]");
	require(argv[1][0] != '\0', "iteration count must not be empty");
	for (digit = argv[1]; *digit; digit++)
		require(*digit >= '0' && *digit <= '9',
			"iteration count must contain decimal digits only");

	errno = 0;
	iterations = strtoul(argv[1], &end, 10);
	require(errno == 0 && *end == '\0' && iterations >= 1 &&
		iterations <= MAX_ITERATIONS,
		"iteration count must be between 1 and 1000000");
	return (unsigned)iterations;
}

static struct guest create_guest(void)
{
	struct guest guest;
	struct kvm_sregs segments;
	struct kvm_userspace_memory_region region;
	int api_version;
	int run_size;

	/* 16-bit x86 instructions, with all addresses below the real-mode limit. */
	static const unsigned char code[] = {
#ifdef KVM_TEL_MSR_SMOKE
		/* Read guest EFER and write its unchanged value back. */
		0x66, 0xb9, 0x80, 0x00, 0x00, 0xc0, /* mov ecx, 0xc0000080 */
		0x0f, 0x32,       /* rdmsr */
		0x0f, 0x30,       /* wrmsr */
#endif
		0xb8, 0x34, 0x12, /* mov ax, 0x1234 */
		0xa3, 0x00, 0x80, /* mov [0x8000], ax: MMIO write */
		0xa1, 0x00, 0x80, /* mov ax, [0x8000]: MMIO read */
		0xe7, 0x80,       /* out 0x80, ax: PIO write */
		0xf4,             /* hlt */
	};

	guest.kvm_fd = open("/dev/kvm", O_RDWR | O_CLOEXEC);
	if (guest.kvm_fd < 0)
		fail_system_call("open /dev/kvm");

	api_version = ioctl(guest.kvm_fd, KVM_GET_API_VERSION, 0);
	require(api_version == KVM_API_VERSION, "unsupported KVM API version");
	guest.vm_fd = ioctl(guest.kvm_fd, KVM_CREATE_VM, 0);
	if (guest.vm_fd < 0)
		fail_system_call("KVM_CREATE_VM");

	/* Map only the code page. The access at 0x8000 must exit as MMIO. */
	guest.memory = mmap(NULL, GUEST_MEMORY_SIZE, PROT_READ | PROT_WRITE,
			    MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);
	if (guest.memory == MAP_FAILED)
		fail_system_call("mmap guest memory");
	memcpy(guest.memory, code, sizeof(code));

	memset(&region, 0, sizeof(region));
	region.memory_size = GUEST_MEMORY_SIZE;
	region.userspace_addr = (uintptr_t)guest.memory;
	if (ioctl(guest.vm_fd, KVM_SET_USER_MEMORY_REGION, &region) < 0)
		fail_system_call("KVM_SET_USER_MEMORY_REGION");

	guest.vcpu_fd = ioctl(guest.vm_fd, KVM_CREATE_VCPU, 0);
	if (guest.vcpu_fd < 0)
		fail_system_call("KVM_CREATE_VCPU");
	run_size = ioctl(guest.kvm_fd, KVM_GET_VCPU_MMAP_SIZE, 0);
	if (run_size < 0)
		fail_system_call("KVM_GET_VCPU_MMAP_SIZE");
	require((size_t)run_size >= sizeof(struct kvm_run), "invalid KVM run mapping size");
	guest.run_size = (size_t)run_size;
	guest.run = mmap(NULL, guest.run_size, PROT_READ | PROT_WRITE,
			 MAP_SHARED, guest.vcpu_fd, 0);
	if (guest.run == MAP_FAILED)
		fail_system_call("mmap KVM run state");

	if (ioctl(guest.vcpu_fd, KVM_GET_SREGS, &segments) < 0)
		fail_system_call("KVM_GET_SREGS");
	segments.cs.base = 0;
	segments.cs.selector = 0;
	segments.ds.base = 0;
	segments.ds.selector = 0;
	if (ioctl(guest.vcpu_fd, KVM_SET_SREGS, &segments) < 0)
		fail_system_call("KVM_SET_SREGS");

	return guest;
}

static void run_iteration(struct guest *guest, struct exit_counts *counts)
{
	struct kvm_regs registers = { .rip = 0, .rflags = 2 };
	unsigned exits;
	int result;

	if (ioctl(guest->vcpu_fd, KVM_SET_REGS, &registers) < 0)
		fail_system_call("KVM_SET_REGS");

	/* Four exits are expected. Bound unexpected repeated exits to avoid a hang. */
	for (exits = 0; exits < 16; exits++) {
		do {
			result = ioctl(guest->vcpu_fd, KVM_RUN, 0);
		} while (result < 0 && errno == EINTR);
		if (result < 0)
			fail_system_call("KVM_RUN");

		switch (guest->run->exit_reason) {
		case KVM_EXIT_MMIO:
			require(guest->run->mmio.phys_addr == MMIO_ADDRESS &&
				guest->run->mmio.len == 2, "unexpected MMIO address or width");
			if (guest->run->mmio.is_write) {
				counts->mmio_writes++;
			} else {
				counts->mmio_reads++;
				/* KVM completes the read on the next KVM_RUN call. */
				guest->run->mmio.data[0] = 0x34;
				guest->run->mmio.data[1] = 0x12;
			}
			break;
		case KVM_EXIT_IO:
			require(guest->run->io.port == PIO_PORT &&
				guest->run->io.direction == KVM_EXIT_IO_OUT &&
				guest->run->io.size == 2 && guest->run->io.count == 1,
				"unexpected PIO port, direction or width");
			counts->pio_writes++;
			break;
		case KVM_EXIT_HLT:
			counts->halts++;
			return;
		default:
			fprintf(stderr, "kvm-smoke: unexpected KVM exit %u\n",
				guest->run->exit_reason);
			exit(EXIT_FAILURE);
		}
	}
	require(false, "guest failed to halt within the exit limit");
}

static void destroy_guest(struct guest *guest)
{
	munmap(guest->run, guest->run_size);
	close(guest->vcpu_fd);
	close(guest->vm_fd);
	munmap(guest->memory, GUEST_MEMORY_SIZE);
	close(guest->kvm_fd);
}

int main(int argc, char **argv)
{
	bool stats_requested = argc > 1 && strcmp(argv[1], "--stats") == 0;
	if (stats_requested) {
		argc--;
		argv++;
	}
	unsigned iterations = parse_iterations(argc, argv);
	struct guest guest = create_guest();
	struct exit_counts counts = { 0 };
	unsigned iteration;

	/* Peaks report the VM's maximum. The cumulative MMU counters bracket the
	 * reclaim and zap activity that shadow-MMU research (for example the
	 * Zapscape and Januscape fixes) depends on; a direct-EPT/NPT benign guest
	 * normally leaves them at zero, which is still a recorded observation. */
	struct smoke_stat vm_stats[] = {
		{ .name = "max_mmu_rmap_size", .type = KVM_STATS_TYPE_PEAK },
		{ .name = "max_mmu_page_hash_collisions", .type = KVM_STATS_TYPE_PEAK },
		{ .name = "mmu_shadow_zapped" },
		{ .name = "mmu_recycled" },
		{ .name = "mmu_cache_miss" },
	};
	struct smoke_stat vcpu_stats[] = {
		{ .name = "exits" }, { .name = "io_exits" }, { .name = "mmio_exits" },
		{ .name = "pf_taken" }, { .name = "pf_fixed" }, { .name = "pf_guest" },
	};
	size_t vm_count = sizeof(vm_stats) / sizeof(vm_stats[0]);
	size_t vcpu_count = sizeof(vcpu_stats) / sizeof(vcpu_stats[0]);
	int vm_stats_fd = -1, vcpu_stats_fd = -1;
	if (stats_requested) {
		int cap = ioctl(guest.kvm_fd, KVM_CHECK_EXTENSION, KVM_CAP_BINARY_STATS_FD);
		if (cap < 0)
			fail_system_call("KVM_CHECK_EXTENSION");
		/* KVM names this VM's debugfs directory, and the exporter's
		 * per-VM vm label, "<creating pid>-<VM descriptor>". */
		printf("scope=vm debugfs_name=%ld-%d\n", (long)getpid(), guest.vm_fd);
		if (cap) {
			vm_stats_fd = start_stats(guest.vm_fd, vm_stats, vm_count);
			vcpu_stats_fd = start_stats(guest.vcpu_fd, vcpu_stats, vcpu_count);
		} else {
			puts("stats_available=0");
		}
	}

	for (iteration = 0; iteration < iterations; iteration++)
		run_iteration(&guest, &counts);

	/* Guest exits are deterministic; host telemetry may also count other VMs. */
	require(counts.mmio_writes == iterations && counts.mmio_reads == iterations &&
		counts.pio_writes == iterations && counts.halts == iterations,
		"guest exit counts did not match the requested iterations");
	printf("runs=%u mmio_writes=%u mmio_reads=%u pio=%u hlt=%u\n",
	       iterations, counts.mmio_writes, counts.mmio_reads,
	       counts.pio_writes, counts.halts);
	if (vm_stats_fd >= 0) {
		finish_stats(vm_stats_fd, "vm", vm_stats, vm_count);
		finish_stats(vcpu_stats_fd, "vcpu", vcpu_stats, vcpu_count);
	}
	destroy_guest(&guest);
	return EXIT_SUCCESS;
}
