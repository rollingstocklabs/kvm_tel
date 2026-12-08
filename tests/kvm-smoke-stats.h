/* SPDX-License-Identifier: GPL-2.0 */
/* Included by the smoke VMM. Only scalar, unscaled KVM event counts and
 * VM peaks from this allowlist have defined interpretations in its output. */
#include <inttypes.h>
#include <stddef.h>

struct smoke_stat {
	const char *name;
	uint32_t type;
	bool found;
	off_t offset;
	uint64_t before;
};

static void read_stat_bytes(int fd, void *dst, size_t size, off_t offset)
{
	ssize_t n;
	do {
		n = pread(fd, dst, size, offset);
	} while (n < 0 && errno == EINTR);
	if (n < 0)
		fail_system_call("pread KVM statistics");
	require((size_t)n == size, "incomplete KVM statistics read");
}

static int start_stats(int owner, struct smoke_stat *stats, size_t count)
{
	struct kvm_stats_header header;
	int fd = ioctl(owner, KVM_GET_STATS_FD, 0);
	if (fd < 0)
		fail_system_call("KVM_GET_STATS_FD");
	read_stat_bytes(fd, &header, sizeof(header), 0);
	require(header.flags == 0 && header.name_size > 0 &&
		header.name_size <= 256 && header.num_desc <= 4096,
		"unsupported KVM statistics header");
	size_t stride = sizeof(struct kvm_stats_desc) + header.name_size;
	struct kvm_stats_desc *desc = malloc(stride);
	require(desc != NULL, "cannot allocate statistics descriptor");
	for (uint32_t i = 0; i < header.num_desc; i++) {
		read_stat_bytes(fd, desc, stride, (off_t)header.desc_offset + i * stride);
		require(memchr(desc->name, 0, header.name_size) != NULL,
			"unterminated KVM statistic name");
		for (size_t j = 0; j < count; j++) {
			struct smoke_stat *s = &stats[j];
			if (strcmp(desc->name, s->name) != 0)
				continue;
			require(!s->found && desc->flags == (s->type | KVM_STATS_UNIT_NONE)
				&& desc->exponent == 0 && desc->size == 1,
				"unexpected KVM statistic descriptor");
			s->found = true;
			s->offset = (off_t)header.data_offset + desc->offset;
			read_stat_bytes(fd, &s->before, sizeof(s->before), s->offset);
		}
	}
	free(desc);
	return fd;
}

static void finish_stats(int fd, const char *scope, struct smoke_stat *stats, size_t count)
{
	for (size_t i = 0; i < count; i++) {
		struct smoke_stat *s = &stats[i];
		if (!s->found) {
			printf("scope=%s stat=%s available=0\n", scope, s->name);
			continue;
		}
		uint64_t value;
		read_stat_bytes(fd, &value, sizeof(value), s->offset);
		if (s->type == KVM_STATS_TYPE_PEAK)
			printf("scope=%s stat=%s peak=%" PRIu64 "\n", scope, s->name, value);
		else {
			require(value >= s->before, "KVM statistic reset during run");
			printf("scope=%s stat=%s delta=%" PRIu64 "\n",
				scope, s->name, value - s->before);
		}
	}
	close(fd);
}
