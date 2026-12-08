/* SPDX-License-Identifier: GPL-2.0
 * Run the normal benign smoke guest with a guest EFER read and unchanged write
 * in every iteration, exercising KVM's MSR tracepoint on supported kernels.
 */
#define KVM_TEL_MSR_SMOKE
#include "kvm-smoke.c"
