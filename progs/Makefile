# SPDX-License-Identifier: GPL-2.0
# ==============================================================================
# progs/Makefile — Micro-BPF Modules & Skeletons Build
# Modeled after tools/testing/selftests/bpf/Makefile
# Target Architecture: aarch64 (Rocky Linux 9.8 5.14.0-687.10.1.el9_8.0.1.aarch64)
# ==============================================================================

CLANG ?= $(shell if [ -x "/opt/homebrew/opt/llvm/bin/clang" ]; then echo "/opt/homebrew/opt/llvm/bin/clang"; else command -v clang 2>/dev/null || echo clang; fi)
BPFTOOL ?= $(shell command -v bpftool 2>/dev/null || for p in /usr/sbin/bpftool /sbin/bpftool /usr/bin/bpftool /usr/local/sbin/bpftool; do if [ -x "$$p" ]; then echo "$$p"; break; fi; done)
UNAME_S := $(shell uname -s)
DETECTED_ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/amd64/x86/;s/aarch64/arm64/;s/arm64/arm64/;s/riscv64/riscv/;s/ppc64le/powerpc/')
ARCH ?= $(DETECTED_ARCH)
TARGET_ARCH ?= -D__TARGET_ARCH_$(ARCH)

ROOT_DIR := ..
REF_BTF_DIR := $(ROOT_DIR)/ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/btf-and-headers
ifeq ($(ARCH),arm64)
VMLINUX_DIR := $(if $(wildcard $(REF_BTF_DIR)/vmlinux.h),$(REF_BTF_DIR),$(ROOT_DIR))
else
VMLINUX_DIR := $(ROOT_DIR)
endif
VMLINUX_H := $(VMLINUX_DIR)/vmlinux.h

BPF_CFLAGS := -target bpf -mcpu=v3 $(TARGET_ARCH) -DKRAY_BPF_CORE -O2 -g \
              -I$(ROOT_DIR) -I$(VMLINUX_DIR) $(BPF_EXTRA_CFLAGS) -Wframe-larger-than=320 -Wall -Werror

SRCS := tracer_l2_xdp.bpf.c tracer_l3_ip.bpf.c tracer_l4_tcp.bpf.c tracer_l5_syscall.bpf.c tracer_l6_sched.bpf.c tracer_l7_uprobe.bpf.c
OBJS := $(SRCS:.bpf.c=.bpf.o)
SKELS := $(SRCS:.bpf.c=.skel.h)

.PHONY: all clean skeletons

all: $(OBJS) $(SKELS) tracer_modular_combined.bpf.o

skeletons: $(SKELS)

$(ROOT_DIR)/vmlinux.h:
	@if [ ! -r /sys/kernel/btf/vmlinux ]; then \
		echo "Error: Neither $(REF_BTF_DIR)/vmlinux.h nor /sys/kernel/btf/vmlinux is readable." >&2; \
		echo "Hint: Run on a BTF-enabled Linux 5.15+ (or RHEL/Rocky 9 5.14+ backport) kernel (CONFIG_DEBUG_INFO_BTF=y) or provide REF_BTF_DIR." >&2; \
		exit 1; \
	fi
	@if [ -z "$(BPFTOOL)" ] || { [ ! -x "$(BPFTOOL)" ] && ! command -v "$(BPFTOOL)" >/dev/null 2>&1; }; then \
		echo "Error: bpftool not found; cannot generate vmlinux.h from /sys/kernel/btf/vmlinux." >&2; \
		exit 1; \
	fi
	$(BPFTOOL) btf dump file /sys/kernel/btf/vmlinux format c > $@.tmp && mv $@.tmp $@
	@echo "Generated CO-RE BTF header from running kernel: $@"

tracer_modular_combined.bpf.o: $(OBJS)
	@if [ -n "$(BPFTOOL)" ] && { [ -x "$(BPFTOOL)" ] || command -v "$(BPFTOOL)" >/dev/null 2>&1; }; then \
		$(BPFTOOL) gen object $@ $(OBJS) && echo "Linked combined modular BPF object: $@"; \
	fi

HEADERS := kray_common.h kray_abi.h kray_maps.h kray_always_on.h kray_bpf_core_compat.h

%.bpf.o: %.bpf.c $(HEADERS) $(VMLINUX_H)
	$(CLANG) $(BPF_CFLAGS) -c $< -o $@

%.skel.h: %.bpf.o
	@if [ -n "$(BPFTOOL)" ] && { [ -x "$(BPFTOOL)" ] || command -v "$(BPFTOOL)" >/dev/null 2>&1; }; then \
		$(BPFTOOL) gen skeleton $< > $@ && echo "Generated skeleton: $@"; \
	fi

clean:
	rm -f *.bpf.o *.skel.h
