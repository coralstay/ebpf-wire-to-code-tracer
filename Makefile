# SPDX-License-Identifier: GPL-2.0
# ==============================================================================
# Makefile — Kernel-Style BPF & Skeleton Build Harness
# Modeled after tools/testing/selftests/bpf/Makefile
# Target Architecture: aarch64 (Rocky Linux 9.8 5.14.0-687.10.1.el9_8.0.1.aarch64)
# ==============================================================================

CC ?= clang
CXX ?= clang++
BPFTOOL ?= /usr/sbin/bpftool

# 원격 테스트 VM: ssh 호스트 별칭과 VM 안의 작업 디렉터리(원격 홈 기준 상대 경로)
VM_HOST ?= ebpf-vm
VM_DIR ?= ebpf-wire-to-code-tracer

# Use LLVM Clang with BPF backend support if available (e.g. Homebrew LLVM on macOS or distro clang on Linux)
CLANG_BPF := $(shell if [ -x "/opt/homebrew/opt/llvm/bin/clang" ]; then echo "/opt/homebrew/opt/llvm/bin/clang"; else which clang; fi)

ARCH ?= arm64
TARGET_ARCH ?= -D__TARGET_ARCH_$(ARCH)

ROOT_DIR := $(shell pwd)
REF_BTF_DIR := $(ROOT_DIR)/references/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/btf-and-headers

BPF_CFLAGS := -target bpf -mcpu=v3 $(TARGET_ARCH) -DKRAY_BPF_CORE -O2 -g \
              -I$(ROOT_DIR) -I$(REF_BTF_DIR) -Wall -Werror

UNAME_S := $(shell uname -s)
ifeq ($(UNAME_S),Darwin)
    DYLIB_EXT := dylib
    SHLIB_FLAGS := -dynamiclib
    LINUX_BINS :=
else
    DYLIB_EXT := so
    SHLIB_FLAGS := -shared
    LINUX_BINS := tracer_daemon test_progs
endif

.PHONY: all clean bpf skeleton test vmtest vmtest-load help

PROGS_SRCS := progs/kray_common.h $(wildcard progs/*.bpf.c)

all: bpf mock-binaries sim-lib $(LINUX_BINS)

bpf: tracer_kernel_bpf.o

tracer_kernel_bpf.o: tracer_kernel.c kray_bpf_core_compat.h $(PROGS_SRCS)
	$(MAKE) -C progs all
	@if [ -x "$(BPFTOOL)" ]; then \
		$(BPFTOOL) gen object $@ \
			progs/tracer_l2_xdp.bpf.o \
			progs/tracer_l3_ip.bpf.o \
			progs/tracer_l4_tcp.bpf.o \
			progs/tracer_l5_syscall.bpf.o \
			progs/tracer_l6_sched.bpf.o \
			progs/tracer_l7_uprobe.bpf.o && \
		echo "Linked Unified BPF Object: $@"; \
	else \
		$(CLANG_BPF) $(BPF_CFLAGS) -c $< -o $@ && \
		echo "Compiled BPF Object: $@"; \
	fi

skeleton: tracer_kernel_bpf.o
	@if [ -x "$(BPFTOOL)" ]; then \
		$(BPFTOOL) gen skeleton $< > tracer_kernel.skel.h && \
		echo "Generated BPF Skeleton: tracer_kernel.skel.h"; \
	else \
		echo "Notice: bpftool not installed locally on macOS host. Run 'make vmtest-skeleton' to generate on target Rocky 9.8 VM."; \
	fi

tracer_kernel.skel.h: tracer_kernel_bpf.o
	$(BPFTOOL) gen skeleton $< > $@

progs-skeletons:
	$(MAKE) -C progs all

tracer_daemon: tracer_daemon.c tracer_kernel.skel.h daemon/daemon_types.h daemon/daemon_preflight.h daemon/daemon_sweeper.h daemon/daemon_formatter.h $(PROGS_SRCS)
	$(CC) -O2 -g -Wall -Werror $< -lbpf -lelf -lz -o $@

test_progs: test_progs.c tracer_kernel.skel.h progs-skeletons
	$(CC) -O2 -g -Wall -Werror $< -lbpf -lelf -lz -lpthread -o $@

mock-binaries: libcrypto_mock.so mock_server

libcrypto_mock.so: libcrypto_mock.cpp
	$(CXX) -std=c++17 -g -O0 -fno-inline -fno-omit-frame-pointer -Wall -Werror -fPIC -shared $< -o $@
	strip -x $@

mock_server: mock_server.cpp
	$(CXX) -std=c++17 -g -O0 -fno-inline -fno-omit-frame-pointer -Wall -Werror -pthread $< -ldl -o $@

sim-lib: libtracer_kernel_sim.$(DYLIB_EXT)

libtracer_kernel_sim.$(DYLIB_EXT): kernel_sim_harness.c tracer_kernel.c mock_bpf_runtime.h $(PROGS_SRCS)
	$(CC) -std=gnu11 -O2 -Wall -Werror -fPIC $(SHLIB_FLAGS) $< -o $@

test: all
	python3 test_verification_suite.py -v

vmtest:
	./krayctl run-all

vmtest-load:
	./krayctl claims

vmtest-skeleton:
	./krayctl build

vmtest-progs:
	./krayctl selftest

vmtest-trace:
	./krayctl trace

vmtest-daemon:
	./krayctl trace

install:
	./krayctl install

uninstall:
	./krayctl uninstall

clean:
	rm -f tracer_kernel_bpf.o tracer_kernel.skel.h
	rm -f libcrypto_mock.so mock_server
	rm -f libtracer_kernel_sim.dylib libtracer_kernel_sim.so
	rm -f test_progs tracer_daemon progs/*.skel.h progs/*.o
	rm -rf *.dSYM .pytest_cache __pycache__ 2>/dev/null || sudo -n rm -rf *.dSYM .pytest_cache __pycache__ 2>/dev/null || true
