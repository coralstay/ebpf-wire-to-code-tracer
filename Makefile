# SPDX-License-Identifier: GPL-2.0
# ==============================================================================
# Makefile — Kernel-Style BPF & Skeleton Build Harness
# Modeled after tools/testing/selftests/bpf/Makefile
# Target Architecture: aarch64 (Rocky Linux 9.8 5.14.0-687.10.1.el9_8.0.1.aarch64)
# ==============================================================================

CC ?= clang
CXX ?= clang++
BPFTOOL ?= $(shell command -v bpftool 2>/dev/null || for p in /usr/sbin/bpftool /sbin/bpftool /usr/bin/bpftool /usr/local/sbin/bpftool; do if [ -x "$$p" ]; then echo "$$p"; break; fi; done)

# 원격 테스트 가상 머신: 저장소 이름과 동일한 SSH 호스트명(ebpf-wire-to-code-tracer)과 작업 디렉터리
VM_HOST ?= ebpf-wire-to-code-tracer
VM_DIR ?= ebpf-wire-to-code-tracer

# Use LLVM Clang with BPF backend support if available (e.g. Homebrew LLVM on macOS or distro clang on Linux)
CLANG_BPF := $(shell if [ -x "/opt/homebrew/opt/llvm/bin/clang" ]; then echo "/opt/homebrew/opt/llvm/bin/clang"; else command -v clang 2>/dev/null || echo clang; fi)

UNAME_S := $(shell uname -s)
DETECTED_ARCH := $(shell uname -m | sed 's/x86_64/x86/;s/amd64/x86/;s/aarch64/arm64/;s/arm64/arm64/;s/riscv64/riscv/;s/ppc64le/powerpc/')
ARCH ?= $(DETECTED_ARCH)
TARGET_ARCH ?= -D__TARGET_ARCH_$(ARCH)

ROOT_DIR := $(shell pwd)
REF_BTF_DIR := $(ROOT_DIR)/ref/local/rocky9.8-kernel-5.14.0-687.10.1.el9_8.0.1/btf-and-headers
ifeq ($(ARCH),arm64)
VMLINUX_DIR := $(if $(wildcard $(REF_BTF_DIR)/vmlinux.h),$(REF_BTF_DIR),$(ROOT_DIR))
else
VMLINUX_DIR := $(ROOT_DIR)
endif
VMLINUX_H := $(VMLINUX_DIR)/vmlinux.h

BPF_CFLAGS := -target bpf -std=gnu17 -mcpu=v3 $(TARGET_ARCH) -DKRAY_BPF_CORE -O2 -g \
              -I$(ROOT_DIR) -I$(VMLINUX_DIR) $(BPF_EXTRA_CFLAGS) -Wframe-larger-than=320 -Wall -Werror

ifeq ($(UNAME_S),Darwin)
    DYLIB_EXT := dylib
    SHLIB_FLAGS := -dynamiclib
    LINUX_BINS :=
else
    DYLIB_EXT := so
    SHLIB_FLAGS := -shared
    LINUX_BINS := tracer_daemon test_progs
endif

.PHONY: all clean bpf skeleton test test-offline test-standalone vmtest vmtest-load help install install-cli install-daemon uninstall release-dist

KRAY_DAEMON_VERSION ?= 2.0.4
KRAY_DAEMON_CFLAGS ?= -fstack-protector-strong -D_FORTIFY_SOURCE=2 -Wformat -Wformat-security -fPIE -pie -Wl,-z,noexecstack -Wl,-z,relro,-z,now
LIBBPF_LDFLAGS ?= -lbpf -lelf -lz

PREFIX ?= /usr/local
BINDIR := $(DESTDIR)$(PREFIX)/bin
LIBDIR := $(DESTDIR)$(PREFIX)/lib/kray
COMPDIR_ZSH := $(DESTDIR)$(PREFIX)/share/zsh/site-functions
COMPDIR_BASH := $(DESTDIR)$(PREFIX)/share/bash-completion/completions
COMPDIR_FISH := $(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d

PROGS_SRCS := $(wildcard progs/*.h) $(wildcard progs/*.bpf.c)
DAEMON_SRCS := $(sort $(wildcard daemon/*.c))
DAEMON_OBJS := $(DAEMON_SRCS:.c=.o)
DAEMON_HDRS := $(wildcard daemon/*.h)
DAEMON_COMPILE_FLAGS := $(filter-out -pie -Wl%,$(KRAY_DAEMON_CFLAGS))
DAEMON_LINK_FLAGS := $(filter -pie -Wl%,$(KRAY_DAEMON_CFLAGS))
SIM_SRCS := tests/native/kernel_sim_harness.c daemon/daemon_perfmap_parse.c daemon/daemon_perfmap.c daemon/daemon_perfmap_lru.c

all: bpf mock-binaries sim-lib $(LINUX_BINS)

bpf: tracer_kernel_bpf.o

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

tracer_kernel_bpf.o: progs/tracer_kernel.c progs/kray_bpf_core_compat.h $(PROGS_SRCS) $(VMLINUX_H)
	$(MAKE) -C progs all
	@if [ -n "$(BPFTOOL)" ] && { [ -x "$(BPFTOOL)" ] || command -v "$(BPFTOOL)" >/dev/null 2>&1; }; then \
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
	@if [ -n "$(BPFTOOL)" ] && { [ -x "$(BPFTOOL)" ] || command -v "$(BPFTOOL)" >/dev/null 2>&1; }; then \
		$(BPFTOOL) gen skeleton $< > tracer_kernel.skel.h && \
		echo "Generated BPF Skeleton: tracer_kernel.skel.h"; \
	else \
		echo "Notice: bpftool not installed locally on macOS host. Run 'make vmtest-skeleton' to generate on target Rocky 9.8 VM."; \
	fi

tracer_kernel.skel.h: tracer_kernel_bpf.o
	$(BPFTOOL) gen skeleton $< > $@

progs-skeletons:
	$(MAKE) -C progs all

daemon/%.o: daemon/%.c tracer_kernel.skel.h $(DAEMON_HDRS) $(PROGS_SRCS)
	$(CC) -std=gnu17 -O2 -g -Wall -Werror -DKRAY_DAEMON_VERSION=\"$(KRAY_DAEMON_VERSION)\" -I$(ROOT_DIR) $(DAEMON_COMPILE_FLAGS) -c $< -o $@

tracer_daemon: $(DAEMON_OBJS)
	$(CC) $(DAEMON_LINK_FLAGS) $(DAEMON_OBJS) $(LIBBPF_LDFLAGS) -o $@

test_progs: tests/native/test_progs.c tracer_kernel.skel.h progs-skeletons
	$(CC) -std=gnu17 -O2 -g -Wall -Werror -I$(ROOT_DIR) $< $(LIBBPF_LDFLAGS) -lpthread -o $@

mock-binaries: libcrypto_mock.so mock_server

libcrypto_mock.so: tests/native/libcrypto_mock.cpp
	$(CXX) -std=c++17 -g -O0 -fno-inline -fno-omit-frame-pointer -Wall -Werror -fPIC -shared $< -o $@
	strip -x $@

mock_server: tests/native/mock_server.cpp
	$(CXX) -std=c++17 -g -O0 -fno-inline -fno-omit-frame-pointer -Wall -Werror -pthread $< -ldl -o $@

sim-lib: libtracer_kernel_sim.$(DYLIB_EXT)

libtracer_kernel_sim.$(DYLIB_EXT): $(SIM_SRCS) progs/tracer_kernel.c tests/native/mock_bpf_runtime.h daemon/daemon_hist.h daemon/daemon_perfmap.h daemon/daemon_perfmap_parse.h $(PROGS_SRCS)
	$(CC) -std=gnu17 -O2 -Wall -Werror -I$(ROOT_DIR) -fPIC $(SHLIB_FLAGS) $(SIM_SRCS) -o $@

test-offline: sim-lib mock-binaries
	PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest \
		tests/test_unit_abi_proto_symbolicator.py \
		tests/test_unit_runtime_gateway_correlator.py \
		tests/test_unit_transport_and_sla.py \
		tests/test_round5_security_regressions.py \
		tests/test_property_and_regression.py \
		tests/test_cli_installable.py \
		tests/test_showcase_site.py \
		tests/test_phase1_mn_and_stack.py \
		tests/test_advanced_quality.py \
		tests/test_failure_conditions.py \
		tests/test_audit_remediations.py -v

test-standalone: sim-lib mock-binaries
	PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test_failure_conditions.py
	PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test_live_packets.py
	PYTHONDONTWRITEBYTECODE=1 python3 -B tests/test_verification_suite.py

test: all test-standalone
	PYTHONDONTWRITEBYTECODE=1 python3 -B -m unittest discover -s tests -p "test_*.py" -v

vmtest:
	./bin/kray run-all

vmtest-load:
	./bin/kray claims

vmtest-skeleton:
	./bin/kray build

vmtest-progs:
	./bin/kray selftest

vmtest-trace:
	./bin/kray trace --demo -d 3

vmtest-daemon:
	./bin/kray trace --demo -d 3

install-cli:
	install -d "$(BINDIR)" "$(LIBDIR)/kray" "$(COMPDIR_ZSH)" "$(COMPDIR_BASH)" "$(COMPDIR_FISH)"
	rm -rf "$(LIBDIR)/kray"
	mkdir -p "$(LIBDIR)/kray"
	cp -R kray/. "$(LIBDIR)/kray/"
	find "$(LIBDIR)/kray" -type d -name "__pycache__" -exec rm -rf {} + 2>/dev/null || true
	find "$(LIBDIR)/kray" -type f -name "*.bak" -delete 2>/dev/null || true
	install -m 0755 bin/kray "$(BINDIR)/kray"
	"$(BINDIR)/kray" completion zsh > "$(COMPDIR_ZSH)/_kray"
	"$(BINDIR)/kray" completion bash > "$(COMPDIR_BASH)/kray"
	"$(BINDIR)/kray" completion fish > "$(COMPDIR_FISH)/kray.fish"
	@echo "[+] Installed kray CLI to $(BINDIR) (lib: $(LIBDIR))"

install-daemon:
ifeq ($(UNAME_S),Linux)
	$(MAKE) tracer_daemon
	install -d "$(BINDIR)"
	install -m 0755 tracer_daemon "$(BINDIR)/kray-daemon"
	ln -sf kray-daemon "$(BINDIR)/tracer_daemon"
	@echo "[+] Installed CO-RE eBPF daemon to $(BINDIR)/kray-daemon (alias: tracer_daemon)"
else
	@echo "[*] Skipping Linux CO-RE eBPF daemon build on $(UNAME_S) (use 'kray --host <linux-host> trace ...')"
endif

install: install-cli install-daemon

release-dist:
ifeq ($(UNAME_S),Linux)
	$(MAKE) tracer_daemon
endif
	python3 scripts/package_release.py --out-dir dist

uninstall:
	rm -f "$(BINDIR)/kray" "$(BINDIR)/krayctl" "$(BINDIR)/kray-daemon" "$(BINDIR)/tracer_daemon"
	rm -rf "$(LIBDIR)"
	rm -f "$(COMPDIR_ZSH)/_kray" "$(COMPDIR_BASH)/kray" "$(DESTDIR)$(PREFIX)/share/fish/vendor_completions.d/kray.fish"
	@echo "[+] Uninstalled kray from $(DESTDIR)$(PREFIX)"

clean:
	rm -f tracer_kernel_bpf.o tracer_kernel.skel.h vmlinux.h vmlinux.h.tmp
	rm -f libcrypto_mock.so mock_server
	rm -f libtracer_kernel_sim.dylib libtracer_kernel_sim.so
	rm -f test_progs tracer_daemon daemon/*.o progs/*.skel.h progs/*.o
	rm -rf *.dSYM .pytest_cache __pycache__ 2>/dev/null || sudo -n rm -rf *.dSYM .pytest_cache __pycache__ 2>/dev/null || true
