# SPDX-License-Identifier: Dual MIT/GPL
# CyroWall Phase 08 — CO-RE eBPF telemetry build & ADR-009 license verification
#
# Prerequisites on Fedora Workstation / VM:
#   sudo dnf install clang llvm bpftool libbpf-devel
#
# Output:
#   build/cyrowall_telemetry.bpf.o (Dual MIT/GPL CO-RE ELF object)

CLANG        ?= clang
BPFTOOL      ?= bpftool
LLVM_OBJCOPY ?= llvm-objcopy
VMLINUX_BTF  ?= /sys/kernel/btf/vmlinux
ARCH         ?= $(shell uname -m | sed 's/x86_64/x86/;s/aarch64/arm64/')

BUILD_DIR    := build
VMLINUX_H    := $(BUILD_DIR)/vmlinux.h
BPF_OBJ      := $(BUILD_DIR)/cyrowall_telemetry.bpf.o

CFLAGS := -O2 -g -Wall -Wextra -Werror \
          -target bpf -D__TARGET_ARCH_$(ARCH) \
          -I$(BUILD_DIR) -I.

.PHONY: all clean check-license

all: $(BPF_OBJ) check-license

$(BUILD_DIR):
	mkdir -p $(BUILD_DIR)

$(VMLINUX_H): $(VMLINUX_BTF) | $(BUILD_DIR)
	$(BPFTOOL) btf dump file $(VMLINUX_BTF) format c > $@

$(BPF_OBJ): cyrowall_telemetry.bpf.c cyrowall_abi.h $(VMLINUX_H)
	$(CLANG) $(CFLAGS) -c cyrowall_telemetry.bpf.c -o $@

check-license: $(BPF_OBJ)
	@LICENSE_STR=$$(readelf -p license $(BPF_OBJ) 2>/dev/null | grep -o 'Dual MIT/GPL' || true); \
	if [ "$$LICENSE_STR" != "Dual MIT/GPL" ]; then \
		echo "ERROR: BPF object license section does not match ADR-009 ('Dual MIT/GPL')" >&2; \
		exit 1; \
	fi
	@echo "OK: $(BPF_OBJ) license verified as 'Dual MIT/GPL' (ADR-009)"

clean:
	rm -rf $(BUILD_DIR)
