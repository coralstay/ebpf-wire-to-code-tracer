/* SPDX-License-Identifier: GPL-2.0 */
/*
 * ==============================================================================
 * daemon/daemon_elf_ehframe.h — Umbrella for ELF Symbols, DWARF .eh_frame & ARM64 RET
 * ==============================================================================
 * Modular Modern C17 facade combining:
 *   1. daemon_elf_symbols.h   — .symtab/.dynsym symbol offset & strip checks
 *   2. daemon_dwarf_ehframe.h — DWARF .eh_frame CIE/FDE stripped bounds parser
 *   3. daemon_aarch64_ret.h   — AArch64 unwind-safe RET/tail-call scanner
 * ==============================================================================
 */
#ifndef KRAY_DAEMON_ELF_EHFRAME_H
#define KRAY_DAEMON_ELF_EHFRAME_H

#include "daemon_elf_symbols.h"
#include "daemon_dwarf_ehframe.h"
#include "daemon_aarch64_ret.h"

#endif /* KRAY_DAEMON_ELF_EHFRAME_H */
