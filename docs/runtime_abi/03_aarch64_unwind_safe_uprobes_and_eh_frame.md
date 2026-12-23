# AArch64 Unwind-Safe Uprobes, Tail-Call Epilogues & Stripped `.eh_frame` Bounds Recovery

> **Target Platform**: Rocky Linux 9.8 (`5.14.0-687.10.1.el9_8.0.1.aarch64`), GCC 11 / Clang, System V AArch64 ABI (AAPCS64) & Itanium C++ Exception ABI (`libgcc_s` / `_Unwind_RaiseException`).

---

## 1. Why Kernel `uretprobe` Crashes C++ Exception Unwinding on AArch64 (`SIGABRT`)

### 1.1 Physical Mechanism of `uretprobe` on ARM64
1. On function entry (`BRK` trap), the Linux kernel `uretprobe` pre-handler saves the caller's real return address from Link Register `X30` (`LR`) into a kernel `return_instance` list and **overwrites `X30` with the virtual address of the kernel `[uprobes]` trampoline slot** (e.g., `0x7ffff7fff000`).
2. The target C++ function prologue immediately executes `STP X29, X30, [SP, #-frame_size]!`, storing the **fake `[uprobes]` trampoline address** onto the user stack where the caller's PC is expected to reside.
3. On normal function return (`RET`), execution jumps to `[uprobes]`, traps into the kernel, fires `SEC("uretprobe")`, restores the true `X30`, and resumes in the caller.

### 1.2 The `.eh_frame` / `_Unwind_RaiseException` Fatal Mismatch
When an exception is thrown (`__cxa_throw` -> `_Unwind_RaiseException`) inside the instrumented function or any deeper callee:
1. `libgcc_s` walks up the call stack using DWARF Call Frame Information (`.eh_frame` / `.eh_frame_hdr`).
2. When unwinding across the `uretprobe`-instrumented frame, `libgcc_s` restores the saved return address (`X30`) from the stack—obtaining the **`[uprobes]` VMA trampoline PC** instead of the caller's instruction address.
3. `libgcc_s` binary-searches `PT_GNU_EH_FRAME` (`.eh_frame_hdr`) for a Frame Description Entry (FDE) covering `[uprobes]`.
4. Because the kernel `[uprobes]` page has **no `.eh_frame` FDE / CFI personality descriptor**, `_Unwind_RaiseException` returns `_URC_END_OF_STACK` (cannot find catching landing pad), and `__cxa_throw` invokes `std::terminate()` -> **`SIGABRT` (`-6`)**.

> **Production Rule**: Never attach kernel `uretprobe` (`retprobe = true`) blindly across C++ binaries or shared libraries that may throw/propagate exceptions (`__cxa_throw`, `__gxx_personality_v0`, `_Unwind_Resume`, `.gcc_except_table`). Use **instruction-level return `uprobe`s (`retprobe = false`)** on all function-exit instructions instead.

---

## 2. Complete AArch64 Function-Exit Instruction Encodings

AArch64 instructions are fixed 32-bit little-endian words (`insn_off % 4 == 0`). When instrumenting function exits via `SEC("uprobe")` (`retprobe = false`), scan `[func_start, func_start + func_size)` for **all** architectural exit paths:

| Exit Category | Mnemonic | 32-bit Mask & Value Check | Notes |
| :--- | :--- | :--- | :--- |
| **Standard Return** | `RET {Xn}` | `(insn & 0xFFFFFC1F) == 0xD65F0000` | Default `RET` (`Xn = X30`) is `0xD65F03C0`. At this PC, epilogue (`LDP X29, X30, [SP], #imm`) has already restored `SP` to caller `SP`. |
| **PAC Return (Key A/B)** | `RETAA` / `RETAB` | `insn == 0xD65F0BFF \|\| insn == 0xD65F0FFF` | ARMv8.3-A Pointer Authentication (`-mbranch-protection=standard`). Safe with `uprobe` (`retprobe=false`) because `X30` was never modified! |
| **Unconditional Tail-Call** | `B <label>` | `(insn & 0xFC000000) == 0x14000000` | `imm26 = ((int32_t)(insn << 6)) >> 6`; `target = pc + imm26 * 4`. Exit iff `target < func_start \|\| target >= func_end`. |
| **Conditional Tail-Call** | `B.<cond> <label>` | `(insn & 0xFF000010) == 0x54000000` | `imm19 = ((int32_t)(insn << 8)) >> 13`; `target = pc + imm19 * 4`. Under `-O2`, compilers emit conditional sibling tail-calls jumping outside `[func_start, func_end)`. |
| **Compare & Branch Tail-Call** | `CBZ` / `CBNZ` | `(insn & 0x7E000000) == 0x34000000` | `imm19 = ((int32_t)(insn << 8)) >> 13`; `target = pc + imm19 * 4`. Exit iff `target` is outside `[func_start, func_end)`. |
| **Test Bit & Branch Tail-Call** | `TBZ` / `TBNZ` | `(insn & 0x7E000000) == 0x36000000` | `imm14 = ((int32_t)(insn << 13)) >> 18`; `target = pc + imm14 * 4`. Exit iff `target` is outside `[func_start, func_end)`. |
| **Indirect Tail-Call** | `BR Xn` *(현재 `BRAA`/`BRAB` 미매칭)* | `(insn & 0xFFFFFC1F) == 0xD61F0000` | **Caution**: `BR Xn` is used for **both** indirect sibling tail-calls (`virtual` fn / PLT `X16`/`X17`) AND intra-function `switch` jump tables! Only treat `BR Xn` as a tail-call exit when `Rn == 16 \|\| Rn == 17` or immediately preceded by stack-frame epilogue (`LDP X29, X30, ...` / `AUTIASP`). |

---

## 3. Recovering Exact Function Bounds on Stripped Binaries via `.eh_frame` / `.eh_frame_hdr`

When a production binary or shared library (`.so`) is stripped (`strip --strip-unneeded` or `strip -x`), `.symtab` is removed and internal functions are absent from `.dynsym` (or manual `-o 0x<offset>` has no `st_size`). However, **any C++ binary or library that supports exceptions MUST retain `.eh_frame` and `.eh_frame_hdr` (`PT_GNU_EH_FRAME`) in loadable read-only memory**.

### 3.1 `.eh_frame` CIE / FDE Record Layout
`.eh_frame` is a contiguous stream of length-prefixed records:
1. `uint32_t length`:
   - `0`: Terminator.
   - `0xFFFFFFFF`: Extended 64-bit length follows (`uint64_t ext_length`).
2. `uint32_t cie_id` (at offset `+4` or `+12`):
   - `cie_id == 0`: **CIE (Common Information Entry)**. Parse augmentation string (`"zR..."`) to read the **FDE pointer encoding byte** (`fde_encoding`, typically `0x1B` = `DW_EH_PE_pcrel | DW_EH_PE_sdata4`).
   - `cie_id != 0`: **FDE (Frame Description Entry)**; its associated CIE is at `cie_offset_field_pos - cie_id`.
3. Inside each **FDE** (immediately following `cie_id`):
   - **`pc_begin`**: Decoded according to `fde_encoding`:
     - If `(enc & 0x0F) == DW_EH_PE_sdata4 (0x0B)` and `(enc & 0x70) == DW_EH_PE_pcrel (0x10)`:
       `uint64_t func_vaddr = fde_field_vaddr + (int64_t)(*(int32_t *)ptr);`
   - **`pc_range`**: Decoded using `(enc & 0x0F)` (**without** `pcrel` base!):
     - For `sdata4`/`udata4`: `uint64_t func_size = *(uint32_t *)(ptr + 4);`
   - Convert `func_vaddr` to ELF file offset via the containing `PT_LOAD` (`PF_X`) segment (or `SHT_PROGBITS` / `SHF_EXECINSTR` section fallback):
     `func_file_off = func_vaddr - phdr.p_vaddr + phdr.p_offset`.

### 3.2 Practical Impact for `tracer_daemon`
When `collect_elf_func_ret_offsets(path, func_file_off, ...)` fails to find `sym.st_size` in `.symtab`/`.dynsym` (e.g., stripped `.so` with explicit `-o 0x...` offset):
1. Fall back to scanning `.eh_frame` FDEs for `f_off <= func_file_off < f_off + pc_range` (or exact `f_off == func_file_off`).
2. Use `pc_range` as `func_size` to scan `RET`/`RETAA`/`B` exit instructions!
3. This eliminates the dangerous fallback to kernel `uretprobe` even on stripped C++ shared libraries.

---

## 4. Shadow-Stack Integrity Across Exceptions, `longjmp`, and Deep Recursion (`> 16`)

1. **Cookie-Matched Unwind Pop (`bpf_get_attach_cookie`)**:
   - Assign a non-zero 64-bit cookie (`(u64)func_file_off` or unique function ID) to both the entry `uprobe` and all exit `uprobe`s of the same function via `LIBBPF_OPTS(bpf_uprobe_opts, .bpf_cookie = cookie, .retprobe = false)`.
   - Note: `bpf_get_attach_cookie()` on `uprobe`/`kprobe` is **backported in RHEL 9.2+ / Rocky Linux 9.8 (`5.14.0-687.el9`)**.
   - If an inner function `inner()` throws an exception caught in `outer()`, `inner()`'s `RET` uprobe never fires, leaving stale `fn_cookie[1]` on the shadow stack. When `outer()` executes its `RET` uprobe (`cookie == fn_cookie[0]`), scanning from `cur_d - 1` down to `0` for `fn_cookie[i] == match_cookie` atomically collapses `call_depth` back to `0` and cleans up leaked inner frames.
2. **Thread-Pool Stale Context Guard (`SP` Watermark)**:
   - What if the **outermost** traced function (`depth 0`) throws an exception caught even higher up in `main()` / framework loop (which was NOT uprobe-attached)? Then `depth 0`'s `RET` uprobe ALSO never fires!
   - Guard on **next** `trace_uprobe_entry` (and on `kprobe__tcp_recvmsg` / `kretprobe__tcp_sendmsg`):
     - Record `fn_sp[0] = PT_REGS_SP(ctx)` at `depth 0` entry.
     - If a new function entry observes deferred post-send teardown (`tctx->req_id != 0 && tctx->in_target_sendmsg == 2 && tctx->fn_sp[0] != 0 && PT_REGS_SP(ctx) >= tctx->fn_sp[0]`, stack pointer has unwound at or above the previous root frame), reset `req_id`, `call_depth`, `in_target_sendmsg`, `handoff_state`, and `deferred_uprobe_mask` to `0` before pushing the new frame.
   - And in `kretprobe__tcp_sendmsg`: do **not** rely solely on `call_depth == 0` forever—pair `sock_req_map` with socket close (`inet_sock_set_state` -> `TCP_CLOSE`) or next ingress `tcp_recvmsg` so an unwound root frame never permanently leaks `active_ctx_map[tid]`.
3. **Deep Recursion (`call_depth >= MAX_CALL_DEPTH`)**:
   - When `raw_depth >= MAX_CALL_DEPTH (16)`, increment `tctx->call_depth` (`u8` in [`progs/kray_abi.h`](../../progs/kray_abi.h#L266), saturating at `255` in [`progs/tracer_l7_uprobe.bpf.c`](../../progs/tracer_l7_uprobe.bpf.c#L134)) without overwriting `fn_entry_ip[0..15]`. (Widening to `u16` up to `65535` is only needed if traced recursion depth exceeds `255`.)
   - On exit while `tctx->call_depth > MAX_CALL_DEPTH`: compare `PT_REGS_SP(ctx)` against `fn_sp[MAX_CALL_DEPTH - 1]`. If `cur_sp < fn_sp[15]`, it is an unrecorded deep recursive frame returning—decrement `call_depth` and **suppress emitting a bogus `ip = 0x0, duration_ns = 0` event**.

---

## 5. Direct Inspection Commands (`.eh_frame` FDE & AArch64 Exit Instructions)

> Note: `objdump -d` runs on both macOS and Linux; `readelf` and `--show-raw-insn` target **Rocky Linux 9.8 (`aarch64`)**.

```bash
# 1. Inspect AArch64 raw 32-bit instruction encodings (RET 0xd65f03c0, RETAA, B tail-calls)
objdump -d --show-raw-insn <aarch64_binary> | grep -E "\b(ret|retaa|retab|b|b\.[a-z]+|cbz|cbnz|tbz|tbnz|br)\b" | head -n 40

# 2. Dump .eh_frame CIE/FDE ranges (pc_begin..pc_range) and unwind CFI rules (Linux target)
readelf --debug-dump=frames-interp <aarch64_binary> | head -n 60

# 3. Verify PT_GNU_EH_FRAME program header and .gcc_except_table presence (Linux target)
readelf -lW <aarch64_binary> | grep -E "LOAD|GNU_EH_FRAME"
readelf -SW <aarch64_binary> | grep -E "eh_frame|gcc_except_table"
```
