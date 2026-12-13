# Userspace ELF, DWARF & ABI Calling Conventions (Layer 7 & Code Interface)

> **Target Standards**: System V AMD64 ABI, ARM64 Procedure Call Standard, DWARF Debugging Standard v4/v5  
> **Key Objective**: Mapping wire events to exact source code lines and functions  

---

## 1. ELF Binary Sections & Symbol Resolution

To trace user-space application code using `uprobe` / `uretprobe`:
1. **ELF Header Parsing**: Read binary headers (`/proc/<pid>/exe`).
2. **Symbol Tables**:
   * `.symtab` (Static Symbol Table): Stripped in production releases.
   * `.dynsym` (Dynamic Symbol Table): Contains exported symbols, shared library hooks (e.g. `SSL_read`, `malloc`).
3. **DWARF Debug Information (`.debug_info`, `.debug_line`)**:
   * Contains the mapping between memory instruction pointers (`rip`) and source file paths/line numbers:

```math
\text{Instruction Pointer (RIP)} \longrightarrow (\texttt{server.cpp},\, \text{Line 142})
```

---

## 2. ABI Calling Conventions Matrix

When a uprobe traps into an eBPF handler, function parameters reside in hardware registers:

| Architecture | 1st Param | 2nd Param | 3rd Param | 4th Param | 5th Param | 6th Param | Return Value |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| **x86_64 System V** | `rdi` | `rsi` | `rdx` | `rcx` | `r8` | `r9` | `rax` |
| **ARM64 (AArch64)** | `x0` | `x1` | `x2` | `x3` | `x4` | `x5` | `x0` |
| **Go 1.17+ ABIInternal**| `rax` | `rbx` | `rcx` | `rdi` | `rsi` | `r8` | `rax`, `rbx` |
| **Go < 1.17 (ABI0)** | On Stack | On Stack | On Stack | On Stack | On Stack | On Stack | On Stack |

### 2.1 Accessing Parameters via eBPF `struct pt_regs`
```c
SEC("uprobe/SSL_write")
int BPF_UPROBE(probe_ssl_write, void *ssl, const void *buf, int num)
{
    // Under x86_64:
    // PT_REGS_PARM1(ctx) = rdi (ssl)
    // PT_REGS_PARM2(ctx) = rsi (buf)
    // PT_REGS_PARM3(ctx) = rdx (num)
    uint32_t len = (uint32_t)num;
    // ...
    return 0;
}
```

---

## 3. Position-Independent Executables (PIE) & ASLR Base Offsets

* Modern binaries are compiled with `-fPIE` (Position Independent Executable).
* Base addresses are randomized at runtime via Address Space Layout Randomization (ASLR).
* When calculating uprobe attachment addresses:

```math
\text{Target Virtual Address} = \text{ASLR Base Address from } \texttt{/proc/<pid>/maps} + \text{ELF Symbol Offset}
```
