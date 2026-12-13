# eBPF Verifier Rules, Safety Invariants & Resource Limits

> **Target Kernel Files**: `kernel/bpf/verifier.c`, `include/linux/bpf_verifier.h`  
> **Key Concepts**: Register state simulation, bounded loops, packet boundary proofs, stack limits  

---

## 1. Verifier Operation & Static Safety Proofs

The eBPF verifier does not run code; it simulates every possible execution branch as a Directed Acyclic Graph (DAG) of register states (`R0` through `R10`):

```
       [Program Entry: R1=ctx, R10=fp]
                     |
         Branch 1    v    Branch 2
       +-------------+-------------+
       |                           |
   Check A = OK                Check B = OK
       |                           |
       v                           v
   [Memory Access]             [Memory Access]
   (Offset < Bounds)           (Offset < Bounds)
       \                           /
        \                         /
         v                       v
            [Program Exit: R0=0]
```

If ANY branch leads to an unchecked memory dereference, an unbound loop, or an invalid type cast, the verifier aborts compilation and returns `-EACCES` (`Permission denied`).

---

## 2. The Golden Rules of eBPF Packet Dissection

### Rule 1: Explicit Packet Boundary Checking
Before reading any byte from a network packet buffer in XDP, TC, or Socket Filter programs:
```c
void *data = (void *)(long)ctx->data;
void *data_end = (void *)(long)ctx->data_end;

struct ethhdr *eth = data;
if ((void *)(eth + 1) > data_end)
    return XDP_PASS; // Verifier proves eth is fully within packet bounds

struct iphdr *ip = (void *)(eth + 1);
if ((void *)(ip + 1) > data_end)
    return XDP_PASS; // Verifier proves ip is fully within packet bounds
```
* **Failure Condition**: If you check `(void *)eth > data_end` instead of `(eth + 1) > data_end`, the verifier immediately rejects the access with: `invalid access to packet, id=0, off=14, size=14, R1_w=pkt(off=0,r=0)`.

### Rule 2: Bounded Loops (`#pragma unroll` or Bounded Loop Invariants)
* Prior to Linux 5.3, eBPF completely disallowed loops.
* From Linux 5.3+, bounded loops are permitted ONLY if the verifier can statically prove the loop terminates within a finite number of steps (typically $\le 1,000,000$ verified states).
* For maximum kernel compatibility (e.g. RHEL 8 / 5.4 kernels), use `#pragma unroll` with fixed small iteration caps ($\le 32$).

### Rule 3: 512-Byte Stack Limit
* The eBPF call frame stack is strictly limited to **512 bytes** (`MAX_BPF_STACK`).
* Storing large structs (such as HTTP header buffers or multi-layer event objects) on the stack will trigger: `Looked at 0 instructions, memory limit exceeded: stack depth 560 > 512`.
* **Fix**: Use Per-CPU Array maps (`BPF_MAP_TYPE_PERCPU_ARRAY`) as scratch memory scratchpads.

---

## 3. BPF Type Format (BTF) & CO-RE (Compile Once – Run Everywhere)

* Modern eBPF relies on BTF debug info embedded in the kernel (`/sys/kernel/btf/vmlinux`).
* Instead of including heavy kernel C headers, eBPF code uses `vmlinux.h` combined with `bpf_core_read()` helpers.
* Clang generates CO-RE relocations (`llvm.bpf.core.relo`) that `libbpf` dynamically patches at runtime to match the target kernel's struct offsets.
