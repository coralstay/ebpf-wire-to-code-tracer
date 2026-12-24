# 사용자 공간 ELF · DWARF 심볼 해석 및 ABI 호출 규약 (`L7` 경계)

> **대상 표준**: System V AMD64 ABI, ARM64 Procedure Call Standard (AAPCS64), DWARF v4/v5  
> **`kray v2.0.4` 실제 구현 위치**: [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h) (`.symtab`/`.dynsym` 자동 오프셋 해석 및 `AArch64` `.eh_frame` FDE 함수 경계 복원), [`kray/symbolicator/`](../../kray/symbolicator/elf_parser.py) (`/proc/<pid>/maps` PIE/ASLR 역매핑 및 DWARF 소스 추출).

---

## 1. ELF 심볼 테이블과 DWARF 역매핑

1. **`.symtab` (정적 심볼 테이블)**: 디버그/비스트립 네이티브 바이너리 함수명(`-b <bin> -s <sym>`)의 파일 오프셋 해석.
2. **`.dynsym` (동적 심볼 테이블)**: 스트립된 공유 라이브러리(`.so`)의 공개 심볼 자동 해석.
3. **`.eh_frame` (`PT_GNU_EH_FRAME` 참조, 직접 파싱)**: [`daemon/daemon_elf_ehframe.h`](../../daemon/daemon_elf_ehframe.h)는 `.eh_frame_hdr` 이진 탐색 테이블 대신 `.eh_frame` 섹션 자체를 직접 순회해 FDE(`pc_begin`, `pc_range`)로 함수 경계를 복원하고, 스트립된 AArch64 C/C++ 바이너리에서도 예외 안전 `RET` 오프셋 Uprobe를 부착합니다([03_aarch64_unwind_safe_uprobes_and_eh_frame.md](03_aarch64_unwind_safe_uprobes_and_eh_frame.md)).
4. **`/proc/<pid>/maps` & DWARF `.debug_line`**: PIE/ASLR 실행 시 가상 주소(`IP`)를 파일 상대 오프셋(`IP - vma_start + file_off`)으로 환산해 소스 파일·줄 번호로 매핑합니다.
5. **적용 경계 (`Limit`)**: `-b <bin> -s <sym>` L7 Uprobe는 네이티브 ELF 실행 파일과 공유 라이브러리(`.so`)의 정적 기계어 심볼 전용입니다(Java HotSpot JIT 바이트코드, V8 JS 함수, Python 인터프리터 함수에 직접 부착 불가). 또한 초당 `10,000`건을 초과하는 Uprobe 폭주 시 커널 훅이 1초 동안 자동 억제(Adaptive Rate Limiter)합니다.

---

## 2. 아키텍처별 호출 규약 (참고 표)

| 아키텍처 | 1~6번 인자 레지스터 | 반환값 | `kray v2.0.4` 지원 상태 |
| :--- | :--- | :--- | :--- |
| **x86_64 System V** | `rdi`, `rsi`, `rdx`, `rcx`, `r8`, `r9` | `rax` | **완전 지원** (커널 `uprobe` + `uretprobe`) |
| **ARM64 (AArch64)** | `x0`~`x5` | `x0` | **완전 지원** (`uprobe` + `.eh_frame` 기반 언와인드 안전 `trace_uprobe_ret_insn`) |
| **Go ABIInternal** | `rax`, `rbx`, `rcx`, `rdi`, `rsi`, `r8` | `rax`, `rbx` | **이론 참고 전용** (Go `runtime.g` 코루틴 추적은 `ADR-01`·`ADR-02` 범위 밖) |

---

## 3. ELF · DWARF · 메모리 맵 직접 확인 명령어

> 참고: `objdump`와 `nm`은 로컬 macOS에서도 실행 가능하며, `readelf` · `llvm-dwarfdump` · `/proc/<pid>/maps`는 **Linux 타깃(`Rocky Linux 9.8`)** 기준 명령어입니다.

```bash
# 1. 정적(.symtab)·동적(.dynsym) 심볼 테이블과 함수 크기(st_size) 확인 (Linux 타깃)
readelf -sW <binary_or_so>

# 2. 스트립된 바이너리에서 .eh_frame / .eh_frame_hdr 섹션 잔존 확인 (Linux 타깃)
readelf -SW <binary_or_so> | grep -E "eh_frame|symtab|dynsym|debug_line"

# 3. C/C++ 디맹글링 심볼 조회 (로컬 macOS · Linux 공통)
nm -C <binary_or_so> | head -n 40

# 4. DWARF .debug_line 가상 주소 <-> 소스 파일·줄 번호 매핑 확인 (Linux 타깃)
llvm-dwarfdump --debug-line <binary_or_so> | head -n 50

# 5. PIE/ASLR 실행 프로세스의 가상 주소(vma_start) <-> 파일 오프셋(file_off) 확인 (Linux 타깃)
cat /proc/<PID>/maps
```
