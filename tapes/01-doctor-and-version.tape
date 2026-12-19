Output docs/assets/gifs/01-doctor-and-version.gif
Source tapes/_common.tape

Hide
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Type "clear"
Enter
Sleep 400ms
Show

Type "# 1. Check installed kray version, license, and eBPF map runtime"
Enter
Sleep 250ms
Type "kray --version"
Enter
Sleep 1400ms

Type "# 2. Diagnose remote Rocky Linux 9.8 VM (ebpf-wire-to-code-tracer)"
Enter
Sleep 250ms
Type "kray doctor --host ebpf-wire-to-code-tracer"
Enter
Wait+Screen@25s /Status: READY/
Sleep 2400ms
