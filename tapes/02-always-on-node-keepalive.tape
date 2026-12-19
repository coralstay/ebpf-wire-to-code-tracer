Output docs/assets/gifs/02-always-on-node-keepalive.gif
Source tapes/_common.tape

Hide
Sleep 1200ms
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Sleep 300ms
Type `python3 scripts/showcase_workload.py start-node --host ebpf-wire-to-code-tracer --port 18201 && printf 'WORKLOAD_%s\n' OK`
Enter
Wait+Screen@30s /WORKLOAD_OK/
Type "clear"
Enter
Sleep 400ms
Show

Type "# Real Node.js v24 Keep-Alive split-write + 35ms /slow on ebpf-wire-to-code-tracer"
Enter
Sleep 200ms
Type "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18201 -m 10000 -d 4"
Enter
Wait+Screen@45s /All BPF programs safely detached/
Sleep 3000ms

Hide
Type "python3 scripts/showcase_workload.py stop-node --host ebpf-wire-to-code-tracer --port 18201"
Enter
Sleep 1500ms
