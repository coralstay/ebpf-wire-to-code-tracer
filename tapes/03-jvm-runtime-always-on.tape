Output docs/assets/gifs/03-jvm-runtime-always-on.gif
Source tapes/_common.tape

Hide
Sleep 1200ms
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Sleep 300ms
Type `python3 scripts/showcase_workload.py start-jvm --host ebpf-wire-to-code-tracer --port 18204 && printf 'WORKLOAD_%s\n' OK`
Enter
Wait+Screen@45s /WORKLOAD_OK/
Type "clear"
Enter
Sleep 400ms
Show

Type "# Real OpenJDK 25.0.5 LTS JVM HttpServer (4-thread pool, zero -javaagent)"
Enter
Sleep 200ms
Type "kray --host ebpf-wire-to-code-tracer trace --always-on -p 18204 -m 10000 -d 4"
Enter
Wait+Screen@45s /All BPF programs safely detached/
Sleep 3000ms

Hide
Type "python3 scripts/showcase_workload.py stop-jvm --host ebpf-wire-to-code-tracer --port 18204"
Enter
Sleep 1500ms
