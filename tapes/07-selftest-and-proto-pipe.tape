Output docs/assets/gifs/07-selftest-and-proto-pipe.gif
Source tapes/_common.tape

Hide
Sleep 1200ms
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Type "clear"
Enter
Sleep 400ms
Show

Type "# 1. Native C 7-layer BPF verifier & map-sharing selftest on Rocky Linux 9.8"
Enter
Sleep 200ms
Type `ssh -o LogLevel=ERROR ebpf-wire-to-code-tracer 'cd ~/ebpf-wire-to-code-tracer && sudo ./test_progs all' | tail -n 14`
Enter
Wait+Screen@45s /ALL KERNEL BPF SELFTESTS PASSED/
Sleep 1400ms

Type "# 2. Offline 22-core (30-catalog) protocol dissector JSON pipe & HTTP/2"
Enter
Sleep 200ms
Type `kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:3][] | {id, name, osi}]}' && kray proto inspect http2 | head -n 10`
Enter
Wait+Screen@10s /HTTP\/2/
Sleep 3200ms
