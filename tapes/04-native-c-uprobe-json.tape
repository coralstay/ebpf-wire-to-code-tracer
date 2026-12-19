Output docs/assets/gifs/04-native-c-uprobe-json.gif
Source tapes/_common.tape

Hide
Sleep 1200ms
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Sleep 300ms
Type `python3 scripts/showcase_workload.py start-c --host ebpf-wire-to-code-tracer --port 18202 && printf 'WORKLOAD_%s\n' OK`
Enter
Wait+Screen@30s /WORKLOAD_OK/
Type "clear"
Enter
Sleep 400ms
Show

Type "# Native C binary L7 Uprobe On-CPU vs L6 Off-CPU separation by single req_id"
Enter
Sleep 200ms
Type `kray --host ebpf-wire-to-code-tracer trace -p 18202 -b /tmp/kray_vhs_c_app -s real_app_compute -j -d 4 | jq --unbuffered -c 'select(.osi == 7 or (.osi == 6 and .duration_ns >= 8000000)) | {req_id, osi, is_ret, ms: ((.duration_ns/1e6)*100|round/100)}'`
Enter
Wait+Screen@55s /"is_ret":1/
Sleep 4200ms

Hide
Type "python3 scripts/showcase_workload.py stop-c --host ebpf-wire-to-code-tracer --port 18202"
Enter
Sleep 1500ms
