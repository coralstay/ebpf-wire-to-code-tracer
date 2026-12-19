Output docs/assets/gifs/05-agent-live-diagnosis.gif
Source tapes/_common.tape

Hide
Sleep 1200ms
Type `export PATH="$HOME/.local/bin:$HOME/githubs/bin:$PATH"`
Enter
Type `setopt INTERACTIVE_COMMENTS && PROMPT='kray@coralstay ~ $ '`
Enter
Sleep 300ms
Type `mkdir -p /tmp/kray_vhs_agent && python3 scripts/showcase_workload.py start-py --host ebpf-wire-to-code-tracer --port 18203 && printf 'WORKLOAD_%s\n' OK`
Enter
Wait+Screen@30s /WORKLOAD_OK/
Type "clear"
Enter
Sleep 400ms
Show

Type "# Real Python 3 HTTP server -> live eBPF capture, AI JSON & HTML dashboard"
Enter
Sleep 200ms
Type `KRAY_HOST=ebpf-wire-to-code-tracer kray agent --mode live --port 18203 --iface lo --out /tmp/kray_vhs_agent/trace --ai-report /tmp/kray_vhs_agent/ai.json --html-out /tmp/kray_vhs_agent/dash.html | tail -n 8 && printf 'AGENT_%s\n' OK`
Enter
Wait+Screen@45s /AGENT_OK/
Sleep 300ms

Type "# Inspect machine-readable 7-layer diagnosis JSON"
Enter
Sleep 200ms
Type `jq '{req_id, total_rtt_ms, drop_count, hops: (.hop_timeline | length), bottleneck: .bottleneck_summary}' /tmp/kray_vhs_agent/ai.json`
Enter
Wait+Screen@10s /total_rtt_ms/
Sleep 3000ms

Hide
Type "python3 scripts/showcase_workload.py stop-py --host ebpf-wire-to-code-tracer --port 18203 && rm -rf /tmp/kray_vhs_agent"
Enter
Sleep 1500ms
