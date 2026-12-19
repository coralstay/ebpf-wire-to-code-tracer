Output docs/assets/gifs/06-verify-live-100-and-always-on.gif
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

Type "# 1. Live single-VM kernel verification of Lab #59 (Always-On log2 Histogram)"
Enter
Sleep 200ms
Type "NO_COLOR=1 kray --host ebpf-wire-to-code-tracer verify 59 --live"
Enter
Wait+Screen@45s /TARGET VM LIVE VERIFICATION COMPLETE/
Sleep 1400ms

Type "# 2. Full 100/100 live verification proof summary (Rocky Linux 9.8 aarch64)"
Enter
Sleep 200ms
Type `jq '{host, kernel, total, passed, breakdown}' docs/assets/verify_100_live_report.json`
Enter
Wait+Screen@10s /"passed": 100/
Sleep 3200ms
