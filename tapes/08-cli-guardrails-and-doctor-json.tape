Output docs/assets/gifs/08-cli-guardrails-and-doctor-json.gif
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

Type "# 1. Production fail-closed contract: demo-only flags fail with EX_USAGE(64)"
Enter
Sleep 200ms
Type `kray trace -p 8080 --proto tcp; printf 'exit_code=%s\n' "$?"`
Enter
Wait+Screen@8s /exit_code=64/
Sleep 1400ms

Type "# 2. Machine-readable doctor JSON (ready key) & Lab #1 catalog briefing"
Enter
Sleep 200ms
Type `kray doctor --host ebpf-wire-to-code-tracer --json | jq '{ready, checks: (.checks | length)}' && kray verify 1 | head -n 14`
Enter
Wait+Screen@25s /Step 3 \(Raw\)/
Sleep 3200ms
