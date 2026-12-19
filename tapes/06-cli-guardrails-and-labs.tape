Output docs/assets/gifs/06-cli-guardrails-and-labs.gif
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
Sleep 250ms
Type `kray trace -p 8080 --proto tcp; printf 'exit_code=%s\n' "$?"`
Enter
Wait+Screen@8s /exit_code=64/
Sleep 1600ms

Type "# 2. Inspect Lab #1 (L4.5 sk_rcvbuf dwell hypothesis) from 100-lab catalog"
Enter
Sleep 250ms
Type "kray verify 1 | head -n 18"
Enter
Sleep 3400ms
