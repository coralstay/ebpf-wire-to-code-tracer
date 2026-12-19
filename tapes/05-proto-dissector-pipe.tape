Output docs/assets/gifs/05-proto-dissector-pipe.gif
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

Type "# 1. Query 22 core (30 catalog) protocol dissectors as JSON pipe"
Enter
Sleep 250ms
Type `kray proto list --json | jq '{tool, verdict, total: .summary.total, sample: [.items[:4][] | {id, name, osi}]}'`
Enter
Sleep 2200ms

Type "# 2. Dissect RFC 9113 HTTP/2 9-byte binary frame header offline"
Enter
Sleep 250ms
Type "kray proto inspect http2 | head -n 16"
Enter
Sleep 3400ms
