# Declarative VHS recording tape for non-mock real-usage eBPF verification.
# Executed by: python3 scripts/verify_real_usage_e2e.py --host ebpf-wire-to-code-tracer --record-vhs
Output "__OUT_BASE__.gif"
Output "__OUT_BASE__.txt"

Set Shell "zsh"
Set FontSize 14
Set Width 1240
Set Height 780
Set Padding 16
Set TypingSpeed 25ms
Set Theme "Catppuccin Mocha"

Type "kray --version"
Enter
Sleep 1s

Type "kray doctor --host __HOST__"
Enter
Sleep 2.5s

Type "kray --host __HOST__ trace --always-on -p __NODE_PORT__ -m 10000 -d 4"
Enter
Sleep 10s

Type "kray trace -p __NODE_PORT__ --proto tcp"
Enter
Sleep 2s
