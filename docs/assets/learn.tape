# Records docs/assets/learn.gif: `vhs docs/assets/learn.tape` with hwntools installed.
Output docs/assets/learn.gif
Set Shell bash
Set FontSize 15
Set Width 1100
Set Height 560
Set Padding 18
Set TypingSpeed 45ms
Set Theme "Catppuccin Mocha"
Hide
Type "export PS1='$ '; cd \"$(mktemp -d)\"; alias vim='vim -u NONE -N'; clear"
Enter
Show
Type "hwn learn"
Sleep 400ms
Enter
Sleep 2.5s
Type "clear; hwn learn 1"
Enter
Sleep 4s
Type "clear; hwn learn check"
Enter
Sleep 4.5s
Type "vim hwn-learn/01_uart.py"
Enter
Sleep 1.5s
Type "G"
Sleep 500ms
Type "S"
Type "    io.recvuntil(b'Kernel command line: ')"
Enter
Type "    return io.recvline().decode().strip()"
Escape
Sleep 1.2s
Type ":wq"
Enter
Sleep 500ms
Type "clear; hwn learn check"
Enter
Sleep 5s
Type "clear; hwn learn"
Enter
Sleep 3s
