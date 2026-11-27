# VHS terminal recording script (https://github.com/charmbracelet/vhs)
# Run: vhs demo.tape
Output demo.gif

Set FontSize 14
Set Width 1100
Set Height 650
Set Theme "Catppuccin Mocha"

Type "netwatch.exe --conns --dns --watch 1000"
Enter
Sleep 8s
Ctrl+C
Sleep 1s
Type "netwatch.exe --conns --dns --json | head -c 300"
Enter
Sleep 2s
