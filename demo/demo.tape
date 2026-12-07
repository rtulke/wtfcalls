# VHS tape for the README screenshot and GIF (https://github.com/charmbracelet/vhs)
#
#   vhs demo/demo.tape          # run from the repository root
#
# Records demo/demo_app.py: the real TUI on scripted, synthetic connections,
# so no real network traffic ends up in the recording.
# Writes demo/wtfcalls.gif and demo/wtfcalls.png.

Output demo/wtfcalls.gif

Require python3

Set Shell bash
Set FontSize 14
Set Width 1500
Set Height 760
Set Padding 10
Set Theme "Dracula"
Set TypingSpeed 80ms

# Start the demo without showing the command line
Hide
Type "python3 demo/demo_app.py" Enter
Sleep 3s
Show

# Baseline, then new connections arrive: curl (5s), nc on port 4444 (9s),
# backup-agent to a known malicious address (13s); apt closes (16s)
Sleep 14s
Screenshot demo/wtfcalls.png
Sleep 2s

# Search: complete "susp" to "suspicious"
Type "/"
Sleep 1s
Type "susp"
Sleep 1s
Tab
Sleep 1s
Enter
Sleep 3s

# Details of the flagged connection: which rule fired
Enter
Sleep 4s
Escape
Sleep 1s
Ctrl+L
Sleep 2s

# Alert history with full context of the malicious connection
Type "a"
Sleep 3s
Enter
Sleep 5s
Escape
Sleep 1s
Escape
Sleep 1s

# Traffic per second, sorted by incoming rate
Type "t"
Sleep 2s
Type "s"
Sleep 1s
Down 9
Sleep 1s
Space
Sleep 1s
Enter
Sleep 4s

# Traffic chart of everything: last minute, incoming only, both again
Type "c"
Sleep 2s
Left
Sleep 4s
Type "m"
Sleep 2s
Type "b"
Sleep 2s
Escape
Sleep 1s

# Traffic chart of the process in the first row
Type "p"
Sleep 1s
Left
Sleep 4s
Escape
Sleep 1s

# Freeze and resume
Space
Sleep 3s
Space
Sleep 2s

# Back to totals and default order, then quit
Type "t"
Type "s"
Up 9
Space
Enter
Sleep 2s
Type "q"
Sleep 1s
