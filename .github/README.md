# WRA1TH

Sees what happened on a Windows PC, and keeps the things you do every day one number away. Everything runs in the terminal. A scan only reads, and it stays on your computer. It only goes online when you pick something that has to, like the speed test.

## Start it

**Windows**, in PowerShell:

```powershell
irm https://blanco16management-svg.github.io/wra1th | iex
```

It asks nothing, needs no administrator rights and opens the menu. After that, type `wra1th`, or `w1` for short:

```
  WRA1TH   What do you want to do?

   1  See what happened on this PC      websites, programs, USB sticks
   2  Check this computer               what's slow, full or not working
   3  Lock and check files              passwords, and is this file safe
   4  Your own things and settings      commands, servers, updates
   0  quit

  Type a number and press enter:
```

**Windows, only once.** It removes itself when you quit, and only your scan stays:

```powershell
$env:WRA1TH_MODE='once'; irm https://blanco16management-svg.github.io/wra1th | iex
```

**Mac**, in Terminal. `wra1th` opens the big menu with arrows there, and `wra1th easy` the one with numbers:

```bash
curl -fsSL https://blanco16management-svg.github.io/wra1th/mac | sh
```

## Or type it

Everything in the menu is also a command. It prints the answer right where you typed it.

| | |
|---|---|
| `wra1th history` | sites, searches and downloads on this PC |
| `wra1th history youtube --days 7` | only what has this word, from the last week |
| `wra1th history "history.json"` | the same from a file somebody exported |
| `wra1th scan` | everything on one timeline, saved as one `.wra1th` file |
| `wra1th ports 3000`, `wra1th stop 3000` | which program uses a port, and free it |
| `wra1th running`, `wra1th disk`, `wra1th online` | what slows the computer down, fills the disk, or breaks the connection |
| `wra1th check "setup.exe"` | what a file really is, and who made it |
| `wra1th lock "photo.jpg"` | seal a file or folder with a password |
| `wra1th help` | all the others |

`--json` saves any answer as a JSON file. When you send it on, the next command gets the JSON: `wra1th ports --json | ConvertFrom-Json`.

## What it does

| | |
|---|---|
| **Scan** | Web history, started programs, opened files, USB, sign-ins, programs that start by themselves, antivirus history, typed commands, connections, deleted files. All on one timeline, saved as one `.wra1th` file. |
| **JSON files** | Opens browser history from extensions and Google Takeout, event logs and other exports, and any JSON with dates in it. Results can be saved as JSON and opened again. |
| **Findings** | 42 rules point out what deserves a look first, why it matters, and how it can be harmless. They are hints, not proof. |
| **Web page** | Opens offline in your browser, with the findings first. Search with ⌘K or Ctrl K. |
| **Copy for AI** | Picks what matters, sized for ChatGPT or Claude, and says what it left out. Use it with a ready question or one of your own. |
| **Lock files** | Seals a file or folder with a password (AES-256). It opens the result again and compares every file before it touches the original. Also shows which program has a file open. |
| **Your own** | Save a command once and run it with its name. `{{something}}` asks for a value each time. Also your SSH servers, and Docker. |

## Good to know

- A scan holds private things. Only scan computers you're allowed to look at, and think before you give a scan to an AI.
- Windows' own logs and started programs are only in a scan when Windows gives permission. The menu asks for it; for typed commands, start PowerShell as administrator.
- This was called WRAITH before. Scans (`.wraith`, `.forensic`) and locked files still open, your settings move along, and installing WRA1TH removes the old command.
- `wra1th update` gets the newest version and `wra1th uninstall` takes it away again.
- It needs Windows 10 or newer, or a Mac with Apple's command line tools. On Windows it gets its own Python when there is none.
