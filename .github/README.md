# WRAITH

Sees what happened on a Windows PC, and keeps the things you do every day one click away. Everything runs in the terminal. A scan only reads, and it stays on your computer. Only the toolbox goes online, and only when you pick something that has to, like the speed test.

## Start it

**Windows**, in PowerShell:

```powershell
irm https://raw.githubusercontent.com/blanco16management-svg/wraith/main/install.ps1 | iex
```

It asks whether to **run once** (removes itself when you close it, only your scan stays on the desktop) or to **install** (adds the command `wraith`). It needs no administrator rights. Windows asks for permission when a scan starts; without it, the scan skips started programs and Windows' own logs.

**Mac**, in Terminal:

```bash
curl -fsSL https://raw.githubusercontent.com/blanco16management-svg/wraith/main/install.sh | sh
```

After that, type `wraith`.

## What it does

| | |
|---|---|
| **Scan** | Web history, started programs, opened files, USB, sign-ins, programs that start by themselves, antivirus history, typed commands, connections, deleted files. All on one timeline, saved as one `.wraith` file. |
| **Findings** | 42 rules point out what deserves a look first, why it matters, and how it can be harmless. They are hints, not proof. |
| **Web page** | Opens offline in your browser, with the findings first. Search with ⌘K or Ctrl K. |
| **Copy for AI** | Picks what matters, sized for ChatGPT or Claude, and says what it left out. Use it with a ready question or one of your own. |
| **Lock files** | Seals a file or folder with a password (AES-256). It opens the result again and compares every file before it touches the original. Also shows which program has a file open. |
| **Toolbox** | What uses a port, what slows the computer down, what fills the disk, where the connection breaks, whether a file is what it says, and your SSH servers. |
| **Commands** | Save a command once, then click it to run it in a fresh window. `{{something}}` asks for a value each time. |
| **Docker** | Containers, images, volumes, logs and cleaning up. |

## Good to know

- A scan holds private things. Only scan computers you're allowed to look at, and think before you give a scan to an AI.
- Scans made under the old name (`.forensic`) still open. The old command `forensic` is gone, and installing WRAITH removes it.
- `wraith help` lists everything you can type. `wraith uninstall` takes it away again.
- It needs Windows 10 or newer, or a Mac with Apple's command line tools. On Windows it gets its own Python when there is none.
