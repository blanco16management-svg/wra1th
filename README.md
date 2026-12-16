<div align="center">

<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/header.png" width="100%" alt="WRA1TH. See what really happened on a PC.">

[![Tests](https://github.com/blanco16management-svg/wra1th/actions/workflows/test.yml/badge.svg?branch=main)](https://github.com/blanco16management-svg/wra1th/actions/workflows/test.yml) ![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20%7C%2011-d40f2b) ![macOS](https://img.shields.io/badge/macOS-supported-6e0a18) ![Python 3.9 or newer](https://img.shields.io/badge/Python-3.9%2B-3a2d33) ![No dependencies](https://img.shields.io/badge/dependencies-none-3a2d33)

**One line in PowerShell. Pick a number. See what happened on the PC.**

[Install](#install) · [What it does](#what-it-does) · [Commands](#commands) · [Privacy](#privacy) · [Questions](#questions)

</div>

## Install

Open PowerShell, paste this and press enter:

```powershell
irm https://blanco16management-svg.github.io/wra1th | iex
```

That's all. It asks nothing, needs no administrator rights, and opens the menu. After that, just type `wra1th`, or `w1` for short.

Do you have Python already? Then pip works too. Mind the `-pc` at the end:

```powershell
pip install wra1th-pc
```

<details>
<summary><b>pip doesn't work, or PowerShell doesn't know wra1th afterwards</b></summary>

<br>

**Windows doesn't know `pip` or `wra1th`.** Python is there, but its commands aren't. This always works:

```powershell
py -m pip install wra1th-pc
py -m wra1th
```

**A Mac says “externally-managed-environment”.** Homebrew's Python refuses every `pip install`. Use one of these:

```sh
uv tool install wra1th-pc
pipx install wra1th-pc
```

**“No matching distribution found for wra1th”.** The package is called `wra1th-pc`, because somebody else has a package with nearly the same name.

</details>

<details>
<summary><b>Run it once without installing, or use a Mac</b></summary>

<br>

**Windows, only once.** It removes itself when you quit. Only your scan stays.

```powershell
$env:WRA1TH_MODE='once'; irm https://blanco16management-svg.github.io/wra1th | iex
```

**Mac**, in Terminal. It can open scans, browser files and JSON from any PC, and the toolbox works too.

```bash
curl -fsSL https://blanco16management-svg.github.io/wra1th/mac | sh
```

</details>

<div align="center">
<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/tour.gif" width="860" alt="Typing wra1th, choosing 1 and 1 again, and searching the browser history for the word shader">
</div>

## What it does

### 🔎 Finds what matters

One scan reads the traces Windows leaves behind and puts them on one timeline. 42 rules then point at what deserves a look first, why it matters, and how it can be harmless.

<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/scan.png" width="860" alt="A scan of the invented computer MILA-PC. The antivirus found a threat, and a downloaded program was started and then deleted">

### 📖 Shows it as a page you can read

The same scan opens in your browser, also offline: findings first, then the whole timeline with search and filters.

<picture>
  <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/page-light.png">
  <img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/page-dark.png" width="860" alt="The scan as a web page, with the findings at the top">
</picture>

### 🌐 Searches browser history, also from JSON

Chrome, Edge, Brave, Opera, Firefox and Safari. It also opens history saved as JSON by extensions or Google Takeout, and can save any answer as JSON again.

<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/history.png" width="860" alt="wra1th history shader lists seven searches, pages and downloads with the word shader">

### 🛡️ Checks a file before you open it

What it really is, who signed it, and whether the name is trying to fool you.

<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/check.png" width="720" alt="invoice.pdf.exe turns out to be a Windows program. The advice is not to open it">

### 🧰 Does the everyday things too

| You want to | WRA1TH helps you |
|---|---|
| **Fix the PC** | see what slows it down, what fills the disk, which program uses a port, and where the internet connection breaks. |
| **Lock files** | seal a file or folder with a password (AES-256). It opens the result and compares every file before it touches the original. |
| **Ask an AI** | copy what matters from a scan, sized for ChatGPT or Claude, with ready questions. |
| **Save your own** | keep commands you use often and your SSH servers, and look after Docker. |

<details>
<summary><b>All 20 tools for looking at a PC</b></summary>

<br>

| Windows and web | Files and photos | Memory and network |
|---|---|---|
| Browser history | Recycle Bin | Memory dump |
| Programs run | Deleted files | Network traffic |
| Files opened | Deleted records | |
| USB devices | Hidden files | |
| Logins and events | File inspector | |
| PC overview | Photo details | |
| Starts by itself | JSON file | |
| Antivirus | Text finder | |
| Commands typed | | |
| Open connections | | |

</details>

## Commands

You never have to type more than a number, but everything in the menu is a command as well. The answer comes right where you typed it.

| Type this | And you get |
|---|---|
| `wra1th` | the menu: press a number, or use the arrows |
| `wra1th history youtube --days 7` | pages, searches and downloads with this word, from the last week |
| `wra1th history "history.json"` | the same from a saved JSON file |
| `wra1th scan` | everything, saved as one `.wra1th` file on the desktop |
| `wra1th check "setup.exe"` | what a file really is |
| `wra1th running` · `disk` · `online` | what slows the PC down, fills it up, or breaks the connection |
| `wra1th ports 3000` · `stop 3000` | which program uses a port, and how to free it |
| `wra1th lock "photo.jpg"` | a file only your password opens |
| `wra1th easy` | a plain menu, only text and numbers |
| `wra1th help` | all the others |

Add `--json` to save any answer as a file, or to send it on:

```powershell
wra1th ports --json | ConvertFrom-Json | Where-Object port -lt 1024
```

<div align="center">
<img src="https://raw.githubusercontent.com/blanco16management-svg/wra1th/main/.github/pictures/big.png" width="860" alt="The big menu with arrows and the burning WRA1TH logo">
</div>

## Privacy

- **A scan only reads.** The only new thing on the PC is the scan itself, saved on the desktop.
- **It stays with you.** A scan is never uploaded. WRA1TH only goes online for things that need it, like the speed test, updates, and looking up your public address.
- **No account, no ads, no tracking.** All the code is here to read: Python, and Rust for the heavy work of a scan. Nothing else is needed.
- **Only scan computers you're allowed to look at.** A scan holds private things, so think before you share one or give it to an AI.

## Questions

<details>
<summary><b>Does a finding mean the PC is hacked?</b></summary>
<br>
No. Findings are hints about where to look first, not proof. Each one also says how it can be harmless.
</details>

<details>
<summary><b>Why are started programs and Windows' own logs missing from my scan?</b></summary>
<br>
Windows only lets administrators read them. The menu offers to ask for permission. If you type commands, start PowerShell as administrator first.
</details>

<details>
<summary><b>My antivirus reacts to it. Why?</b></summary>
<br>
WRA1TH contains the names of known hacking tools, because it looks for them. Some scanners react to the names alone. If you're unsure, read the code here before you run it.
<br><br>
The file <code>wra1th_fast.dll</code> is the Rust part, built by GitHub from the folder <code>rust</code>. If Windows or your antivirus blocks it, WRA1TH does the same work in Python, only slower.
</details>

<details>
<summary><b>Does a scan look inside every file?</b></summary>
<br>
No, that would take very long. On a whole PC, files with a well-known ending are taken for what they say. To look for pictures disguised as something else, scan that one folder: there every file is opened.
</details>

<details>
<summary><b>I have files from WRAITH, the old name. Do they still work?</b></summary>
<br>
Yes. Old scans (<code>.wraith</code>, <code>.forensic</code>) and locked files still open, and your settings move along. Installing WRA1TH removes the old command.
</details>

<details>
<summary><b>How do I update or remove it?</b></summary>
<br>
Type <code>wra1th update</code> for the newest version and <code>wra1th uninstall</code> to take it away again.
</details>

<details>
<summary><b>What does it need?</b></summary>
<br>
Windows 10 or newer, or a Mac with Apple's command line tools. If a Windows PC has no Python, WRA1TH gets its own copy and keeps it in its own folder.
</details>

---

<div align="center">
<sub>Every picture shows what WRA1TH really prints. MILA-PC, its files and its virus are <a href="https://github.com/blanco16management-svg/wra1th/blob/main/.github/pictures/demo.py">invented</a>.</sub>
</div>
