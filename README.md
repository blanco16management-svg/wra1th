# FORENSIC

See what happened on a PC. One button, **SCAN**, reads everything important and saves it in one file.
Open that file on any computer and read it all on one timeline: websites, searches, downloads, started programs,
opened files, USB sticks, logins, deleted things and more.

Only scan computers that are yours, or that you have permission to look at.

## Install

**Windows**: no administrator rights needed. Paste the line for the window you have open and press Enter.

PowerShell (the line starts with `PS`):

```powershell
curl.exe -fsSL https://raw.githubusercontent.com/blanco16management-svg/forensic/main/install.cmd -o "$env:TEMP\f.cmd"; & "$env:TEMP\f.cmd"
```

cmd:

```bat
curl -fsSL https://raw.githubusercontent.com/blanco16management-svg/forensic/main/install.cmd -o "%TEMP%\f.cmd" && "%TEMP%\f.cmd"
```

**Mac**: open Terminal, paste this line and press Enter.

```sh
curl -fsSL https://raw.githubusercontent.com/blanco16management-svg/forensic/main/install.sh | sh
```

It opens by itself. After that, just type `forensic`.

## Scan a PC, read it on your Mac

1. On the PC: choose **SCAN**. When it's done there's one `.forensic` file on the desktop. With a USB stick plugged in, it can copy it there for you.
2. On the Mac: choose **OPEN A SCAN**, or drag the file into the window.

## Commands

    forensic                 open the menu
    forensic scan            scan and save everything in one file
    forensic open FILE       read a scan
    forensic update          get the newest version
    forensic scan FOLDER     scan a drive, a folder or a copied file
    forensic history FILE    run one tool (see them all with: forensic tools)

## Good to know

- It only reads. Databases are opened from a temporary copy.
- A scan holds private things, like your browsing history. Treat the file like a diary.
- Pages are saved in `~/.config/forensic/pages`. Only you can read them, and they work offline.
- Recovered files go to a new folder in Downloads.
- Nothing is sent anywhere. One exception, and it asks first: a memory dump may need a description
  of that Windows version from Microsoft.
- Passwords, password hashes and login cookies are never shown.

## What's where

| File | What it does |
|---|---|
| `forensic.py` | the menu |
| `system.py`, `winterm.py` | what's different between Mac and Windows |
| `banner.py` | the glitching banner |
| `tui.py` | the terminal toolkit |
| `readers/` | the tools, one file each; `case.py` lists them and decides what fits the evidence |
| `readers/page.html` | the page every tool uses |

The menu runs on plain Python 3.9 or newer, nothing extra. On Windows the installer gets its own copy if there's none.
Scanning never needs more than that. Only two single tools do: deleted files on drives and disk images need
The Sleuth Kit, memory dumps need Volatility 3. Setup in the menu installs them.

## Limits

- Changes Windows hadn't written to the registry files yet (`.LOG1`, `.LOG2`) are not included.
- The list of seen programs (shimcache) is read for Windows 7 and 10/11, not XP or 8.
- While Windows is running, program traces in `Amcache` and the registry of other accounts are locked and left out.
- Drives locked with BitLocker can't be read.
