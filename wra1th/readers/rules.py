"""What deserves a look first. Plain rules, no guessing: each one says what it saw, why it matters, the harmless explanation and what to check next.

A rule never says that somebody did something wrong. It works on the exported form of a result, so old scans get the newest rules too."""
from __future__ import annotations

import math
import re
from collections import defaultdict

LEVELS = ("high", "medium", "low")
LOOKED = {"web", "search", "typed_address", "link", "form", "bookmark"}  # kinds that only show interest, not use
PROOF = (("start", "Set to start by itself"), ("ran", "Was started"), ("typed", "Was typed as a command"), ("opened", "Was opened"), ("got", "Was downloaded"), ("there", "Was on the PC"), ("looked", "Only looked at online"), ("log", "Seen in Windows' own records"), ("noted", "Named in a saved list"))
OWN_LINE = re.compile(r"^\s*(?:\$env:WRA1TH_MODE ?= ?'once'; ?)?irm (?:https://)?(?:raw\.githubusercontent\.com/blanco16management-svg/wra[i1]th/main/install\.ps1|blanco16management-svg\.github\.io/wra1th/?) ?\| ?iex\s*$")  # how this tool itself gets started


def n(words):
    """A program or file called one of these, with nothing but a version or ending after it."""
    return re.compile(rf"(?i)^(?:{words})(?:[\s._-]*(?:v?\d[\w.]*|x64|x86|win\d*|windows|setup|installer|portable|gui|cli|main|master|release|cracked|full))*(?:\s*\(\d+\))?(?:\.(?:exe|msi|zip|rar|7z|dll|bat|ps1|py|jar|lnk|scr|cmd|apk|gz|tar))*$")


def t(words):
    return re.compile(rf"(?i){words}")


# (id, level, title, why it matters, the harmless explanation, what to check next, {where to look: pattern})
# name: the name of a program or file    text: name, path, command and details    host: the site    search: what somebody searched for
RULES = [
    ("steal-passwords", "high", "Tool that takes passwords", "These programs read saved passwords out of Windows or browsers.", "Security students and professionals use them on their own computers.", "Was it started, and were files made or sent right after?", {"name": n(r"mimikatz|mimidrv|lazagne|rubeus|secretsdump|pwdump\d*|fgdump|wce|nanodump|sharpdpapi|webbrowserpassview|chromepass|passwordfox|mailpassview|credentialsfileview|hackbrowserdata")}),
    ("remote-malware", "high", "Name of known remote-control malware", "Programs with this name are made to control somebody else's computer in secret.", "A name alone proves nothing, and antivirus test files use the same names.", "Look the file's fingerprint up, and see whether it also starts by itself.", {"name": n(r"njrat|asyncrat|quasar(?:rat)?|darkcomet|remcos|nanocore|xworm|venomrat|dcrat|orcus(?:rat)?|netwire|warzone(?:rat)?|babylonrat|limerat|blackshades|poison\s?ivy|gh0st(?:rat)?|pandorarat")}),
    ("stealer", "high", "Name of a known data thief", "These collect passwords, cookies and crypto wallets and send them away.", "The word can also be part of an article or a game title.", "See if a browser's files were touched, and change passwords from another device.", {"name": n(r"redline(?:stealer)?|raccoon(?:stealer)?|vidar|lumma(?:c2)?|stealc|rhadamanthys|aurora(?:stealer)?|risepro|blackguard|(?:discord|token|cookie|password)[\s._-]*(?:token)?[\s._-]*(?:grabber|logger|stealer)"), "text": t(r"\b(?:token|cookie)[\s._-]?(?:grabber|stealer|logger)\b")}),
    ("keylogger", "high", "Keylogger", "Records everything that's typed, passwords included.", "Parents and some employers install these openly.", "Who installed it, and does the person using this PC know?", {"name": n(r"keylogger|ardamax(?:[\s._-]*keylogger)?|refog|spyrix|revealer[\s._-]*keylogger|actual[\s._-]*keylogger|elite[\s._-]*keylogger|hoverwatch|kidlogger"), "text": t(r"\bkey[\s._-]?logger\b")}),
    ("attack-kit", "high", "Attack toolkit", "Complete kits for breaking into computers and keeping control of them.", "Legal to own, and normal in security courses and on practice machines.", "Look for addresses it connected to and files it made.", {"name": n(r"metasploit(?:-?framework)?|msfconsole|msfvenom|meterpreter|cobalt\s?strike|beacon|sliver(?:-(?:client|server))?|havoc|covenant|mythic|brute\s?ratel|powersploit|empire|bloodhound|sharphound|crackmapexec|netexec|impacket|evil-?winrm")}),
    ("account-checker", "high", "Tool for testing stolen logins", "These try long lists of leaked user names and passwords on a service.", "Developers sometimes use them to test their own login page.", "Look for word lists and settings files named after a service, opened around the same time.", {"name": n(r"open\s?bullet\s?\d*|silver\s?bullet|black\s?bullet\s?\d*|sentry\s?mba|storm\s?breaker|snipr|vertex(?:[\s._-]checker)?|woxy|(?:\w+[\s._-])?(?:account|combo|mail|netflix|spotify|steam|disney\w*|nord\w*|paypal|valorant|fortnite|minecraft)[\s._-]*checker"), "text": t(r"\.(?:svb|loli|lolix|opk)\b")}),
    ("password-lists", "high", "List of leaked logins", "Files with names like this usually hold other people's user names and passwords.", "Known word lists such as rockyou are used in courses.", "Open a copy of the file, if it's still there, and see what it holds. Don't try the logins.", {"name": t(r"(?:\bcombo(?:s|list)?\b|\bcombo[\s._-]list|rockyou|(?:user|email|mail)[\s._-]?pass\b|\bmail[\s._-]?access\b|leaked?[\s._-](?:accounts?|passwords?|database|db)|\b(?:accounts?|logins?|dump)[\s._-](?:dump|leak)).*\.(?:txt|csv|zip|rar|7z|sql|gz)$")}),
    ("phishing-kit", "high", "Kit for fake login pages", "Made to trick people into giving away their password.", "Companies use some of these to train their own staff.", "Look for web pages or domains made with it.", {"name": n(r"evilginx\d?|gophish|zphisher|shellphish|blackeye|social[\s._-]?engineer(?:ing)?[\s._-]?toolkit|setoolkit|modlishka|king[\s._-]?phisher|hiddeneye|nexphisher"), "text": t(r"\b(?:phishing[\s._-]?(?:kit|page)|scam[\s._-]?page)\b")}),
    ("ransom", "high", "Traces of ransomware", "Files named like this are left behind when somebody's files are locked for money.", "Backup and encryption programs can use similar words.", "Disconnect the PC from the network, and check whether personal files still open.", {"name": t(r"(?:how[\s._-]?to[\s._-]?(?:decrypt|recover|restore)|(?:decrypt|restore|recover)[\s._-](?:my|your|files?)[\s._-]?(?:files?)?|readme[\s._-]?(?:for[\s._-]?)?decrypt|_readme)\.(?:txt|html?|hta)$|\.(?:wncry|locky|lockbit|ryuk|akira|blackcat|djvu)$")}),
    ("double-ending", "high", "Program dressed up as a document", "The name looks like a picture or document, but it's a program. A common way to trick people.", "Very rarely a badly named installer.", "Where did it come from, and was it started?", {"name": t(r"\.(?:pdf|docx?|xlsx?|pptx?|jpe?g|png|gif|txt|mp[34]|wav|avi|mov|csv|zip)\s*\.(?:exe|scr|com|pif|bat|cmd|js|jse|vbs|hta|ps1|msi)$")}),
    ("hidden-command", "high", "Hidden or downloaded command", "PowerShell ran something scrambled, or straight from the internet. Attackers do this to avoid leaving files.", "Installers for developer tools use the same trick.", "Read the whole command, and see what was started in the next minutes.", {"text": t(r"-e(?:nc|ncodedcommand)?\s+[A-Za-z0-9+/]{40,}|frombase64string|downloadstring\s*\(|downloadfile\s*\(|\b(?:iex|invoke-expression)\b.*(?:http|web|irm|iwr)|\b(?:irm|iwr|curl|wget|invoke-(?:webrequest|restmethod))\b[^\n]*\|\s*(?:iex|invoke-expression)")}),
    ("borrowed-tools", "high", "Windows' own tools used to fetch something", "Parts of Windows can download or start code. Attackers use them because antivirus trusts them.", "Old scripts at companies do this too.", "See which address was used and what was saved.", {"text": t(r"certutil(?:\.exe)?\b.*-(?:urlcache|decode)|bitsadmin(?:\.exe)?\b.*/transfer|mshta(?:\.exe)?\s+[\"']?(?:https?:|javascript|vbscript)|regsvr32(?:\.exe)?\b.*(?:scrobj|/i:http)|rundll32(?:\.exe)?\b.*(?:javascript|https?:)")}),
    ("erase-traces", "high", "Command that removes traces", "Empties Windows' logs, file history or backups. There are few everyday reasons to do it.", "Some guides for freeing disk space suggest it.", "What happened in the half hour before?", {"text": t(r"wevtutil(?:\.exe)?\s+(?:cl|clear-log)\b|clear-eventlog|remove-eventlog|fsutil\b.*deletejournal|vssadmin\b.*delete\s+shadows|wmic\b.*shadowcopy\s+delete|bcdedit\b.*recoveryenabled\s+no|cipher(?:\.exe)?\s+/w")}),
    ("antivirus-off", "high", "Antivirus was switched off", "With Defender off, anything can run unseen.", "Another antivirus program turns Defender off by itself. So do some gamers.", "What was downloaded or started while it was off?", {"text": t(r"set-mppreference\b.*-disable\w+\s+(?:\$true|1)|disableantispyware|^live protection is off|^defender is turned off|^protection turned off"), "name": n(r"defender[\s._-]?(?:control|remover|disabler)|dcontrol|disable[\s._-]?defender")}),
    ("antivirus-found", "high", "Antivirus found a threat", "Windows Defender recognised something dangerous on this PC.", "Cracks and cheats are often reported as well, sometimes without being harmful to the PC.", "Was it stopped in time? See what Defender did with it.", {"threat": t(r".")}),
    ("antivirus-ignore", "medium", "Antivirus was told to look away", "Defender skips these places. Malware adds itself here, and so do people who run cracks.", "Games and developer tools ask for this to run faster.", "What is in those folders?", {"text": t(r"add-mppreference\b.*-exclusion|^defender never checks")}),
    ("remote-access", "medium", "Program for remote control", "Lets somebody see and control this PC from elsewhere. Also what phone scammers ask people to install.", "Very common for IT support and for helping family.", "Who was on the other end, and was the owner there?", {"name": n(r"anydesk|teamviewer(?:qs|_service)?|rustdesk|ultraviewer(?:_desktop)?|ammyy(?:_?admin)?|aa_v3|supremo|screenconnect\S*|connectwise\S*|remoteutilities|rutserv|radmin(?:_?viewer)?|tightvnc\S*|tvnserver|ultravnc|winvnc|realvnc|vncviewer|dwservice|dwagent|getscreen|logmein|atera\S*|splashtop\S*|hoptodesk|alpemix|netsupport\S*|client32")}),
    ("remote-login", "medium", "Signed in from another computer", "Somebody used this PC over Remote Desktop.", "Working from home, or an IT department.", "Do you know the address it came from?", {"text": t(r"over remote desktop(?!, without).*from \d|reached this pc over remote desktop, from")}),
    ("scanner", "medium", "Network scanner", "Looks for computers, open ports or cameras on a network.", "Used every day by people who run networks, and fine at home.", "Which addresses were scanned?", {"name": n(r"(?:ze)?nmap|masscan|rustscan|angry\s?ip\s?scanner|ipscan\S*|advanced[\s_]ip[\s_]scanner\S*|advanced[\s_]port[\s_]scanner\S*|softperfect\S*|netscan|fing|lanscan|nbtscan|nessus|openvas|nuclei|shodan\S*")}),
    ("web-attack", "medium", "Tool for testing websites", "Finds and uses weak spots in websites.", "Web developers test their own sites with these.", "Which site was it pointed at?", {"name": n(r"sqlmap|sqli[\s._-]?dumper|havij|nikto|acunetix|burp\s?suite\S*|burpsuite\S*|gobuster|dirbuster|dirb|ffuf|feroxbuster|wfuzz|wpscan|xsstrike|commix|owasp[\s._-]?zap|zaproxy")}),
    ("cracker", "medium", "Password cracker", "Guesses passwords at high speed.", "Also used to get into your own locked files.", "Which file or service was it used on?", {"name": n(r"hashcat|john(?:[\s._-]?the[\s._-]?ripper)?|hydra|thc-?hydra|medusa|ncrack|ophcrack|l0phtcrack|cain(?:[\s._-]?(?:and|&)[\s._-]?abel)?|aircrack(?:-ng)?|hcxtools|wifite|fern[\s._-]?wifi|elcomsoft\S*|passware\S*|advanced[\s._-]archive[\s._-]password\S*|rainbowcrack|bruteforce\S*|brute[\s._-]force\S*")}),
    ("sniffer", "medium", "Tool that listens to network traffic", "Can read what goes over a network.", "Normal for developers and in network courses.", "Was it used on a network that belongs to somebody else?", {"name": n(r"wireshark|tshark|dumpcap|ettercap|bettercap|mitmproxy|mitmweb|fiddler\S*|charles(?:[\s._-]?proxy)?|http[\s._-]?toolkit|httpdebugger\S*|netcut|evillimiter|responder|network[\s._-]?miner|windump|npcap\S*")}),
    ("camera", "medium", "Tool for finding cameras", "Made to find or open network cameras.", "Used to find your own cameras at home.", "Whose cameras were they?", {"name": n(r"cameradar|ispy\S*|onvif\S*|rtsp[\s._-]?(?:scan|brute|check)\S*|camera?[\s._-]?(?:hack|scan|dumper|brute)\S*|ingram|hikvision[\s._-]?(?:tool|exploit|password)\S*|routersploit|sadp\S*|insecam"), "host": t(r"(?:^|\.)insecam\.org$")}),
    ("injector", "medium", "Injector", "Puts code into another running program. Used by cheats and by malware.", "Also used for game mods and by developers.", "Which program was it used on?", {"name": n(r"\S*[\s._-]?(?:dll[\s._-]?)?injector|xenos(?:64)?|process[\s._-]?hacker|extreme[\s._-]?injector|gh[\s._-]?injector|kdmapper|kdu|sazinjector")}),
    ("cheat", "medium", "Game cheat", "Cheats break the rules of most games, and often carry malware with them.", "Cheat Engine is also used in single-player games and for learning.", "Was it only downloaded, or also started?", {"name": n(r"cheat[\s._-]?engine\S*|cheatengine\S*|kiddion\S*|2take1\S*|stand[\s._-]?launchpad|cherax|eulen\S*|red[\s._-]?engine|hx[\s._-]?cheats?|tz[\s._-]?project|skript[\s._-]?gg|synapse[\s._-]?[xz]|krnl\S*|fluxus\S*|solara\S*|wave[\s._-]?executor|xeno[\s._-]?executor|delta[\s._-]?executor|jjsploit\S*|script-?ware|velocity[\s._-]?executor|aimware|neverlose|skeet|gamesense|onetap|fatality|engineowning|vape[\s._-]?(?:v4|lite)|liquidbounce|meteor[\s._-]?client|wurst[\s._-]?client|doomsday[\s._-]?client"), "text": t(r"\b(?:aim[\s._-]?bot|wall[\s._-]?hack|trigger[\s._-]?bot|esp[\s._-]?hack|mod[\s._-]?menu|no[\s._-]?recoil|silent[\s._-]?aim)\b")}),
    ("cheat-site", "low", "Visited a cheat site", "A forum or shop for game cheats.", "Reading isn't cheating, and these sites also have mods and programming help.", "Was something downloaded from there?", {"host": t(r"(?:^|\.)(?:unknowncheats\.me|mpgh\.net|elitepvpers\.com|guidedhacking\.com|aimware\.net|neverlose\.cc|engineowning\.\w+|cheatermad\.com|wearedevs\.net|v3rmillion\.net|robloxscripts\.com|yougame\.biz)$")}),
    ("spoofer", "medium", "Tool that hides the PC's identity", "Changes serial numbers so a banned PC looks new.", "Rare outside games and testing.", "Did a ban or a cheat come before it?", {"name": n(r"\S*[\s._-]?(?:hwid|serial|mac|disk|volume)?[\s._-]?spoofer|hwid[\s._-]?(?:changer|reset\w*|bypass)|volumeid(?:64)?|tmac\S*|technitium\S*")}),
    ("cleaner", "medium", "Tool that removes traces", "Erases history, logs or deleted files so they can't be recovered.", "Many people use cleaners just to free up space.", "When was it last used, and what happened before that?", {"name": n(r"ccleaner(?:64)?|bleachbit|privazer|sdelete(?:64)?|eraser|wise[\s._-]?(?:disk|registry|care)\S*|glary\S*|usb[\s._-]?oblivion(?:64)?|wipefile|moo0\S*|shellbag\S*[\s._-]?cleaner|(?:trace|log|journal|prefetch|usn|string)s?[\s._-]?(?:cleaner|remover|wiper|eraser)\S*|antiforensic\S*|ss[\s._-]?(?:bypass|cleaner|destruct)\S*")}),
    ("crack", "medium", "Crack or fake activation", "Gets around paying for a program. One of the most common ways to get malware.", "Some people use them without knowing what they are.", "Did the antivirus react, and was something new set to start by itself?", {"name": n(r"(?!ssh)\S*[\s._-]?keygen|kms[\s._-]?(?:pico|auto\S*|tools?|activator|_?vl\S*|eldi)\S*|autokms|hwidgen\S*|mas_aio\S*|microsoft[\s._-]activation[\s._-]scripts\S*|re-?loader|\S*[\s._-]activator|\S*[\s._-](?:crack|patch(?:er)?)(?:ed)?[\s._-]by[\s._-]\S+|amtemu\S*|genp|ccmaker\S*|spotx|steamemu\S*|goldberg\S*"), "text": t(r"get\.activated\.win|massgrave\.dev")}),
    ("miner", "medium", "Crypto miner", "Uses the PC's power to earn money for somebody.", "Some people mine on purpose.", "Who gets the money? The address is usually in the command or a settings file.", {"name": n(r"xmrig\S*|nicehash\S*|nbminer|phoenixminer|t-?rex|gminer|lolminer|teamredminer|ethminer|claymore\S*|cpuminer\S*|bzminer|srbminer\S*|cgminer|minergate"), "text": t(r"stratum\+(?:tcp|ssl)://")}),
    ("ddos", "medium", "Tool or site for knocking others offline", "Floods a site or a player with traffic. Illegal against others almost everywhere.", "Companies test their own servers this way.", "Was it paid for or started, or only looked at?", {"name": n(r"loic|hoic|xoic|slowloris|goldeneye|hulk|torshammer|ufonet|mhddos\S*|(?:ip|api)[\s._-]?(?:booter|stresser)\S*"), "host": t(r"(?:booter|stresser|ddos-?for)"), "text": t(r"\b(?:ip[\s._-]?)?(?:booter|stresser)s?\b")}),
    ("leak-search", "medium", "Searched leaked databases", "Sites that sell or show personal data from leaks.", "Many check whether their own password has leaked.", "Whose name or address was looked up?", {"host": t(r"(?:^|\.)(?:dehashed\.com|leakcheck\.(?:io|net)|intelx\.io|snusbase\.com|leak-?lookup\.com|weleakinfo\.\w+|breachdirectory\.org|leakpeek\.com|leakbase\.\w+|hudsonrock\.com)$")}),
    ("crime-forum", "medium", "Visited a forum for stolen data", "Forums where accounts, leaks and malware are traded.", "Journalists, researchers and curious people read them too.", "Was there a login, a post or a download?", {"host": t(r"(?:^|\.)(?:cracked\.(?:io|to|sh|ax)|nulled\.(?:to|cc)|breach(?:ed|forums)\.\w+|raidforums\.com|hackforums\.net|leakforum\.\w+|cracking\.org|crackingx\.com|sinister\.ly|xss\.(?:is|pro)|exploit\.in|ogu(?:sers)?\.\w+|altenen\.\w+|patched\.to|demonforums\.net)$")}),
    ("tracker-link", "medium", "Made or used a tracking link", "Links that reveal who clicks them, with address and rough location.", "Also used to test your own links.", "Who got the link?", {"host": t(r"(?:^|\.)(?:grabify\.link|iplogger\.(?:org|com|ru|co|info)|blasze\.(?:com|tk)|ps3cfw\.com|ipgrabber\.ru|2no\.co|yip\.su|canarytokens\.\w+)$")}),
    ("dark-web", "low", "Tor browser or dark web", "Hides who visits what.", "Legal, and used by journalists and people who care about privacy.", "Was something downloaded around the same time?", {"name": n(r"tor[\s._-]?browser\S*|start[\s._-]tor[\s._-]browser|torbrowser-install\S*|tor"), "text": t(r"\.onion\b|\\tor browser\\")}),
    ("file-host", "medium", "Program or archive from a file-sharing site", "Anybody can put anything there, so it's a common source of malware.", "Friends share files this way too.", "Who sent the link, and was the file opened?", {"download_host": t(r"(?:^|\.)(?:mediafire\.com|mega\.(?:nz|co\.nz)|gofile\.io|anonfiles?\.\w+|bayfiles\.com|pixeldrain\.com|catbox\.moe|litterbox\.catbox\.moe|krakenfiles\.com|workupload\.com|transfer\.sh|file\.io|uploadhaven\.com|zippyshare\.com|dosya\.co|cdn\.discordapp\.com|media\.discordapp\.net|send\.cm|1fichier\.com|buzzheavier\.com|files\.fm|fileditchfiles\.me|temp\.sh|upload\.ee|sendspace\.com|easyupload\.io)$")}),
    ("sent-away", "low", "Visited a place for sending big files", "A way to move files off the PC.", "Very common at work and in school.", "Were there many files opened or zipped just before?", {"host": t(r"(?:^|\.)(?:wetransfer\.com|we\.tl|sprend\.com|filemail\.com|transfernow\.net|swisstransfer\.com|smash(?:\.com|r\.io)|fromsmash\.com|dropsend\.com|send-anywhere\.com|sendgb\.com|transferxl\.com)$")}),
    ("paste", "low", "Visited a place for sharing text", "Used for code, and also for leaked lists and instructions to malware.", "Programmers use these daily.", "What was on the page?", {"host": t(r"(?:^|\.)(?:pastebin\.(?:com|pl)|rentry\.(?:co|org)|hastebin\.com|paste\.ee|ghostbin\.\w+|controlc\.com|justpaste\.it|privatebin\.\w+|doxbin\.\w+|paste\.rs|dpaste\.\w+)$")}),
    ("search-hacking", "low", "Searched for hacking or cheats", "Shows interest, nothing more. A search is not an act.", "Curiosity, news, school work, or being worried about your own safety.", "Did a download or a started program follow?", {"search": t(r"\b(?:how to hack|hack(?:a|ing|ed)?\b|keylogger|ddos|booter|stresser|phishing|brute\s?force|crack(?:ed|ing)? (?:account|password)|bypass (?:ban|hwid|anticheat|ss)|hwid (?:spoof|ban)|spoofer|aimbot|undetected cheat|combo ?list|openbullet|carding|fullz|exploit|rat download|stealer|doxx?(?:ing)?|dox tool|ip grabber|token grabber|wallhack)\b")}),
    ("search-hide", "low", "Searched for how to hide or delete traces", "Can show what somebody was worried about.", "People also search for this to protect their own privacy.", "What was deleted that day?", {"search": t(r"\b(?:(?:delete|clear|wipe|erase|radera|rensa|ta bort)\b.{0,30}\b(?:traces|evidence|event logs?|prefetch|usb history|recent files|spår|historik|loggar?|shellbags?)|permanent(?:ly)? delete|anti.?forensics?|bypass (?:ss|screenshare|pc check)|recuva|undelete)\b")}),
    ("virtual", "low", "Virtual computer", "A computer inside the computer. What happened in there isn't in this scan.", "Common for developers and students.", "Are there files ending in .vdi, .vmdk or .vhdx?", {"name": n(r"virtualbox\S*|vmware\S*|vmplayer|vmconnect|sandboxie\S*|sandman|qemu\S*|windowssandbox\S*|bluestacks\S*")}),
    ("other-drive", "low", "Program started from another drive", "Ran from a USB stick or a second disk. The program itself may not be in this scan.", "Many people keep their games on drive D.", "Is that drive still around? Scan it as well.", {"ran_path": re.compile(r"(?i)^[D-Z]:\\(?!.*(?:steam|games?|epic|riot|program files|xbox|ubisoft|battle\.net|origin|ea\b|spel)).*\.(?:exe|bat|cmd|ps1|scr)\b")}),
]

# What the tools themselves already point out: title -> (level, harmless explanation, what to check next)
NOTES = {
    "Event logs were erased": ("high", "Very rare in everyday use. Some “speed up your PC” guides suggest it.", "What happened in the half hour before?"),
    "Just before the logs were erased": ("high", "It may have nothing to do with the erasing.", "Read these one by one, in order."),
    "System name, wrong folder": ("high", "A few installers bring their own copy of a Windows file.", "Check who made the file, and look up its fingerprint."),
    "Many failed logins in a row": ("medium", "Somebody forgot their password.", "Did it end with a successful login?"),
    "Somebody became administrator": ("medium", "Normal when a PC is set up.", "Who did it, and when?"),
    "New accounts": ("medium", "Normal when somebody new starts using the PC.", "Do you know this account?"),
    "Services worth checking": ("medium", "Some normal programs install themselves like this.", "Where is the program, and who made it?"),
    "Downloaded, then started": ("medium", "This is how everybody installs programs.", "Look for names you don't recognise."),
    "Started, then deleted": ("medium", "Installers are often thrown away after use.", "Was it deleted right after it ran?"),
    "Starts from an unusual place": ("medium", "Discord, Spotify and others live in personal folders too.", "Do you know every program in the list?"),
    "Starts in an unusual way": ("medium", "Discord, Spotify and others live in personal folders too.", "Do you know every program in the list?"),
    "Files opened from a known USB stick": ("medium", "Everyday use of a USB stick.", "Were the files copied to the stick, or read from it?"),
    "Programs hidden from the normal list": ("high", "Programs that were just closing can look like this.", "What is the program, and who started it?"),
    "System programs that don't add up": ("high", "A damaged memory copy can look like this.", "Compare with a healthy PC."),
    "Suspicious commands": ("high", "Installers sometimes do this.", "Read the whole command."),
    "Port 4444": ("high", "Some ordinary programs use this port too.", "Which program opened it?"),
    "Deleted tools": ("medium", "Cleaning up old downloads.", "When was it deleted, and what happened just before?"),
    "Downloads kept after a warning": ("medium", "Browsers also warn about unusual but harmless programs.", "Was it started?"),
    "Alerts in a saved list": ("medium", "Tools like these also mark harmless things.", "Which rule was it, and what happened around it?"),
    "Large uploads": ("medium", "Backups and video uploads.", "Where did it go?"),
    "Port scan": ("medium", "Some programs search the network for printers and TVs.", "Which computer did it?"),
    "Passwords sent without encryption": ("medium", "Old devices at home still work like this.", "Change the password."),
    "Programs downloaded without encryption": ("medium", "Old sites still work like this.", "Was it started?"),
    "Very long names looked up": ("medium", "Some antivirus and advertising services do this.", "Which program asked?"),
    "Opened from a USB stick or card": ("low", "Everyday use of a USB stick.", "Which stick was it, and where is it now?"),
    "Opened over the network": ("low", "A shared folder at home or at work.", "Whose computer is it?"),
    "Photos that give away a place": ("low", "Most phones save the place in every photo.", "Were the photos shared with anybody?"),
    "Started from a temporary or download folder": ("low", "Normal for installers.", "Look for things that aren't installers."),
    "Clean-up tools": (None, "", ""), "Tools for taking over PCs": (None, "", ""), "Antivirus alerts": (None, "", ""), "Signed in from another computer": (None, "", ""),  # the rules above say this better
}


QUIET = {"Pages with a password box", "Files opened in the browser", "Saved by an editing program", "Downloads that didn't finish", "Unencrypted pages", "Personal files", "Made by an image generator", "Visits from another device", "Connections to the internet"}  # too ordinary for a full scan


PROGRAM = re.compile(r"(?i)\.(exe|msi|zip|rar|7z|bat|cmd|ps1|scr|jar|iso|dll|apk)$")
BY_PLACE = defaultdict(list)  # {where to look: [(number of the rule, pattern)]}
for _n, _rule in enumerate(RULES):
    for _where, _rx in _rule[6].items():
        BY_PLACE[_where].append((_n, _rx))
OTHERS = [w for w in BY_PLACE if w not in ("name", "text", "host", "download_host", "search", "threat")]  # these look at the path of a program that ran


def host(url):
    m = re.match(r"(?i)\w+://(?:[^/@]*@)?([^/:?#]+)", url or "")
    return m[1].lower() if m else ""


def views(data):
    """Each event once, in the pieces the rules look at."""
    labels, sources = data["labels"], data["sources"]
    where = {i: x for i, x in enumerate(sources)}
    for i, e in enumerate(data["events"]):
        e = list(e) + [None] * (13 - len(e))
        kind, f = data["kinds"][e[1]], e[7] or []
        fields = {labels[f[j]]: f[j + 1] for j in range(0, len(f) - 1, 2)}
        key = kind["key"]
        title, sub = e[2] or "", e[3] or ""
        what = {"web": "looked", "search": "looked", "typed": "typed", "link": "looked", "form": "looked", "bookmark": "looked", "download": "got", "program": "ran", "run": "ran", "counted": "ran", "used": "ran", "file": "opened", "folder": "opened", "start": "start", "auto": "start",
                "service": "start", "task": "start", "place": "start", "command": "typed", "alert": "log", "login": "log", "change": "log", "script": "ran", "found": "log", "skip": "log", "off": "log", "activity": "looked", "record": "noted", "event": "noted"}.get(key, "there")
        if data["tool"] == "browsers" and key == "typed":
            what = "looked"
        if what == "there" and (fields.get("Kind", "").startswith("Signed") or where.get(e[10]) == "Browser history"):
            what = "looked" if where.get(e[10]) == "Browser history" else "log"
        yield i, e, key, title, sub, e[6] or "", fields, what


def apply(data):
    """[{id, level, title, why, innocent, next, proof, events, last}] with the most important first."""
    hits, proof = defaultdict(list), defaultdict(set)
    known = {}

    def fits(where, text):
        """Numbers of the rules that match this. Remembered: on one PC the same names and sites come back thousands of times."""
        if (where, text) not in known:
            known[where, text] = {n for n, rx in BY_PLACE[where] if rx.search(text)}
        return known[where, text]

    for i, e, key, title, sub, url, fields, what in views(data):
        command = " ".join(str(fields[k]) for k in ("Command", "Runs", "Program", "Starts", "Loads") if fields.get(k))
        if OWN_LINE.match(fields.get("Command", title)):
            continue
        site, found = host(url), set()
        if what != "looked":
            found |= fits("name", re.split(r"[\\/]", title)[-1].strip())
            found |= fits("text", "\n".join(x for x in (title, sub, command) if x))
        if site:
            found |= fits("host", site)
        if what == "got" and PROGRAM.search(re.split(r"[\\/]", title)[-1].strip()):
            for h in {site, *map(host, re.findall(r"https?://\S+", " ".join(map(str, fields.values()))))}:
                found |= fits("download_host", h) if h else set()
        if key == "search" or key == "other" and "Search" in fields:
            found |= fits("search", fields.get("Search") or title)
        if key in ("alert", "found") and "Threat" in fields:
            found |= {n for n, _ in BY_PLACE["threat"]}
        if what == "ran":
            for where in OTHERS:
                found |= fits(where, str(fields.get("Program") or sub))
        for n in found:
            hits[RULES[n][0]].append(i)
            proof[RULES[n][0]].add(what)
    out = []
    for rid, level, title, why, innocent, nxt, _ in RULES:
        if hits[rid]:
            out.append(finding(data, rid, weaker(level, proof[rid]), title, why, innocent, nxt, hits[rid], proof[rid]))
    for note in data["notes"]:
        level, innocent, nxt = NOTES.get(note["title"], ("low", "Often harmless.", "Open the events and see if you recognise them."))
        if data["tool"] == "scan" and note["title"] in QUIET:
            continue
        if level and (note["events"] or note["level"] == "look"):
            out.append(finding(data, "note-" + re.sub(r"\W+", "-", note["title"].lower()).strip("-"), level, note["title"], note["text"], innocent, nxt, list(note["events"]), set()))
    out.sort(key=lambda f: (LEVELS.index(f["level"]), -(f["last"] or 0)))
    return out


def weaker(level, proof):
    """Looking something up is less than having it."""
    return LEVELS[min(2, LEVELS.index(level) + 1)] if proof == {"looked"} and level != "low" else level


def finding(data, rid, level, title, why, innocent, nxt, events, proof):
    times = [data["events"][i][0] for i in events if data["events"][i][0]]
    names = [" ".join(str(data["events"][i][2]).split()) for i in events if len(data["events"][i]) > 2]
    names = list(dict.fromkeys(x if len(x) <= 60 else x[:59] + "…" for x in names if x))  # a whole script can be a title
    return {"id": rid, "level": level, "title": title, "why": why, "innocent": innocent, "next": nxt, "proof": next((text for k, text in PROOF if k in proof), ""), "events": events, "first": min(times) if times else None, "last": max(times) if times else None, "names": names[:6]}


def score(findings):
    """0 to 100: where to start looking. Not how guilty anybody is."""
    total = sum({"high": 34, "medium": 11, "low": 2}[f["level"]] for f in findings)
    s = round(100 * (1 - math.exp(-total / 90)))
    return s, "Nothing stands out" if s < 15 else "A few things to check" if s < 45 else "Worth a proper look" if s < 75 else "Check this PC carefully"


WEIGHT = {"alert": 40, "found": 40, "off": 40, "skip": 30, "usb": 25, "typed": 24, "command": 24, "program": 22, "run": 22, "counted": 22, "download": 22, "deleted": 20, "start": 18, "service": 18, "task": 18, "place": 30, "search": 16, "login": 14, "change": 12, "file": 12, "net": 10, "web": 6, "photo": 4}


def rank(data, findings):
    """How much each event matters, so a copy that has to be small keeps the right ones."""
    kinds, events = [k["key"] for k in data["kinds"]], data["events"]
    dim = [k["dim"] for k in data["kinds"]]
    same = defaultdict(int)
    for e in events:
        same[(e[1], e[2] if len(e) > 2 else "")] += 1
    out = [(1 if dim[e[1]] else WEIGHT.get(kinds[e[1]], 5)) + 8 // same[(e[1], e[2] if len(e) > 2 else "")] for e in events]
    near = set()
    for f in findings:
        add = {"high": 60, "medium": 35, "low": 12}[f["level"]]
        for i in f["events"]:
            out[i] = max(out[i], add + min(out[i], 30))
            if f["level"] != "low" and events[i][0]:
                near.add(events[i][0] // 600000000)
    for i, e in enumerate(events):  # what happened around something important matters too
        if e[0] and not dim[e[1]] and near and {e[0] // 600000000 + d for d in (-1, 0, 1)} & near:
            out[i] += 10
    return out
