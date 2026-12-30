<div align="center">

<img src="docs/images/logo.png" width="96" height="96" alt="Vigil logo">

# Vigil

**A helper for your antivirus: stops the theft of passwords, accounts and wallets**

[Русский](README.md) · **English**

[![Download for Windows](https://img.shields.io/badge/Download_for_Windows-2f80ed?style=for-the-badge)](https://github.com/Davlatyarov/vigil/releases/latest/download/Vigil-Setup.exe)

[![Version](https://img.shields.io/github/v/release/Davlatyarov/vigil?label=version&color=2b3440)](https://github.com/Davlatyarov/vigil/releases/latest)
[![Windows 10 and 11](https://img.shields.io/badge/Windows-10%20and%2011-2b3440)](#requirements)
[![GPL-3.0 license](https://img.shields.io/badge/license-GPL--3.0-2b3440)](LICENSE)

[Download](#download-and-install) · [Features](#what-it-does) · [How it differs](#how-vigil-differs) · [Guide](#how-to-use-it) · [Questions](#questions) · [Limits](#what-vigil-cannot-do)

</div>

<p align="center"><img src="docs/images/demo-en.webp" width="800" alt="Vigil stops a program that opened a decoy: the freeze, the notification and the Close it button in the journal"></p>
<p align="center"><sub>A made-up example: the Vigil window is real, the malware is drawn. The pictures below show made-up examples too.</sub></p>

A password stealer usually arrives with a “free” program, a cheat or a cracked game. Within seconds it copies browser passwords and cookies, the Telegram session, the Discord token and wallet files, and sends them to its owner. After that it often needs neither your password nor a text message code: the stolen session is already signed in.

Vigil watches these files themselves. If a foreign program opens them, Vigil **freezes** it and asks you what to do. It does not have to know the malware beforehand.

**Keep your antivirus on.** Vigil adds to it and does not replace it.

## How it works

1. **Guarding.** Vigil finds your browsers, messengers and wallets and learns which files belong to which program.
2. **Decoys.** Next to them it puts files with made-up passwords and wallets. Ordinary programs do not need them, but a thief collects everything.
3. **Freezing.** A program that touches a decoy or data that is not its own is stopped, together with the programs that started it and those it started, unless they are installed programs. It stays in memory but does nothing.
4. **You decide.** The journal shows the program and the file it opened. You can close it or, if this was a mistake, trust it.

## What it does

### Guards the data of your programs

| | What it finds by itself |
| --- | --- |
| Browsers: passwords, cookies, cards | Chrome, Edge, Firefox, Yandex Browser, Brave, Opera, Opera GX |
| Browser extensions | data of all extensions in all profiles, including MetaMask, Phantom, Trust Wallet and Bitwarden |
| Messengers | Telegram (and copies in other folders), Discord, Signal, Viber |
| Games | Steam |
| Wallets | Exodus, Electrum, Atomic Wallet, Ledger Live |
| Passwords and keys | Bitwarden, FileZilla, SSH keys (switch these on yourself on the Protection page) |

You can add any other program by hand.

### Puts out decoys

- Their names, dates and content differ on every computer, so they cannot be worked out in advance.
- They lie in hidden folders on the desktop, in Documents and Downloads, and where wallets and browsers keep their data.
- Vigil usually stops a program that opens a decoy **before it has read the first byte**.
- Four decoys are large, 5–10 MB each. If a thief does start to read them, it is unlikely to finish sending them.
- If somebody changes a decoy, Vigil asks whether the file is yours and keeps guarding it until you answer.

### Notices theft through the browser itself

Some thieves leave the files alone, start your browser and take the cookies from it. If an unknown program starts the browser in secret or controls it from outside, Vigil freezes that program. In other suspicious cases, such as somebody opening the browser's memory, it only warns you: programs may have honest reasons.

### Watches the clipboard

Some malware replaces a wallet address you copied with its own. Vigil notices the swap and restores yours. It knows the addresses of Bitcoin, Ethereum and compatible networks, TRON (USDT TRC-20), TON, Solana, Litecoin and Monero.

### Tells you what to do next

<p align="center"><img src="docs/images/journal-en.png" width="800" alt="The Vigil journal: stopped programs and the buttons for the chosen entry"></p>

The “What now?” button lists the steps for exactly what the program touched: where to end sessions, which passwords to change and in what order.

## How Vigil differs

An antivirus, a password manager and Vigil do different jobs and work best together.

| | Antivirus | Password manager | Vigil |
| --- | --- | --- | --- |
| Main question | Does this file look like malware? | Where to keep passwords safely? | Who is opening your passwords and sessions? |
| A new, still unknown thief | may miss it | not its job | notices when the thief opens a guarded file or a decoy |
| Telegram, Discord and Steam sessions | usually no separate guard | not guarded | guarded |
| Swapped wallet address | if it knows the malware | not watched | restores your address |
| Finding and removing malware | yes | no | **no** |
| When it is wrong | the file is in quarantine | — | the program is paused and can be released |

Also worth knowing:

- **It sends nothing about you.** No server, accounts, ads or statistics.
- **Install and forget.** Vigil starts with Windows by itself. You get a message when something was caught. It looks for updates only when you open the window.
- **You hardly notice it.** On our computer it takes about 2% of one processor core and 7–14 MB of memory.
- **Open source.** Anybody can check what it does. It is free.
- **Updates cannot be faked.** Vigil only accepts files signed by its author.
- **It leaves completely**, decoys included, and restores the Windows settings.

What it cannot do is written down honestly [below](#what-vigil-cannot-do).

## Download and install

| Your computer | File |
| --- | --- |
| An ordinary one with an Intel or AMD processor. If in doubt, take this one | [**Vigil-Setup.exe**](https://github.com/Davlatyarov/vigil/releases/latest/download/Vigil-Setup.exe) |
| Windows on ARM, for example Snapdragon | [**Vigil-Setup-ARM64.exe**](https://github.com/Davlatyarov/vigil/releases/latest/download/Vigil-Setup-ARM64.exe) (trial) |

The ARM version has passed automatic tests on real ARM hardware but has not been tried in everyday use yet.

1. Start the installer and confirm.
2. Windows asks for administrator permission. Without it Vigil may miss very quick reads.
3. A window opens and shows what Vigil found and now guards.

### If Windows warns about an unknown program

The file does not carry a paid publisher's signature yet, so SmartScreen may show a warning. Download Vigil only from this page. You can check the file in PowerShell, in the folder you saved it to:

```powershell
(Get-FileHash .\Vigil-Setup.exe -Algorithm SHA256).Hash
```

Compare the result with the SHA-256 next to the file on the [release](https://github.com/Davlatyarov/vigil/releases/latest) page. If they match and you trust this page, choose “More info” → “Run anyway”. If they differ, do not start the file.

### Requirements

- 64-bit Windows 10 or 11 (on ARM only Windows 11 has been tested).
- An administrator account.

## How to use it

There is nothing to do after the installation: Vigil starts with Windows and sits next to the clock.

### Check that it works

Settings → Check → **Check the decoys**. Vigil starts a harmless program that opens a decoy, and an entry marked “Vigil check” appears in the journal. Next to it is a similar check for the clipboard.

Do not open the decoys yourself: Vigil will take it for an attack.

### If Vigil stopped something

Open the journal and click the entry.

| You… | What to press |
| --- | --- |
| do not know this program | **Close it**, then **What now?** and follow the steps |
| know it and started it yourself | **Trust**, and it carries on |
| know it, but it broke after being stopped | **Trust and start** |
| are not sure | **Show in folder** and scan the file with your antivirus. While frozen, it does nothing |

Trust only programs you know: they may then open every guarded file. You can change your mind in Settings → Trusted.

The usual false alarms are backup programs, disk cleaners and a browser that imports passwords from another one. The **Tell the author** button helps to fix them: it prepares a report without your personal data, and you see it before it is sent.

### Add your own program

Protection → Programs → **Add a program**. Choose its `.exe` file, then the folder with its data. “Find installed” searches for known programs again.

### Choose what happens to an intruder

The Overview page offers three responses:

- **Freeze it** (the default): stop it and wait for your decision.
- **Close it**: close it at once. If it touched the data of a program and not a decoy, Vigil only freezes it, so that a mistake can be put right.
- **Only tell me**: do not interfere, show a notification. Your data is not protected then.

<details>
<summary><b>Pictures of the other pages</b></summary>
<br>
<p align="center"><img src="docs/images/overview-en.png" width="800" alt="The Vigil window: the computer is protected, the choice of response and the latest events"></p>
<p align="center"><img src="docs/images/decoys-en.png" width="800" alt="The Protection page: clipboard and decoy files"></p>
<p align="center"><img src="docs/images/settings-en.png" width="800" alt="The Settings page"></p>
</details>

## Questions

**Do I still need an antivirus?**
Yes. Vigil does not find or remove malware.

**How do updates arrive?**
When you open the window, Vigil looks for a new version on GitHub, and it installs it once you close the window. You can switch this off in the settings. You can also update by hand: start the new installer, and your settings and journal are kept.

**A strange folder with a wallet appeared on my desktop or in Documents. Is it malware?**
Most likely it is a decoy of Vigil. These folders are normally hidden and only visible if File Explorer shows hidden files. You can remove them in Protection → Decoys and clipboard → Decoys in your own folders.

**Will decoys end up in the cloud?**
They may: OneDrive, Dropbox, Google Drive, iCloud and Yandex Disk copy whole folders. The decoys contain no real data.

**Can I hide the icon next to the clock?**
Yes, in Settings → General. The protection goes on, and the window opens from the Start menu.

**What if a thief was on the computer before Vigil?**
Vigil cannot bring back what was stolen. Scan the computer with an antivirus, end foreign sessions and change your passwords from another, clean device.

**How do I change the language?**
It follows Windows, Russian or English. You can change it in Settings → General.

## What Vigil cannot do

- **Find and remove malware.**
- **Always be in time when the stolen files are tiny.** Telegram and Steam sessions are read in a fraction of a second: Vigil freezes the thief, but some files may already have been read. Set a passcode and two-step verification in Telegram and turn on Steam Guard. If Vigil stopped a thief at these files, end your other sessions in the Telegram and Steam settings.
- **Always stop a program before the first byte.** We tested six common ways of reading a file, and Vigil was faster than all of them at the decoys. But `cat` from Git Bash, for example, manages to read a decoy before it is frozen.
- **Notice malicious code inside the browser or messenger itself**, or fake extensions.
- **Protect against a program that already has administrator rights** and switches the protection off.
- **Fool someone who has studied Vigil** and looks for its decoys. They cannot be worked out, but similar names can be guessed.
- **Guard several users of one computer:** it protects the one who installed it.

## What changes on the computer

- The program is in `C:\Program Files\Vigil`, its settings and journal in the `Data` subfolder, its text log in `Logs`. Only administrators can read the settings, the journal and the list of decoys.
- Task Scheduler gets a task named `Vigil` that starts it when you sign in.
- Decoys lie in hidden folders of the user, next to browser profiles and in the folders `%APPDATA%\Ethereum`, `Zcash`, `Bytecoin`, `com.liberty.jaxx`, `Kotatogram Desktop`, `%LOCALAPPDATA%\7Star` and `Torch`. If such a folder already exists, Vigil leaves it alone.
- Windows starts to record in the security log who reads the guarded files.

## Your data

Vigil tells nobody anything about you. It contacts GitHub for a new version when you open the window. It does not store the content of your passwords, sessions and wallets. Details: [PRIVACY.en.md](PRIVACY.en.md).

## Removal

Windows Settings → Apps → Vigil → Uninstall, or Settings → General → Remove Vigil at the bottom of the page. The program, decoys, journal and scheduled task disappear, and the Windows settings go back to what they were.

## For developers

Vigil is written in Rust and has no driver. You can build it in PowerShell:

```powershell
.\build.ps1
```

The result is `target\release\Vigil.exe`. The design, tests and releases are described in [DEVELOPMENT.md](DEVELOPMENT.md) (in Russian).

## Help the project

- Vigil was wrong or missed something? [Tell us](https://github.com/Davlatyarov/vigil/issues/new/choose). Everyone can see that page: do not add passwords, wallet addresses or malware.
- Found a way around the protection? Report it privately as described in [SECURITY.md](SECURITY.md).
- If Vigil was useful to you, give it a star: it helps others to find it.

## License

The code is open under the [GNU GPL, version 3](LICENSE); in short: [terms](assets/terms.en.txt). Other people's code inside the program is listed in [THIRD-PARTY.txt](THIRD-PARTY.txt).
