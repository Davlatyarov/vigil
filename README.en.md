# Vigil

[Русский](README.md)

Vigil keeps foreign programs from quietly reading your passwords, sessions and wallets on Windows. It adds to an antivirus and does not replace one.

## Download

There are two installers on the [releases](https://github.com/Davlatyarov/vigil/releases/latest) page:

- `Vigil-Setup.exe` for ordinary computers with an Intel or AMD processor. If you are not sure, take this one.
- `Vigil-Setup-ARM64.exe` for computers with Windows on ARM, such as those with Snapdragon. This version is a trial: it has passed automatic tests on real ARM hardware, but nobody has used it day to day yet.

The file does not carry a paid publisher's signature yet, so Windows may warn about an unknown program. Download Vigil only from here.

## What it does

- **Guards the data of your programs.** It finds Telegram, Discord, Steam, Chrome, Edge, Firefox, Yandex Browser, Brave, Opera, FileZilla, Bitwarden, Exodus, Electrum and others by itself. You can add your own.
- **Guards browser extensions**, such as wallets and password managers, in all profiles.
- **Watches for theft through the browser.** An unknown program that starts the browser in secret or takes control of it is frozen. In other suspicious cases Vigil warns you.
- **Puts out decoys**: files with made-up passwords and wallets. Ordinary programs do not need them, but malware that steals data goes for them.
- **Watches the clipboard.** If a program swaps a wallet address you copied, Vigil restores yours.

A program that touches a decoy or data that is not its own is **frozen**. It stays open but does nothing until you decide in the journal to release it, close it or trust it.

## Installation

You need 64-bit Windows 10 or 11 (on ARM only Windows 11 has been tested) and an administrator account. Start the installer and confirm.

When you open the window, Vigil looks for a new version on GitHub. It installs it once you close the window. It only accepts files signed by its author. You can switch this off in the settings, where you can also change the language.

## If a program you need was stopped

Open the journal, right-click the entry and choose what to do. Trust only programs you know: they may then open every guarded file.

If you do not know the program, press “What now?”: Vigil lists the steps for what it touched.

Help to improve Vigil: the “Tell the author” button of an entry prepares a report without your personal data. You see it before it is sent.

## What Vigil cannot do

- Find and remove viruses.
- Always be in time when the stolen files are tiny. Telegram and Steam sessions are read in a fraction of a second: Vigil freezes the thief, but some files may already have been read. Set a passcode and two-step verification in Telegram and turn on Steam Guard. If Vigil stopped a thief at these files, end your other sessions in the Telegram and Steam settings.
- Notice malicious code inside the browser or messenger itself, or fake extensions.
- Protect against a program that already has administrator rights and switches the protection off.
- Fool someone who has studied Vigil and looks for its decoys. Their names, dates and content differ on every computer and cannot be worked out, but similar names can be guessed.
- Guard several users of one computer: it protects the one who installed it.

## Removal

Windows Settings → Apps → Vigil → Uninstall. The program, decoys, journal and scheduled task disappear, and the Windows settings go back to what they were.

The code is open under the [GNU GPL, version 3](LICENSE); in short: [terms](assets/terms.en.txt). How to report a vulnerability: [SECURITY.md](SECURITY.md). To build it, run `build.ps1`; the notes for developers are in Russian. Your data: [PRIVACY.en.md](PRIVACY.en.md).
