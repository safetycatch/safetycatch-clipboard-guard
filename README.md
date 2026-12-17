# SafetyCatch Desktop

A small background guard for your Windows PC. It protects against two tricks that install password-stealing malware or copy your sign-ins:

1. **Paste-and-run attacks ("ClickFix", "FileFix").** A web page, email or chat secretly puts a command on your clipboard and tells you to "press Win+R, then Ctrl+V, then Enter" to "prove you are human" or "fix a problem". SafetyCatch Desktop sees the command arrive on the clipboard, **replaces it with a harmless one-line warning**, and tells you in plain words not to paste it.
2. **Browser cookie-theft launches.** Malware can restart your browser in a hidden remote-control mode and copy the cookies that keep you signed in. SafetyCatch Desktop notices such a launch and warns you: *"Your browser was started in a remote-control mode that malware uses to copy your logins."*
3. **Cryptocurrency theft through the clipboard** (0.4.0). "Clipper" malware swaps a wallet address you copied for the criminal's; "address poisoning" plants a look-alike address in your transaction history; fake support and "wallet check" pages ask you to paste your recovery phrase. SafetyCatch Desktop notices a copied address that is replaced by a different one a moment later, a copied address that starts or ends like one you copied earlier but is different, and a wallet recovery phrase or private key on the clipboard.

Everything happens on your computer. Nothing is uploaded. There is no account and no telemetry.

- **Who it is for:** ordinary Windows users, and the people who look after their computers.
- **Status:** 0.7.4, a test version. Windows 10 and 11. Part of the [SafetyCatch](https://github.com/safetycatch/safetycatch#readme) suite; detection of dangerous commands comes from [safetycatch-engine](https://github.com/safetycatch/safetycatch-engine).
- **What it is not:** an antivirus. It guards two specific moments. Keep Microsoft Defender (or your antivirus) on.

## Install and run

You need Windows 10 or 11 and [Node.js](https://nodejs.org/) 22.18 or newer (the LTS installer from nodejs.org). Windows PowerShell 5.1 is already part of Windows. No administrator rights are needed, and no native program is built or installed: it runs on Node.js. (The helper only has Windows PowerShell compile, in memory, a one-line declaration of the Windows function that counts clipboard changes; see [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).)

Open **Command Prompt** (Start, type `cmd`) and install it with one command. The line for the newest version is always on the [latest release](https://github.com/safetycatch/safetycatch-clipboard-guard/releases/latest).

```bat
npm install -g https://github.com/safetycatch/safetycatch-clipboard-guard/releases/download/v0.7.4/safetycatch-clipboard-guard-0.7.4.tgz

rem run the guard in this window (Ctrl+C stops it)
safetycatch-desktop start
```

To check that the file you downloaded was built by this repository's release workflow from the tagged source (optional, needs the [GitHub CLI](https://cli.github.com/)): `gh attestation verify safetycatch-clipboard-guard-0.7.4.tgz -R safetycatch/safetycatch-clipboard-guard`. The package also holds `dist/BUILDINFO.json`, which names the detection engine version and commit it was built and tested with (pinned in `engine.lock.json`).

If PowerShell answers "running scripts is disabled on this system", use Command Prompt instead: PowerShell blocks the small launcher files npm adds, Command Prompt does not.

To remove it later: `safetycatch-desktop cleanup --data` (takes away the startup shortcut, settings and logs), then `npm uninstall -g safetycatch-clipboard-guard`. To update, run the install line of the newer release.

To build it from source instead:

```powershell
# in the SafetyCatch folder, once
cd safetycatch-engine;  pnpm install --frozen-lockfile;  pnpm run build;  cd ..
cd safetycatch-clipboard-guard; pnpm install --frozen-lockfile;  pnpm run build

# run the guard in this window (Ctrl+C stops it)
node dist\safetycatch-desktop.mjs start
```

You will see a line such as `SafetyCatch Desktop 0.7.4 is running. Clipboard guard: remove dangerous commands and warn. Browser watch: on.` Leave the window open, or let it start by itself when you sign in (next section).

If you built it from source, `safetycatch-desktop` in the examples below means `node dist\safetycatch-desktop.mjs`.

### Start it when you sign in

```powershell
safetycatch-desktop install-startup      # adds one shortcut to your Startup folder
safetycatch-desktop uninstall-startup    # removes it again
```

This is the only command that makes the guard start by itself, and it only does so when you run it. It creates a single shortcut, `SafetyCatch Desktop.lnk`, in your personal Startup folder (you can see and disable it under Task Manager > Startup apps). The guard then starts hidden at sign-in; a console window may flash for a moment. Check on it with `safetycatch-desktop status`, stop it with `safetycatch-desktop stop`. If you prefer a visible, minimised window that you can simply close, use `safetycatch-desktop install-startup --visible`.

### Commands

| Command | What it does |
|---|---|
| `safetycatch-desktop start` | Runs the guard in this window and prints a line for every alert. Ctrl+C stops it. |
| `safetycatch-desktop stop` | Asks a running guard to stop. Asks you to type a code first (see "Escape hatches"). |
| `safetycatch-desktop status` | Is it running, since when, how many copies it saw, when the last alert was. `--json` for scripts. |
| `safetycatch-desktop check-clipboard` | Checks what is on the clipboard right now and explains the result. Changes nothing. Exit code 0 = no warning signs or low, 1 = medium, 2 = high or critical. |
| `safetycatch-desktop log [-n 20]` | Recent alerts: time, level, rule names. Never any clipboard text. |
| `safetycatch-desktop config get [name]` / `config set <name> <value>` | Show or change settings (table below). |
| `safetycatch-desktop restore` | Puts the last removed text back on the clipboard, after a typed confirmation. |
| `safetycatch-desktop install-startup` / `uninstall-startup` | Start at sign-in, or stop doing so. |
| `safetycatch-desktop cleanup [--data]` | Removes what the program added to Windows (below); with `--data` also its settings and logs. |

Add `--lang es` (or `fr`, `pt`, `ar`, `hi`, `ur`, `id`) to any command for another language.

### Settings

| Name | Values | Default | Meaning |
|---|---|---|---|
| `mode` | `neutralize`, `warn`, `off` | `neutralize` | What to do with a dangerous command on the clipboard: replace it and warn, warn only, or do not look at the clipboard at all. |
| `browserWatch` | `on`, `off` | `on` | Watch for browsers started in remote-control mode. |
| `remoteWatch` | `on`, `off` | `on` | Say so when a remote-control program (AnyDesk, TeamViewer, Quick Assist and others) starts. |
| `cryptoWatch` | `on`, `off` | `on` | Warn about a swapped or look-alike wallet address and about a recovery phrase on the clipboard. |
| `notify` | `auto`, `toast`, `window`, `both` | `auto` | How alerts appear: a Windows notification, a window that stays on top, or both. `auto` (0.7.0): a notification when the danger was already removed; notification **and** window when the alert is your only protection (warn mode, a look-alike wallet address, a browser started in remote-control mode), because warnings that look like every other notification get dismissed by habit. Settings saved by an older version keep their choice. |
| `language` | `auto`, `en`, `es`, `fr`, `pt`, `ar`, `hi`, `ur`, `id` | `auto` | Language of alerts and messages. |
| `clipboardIntervalMs` | 100 to 2000 | 250 | How often the clipboard is looked at. |
| `browserIntervalMs` | 1000 to 60000 | 3000 | How often the list of browser processes is looked at. |
| `restoreMinutes` | 1 to 60 | 10 | How long a removed text can still be restored. |

**Why "replace" is the default.** The whole attack takes a few seconds: the page copies the command and immediately asks you to paste it. A notification can be missed, covered by a full-screen window, or silenced by Do Not Disturb. A replaced clipboard cannot be missed: whatever you paste is the sentence "WARNING from SafetyCatch. A dangerous command was removed from your clipboard...", which does nothing in Run, PowerShell or a terminal. The cost of a false alarm is small and reversible (`safetycatch-desktop restore`). People who copy risky one-liners on purpose every day can switch to `warn`.

## What you see when something happens

- **A dangerous command was copied** (default mode): a Windows notification "Do not paste! Dangerous command found" from *SafetyCatch*, and your clipboard now holds the one-line warning. If you paste, you paste the warning.
- **A browser was started in remote-control mode**: a notification naming the browser, saying whether it was opened on your real profile, and what to do if it was not you (close the browser, scan for viruses, sign out everywhere, change passwords from another device).
- **A remote-control program started** (AnyDesk, TeamViewer, Quick Assist, ScreenConnect, RustDesk, UltraViewer, LogMeIn Rescue, NetSupport, Chrome Remote Desktop and others): a calm notice, "AnyDesk just started. Who asked you to open it?", explaining that callers who pose as your bank, tech support or a refund department ask people to install exactly this, and what to do if that happened. Nothing is blocked or closed: these programs have honest uses, and only you know whether you asked for help. Programs already running when the guard starts, or starting in the first minute after it (with everything else at sign-in), are not reported, so a computer your IT department can reach does not get a notice at every sign-in. One notice per program per ten minutes; every start is in `safetycatch-desktop log`. Program names come from [LOLRMM](https://lolrmm.io) (Apache-2.0).
- **A copied wallet address was swapped a moment later** (Bitcoin, Ethereum and other EVM chains, TRON, Litecoin, Dogecoin, TON, Monero, Solana): "Do not pay! A wallet address was swapped". In the default mode the swapped address is removed from the clipboard and replaced by a one-line notice. The alert says this is what clipper malware does and to scan the computer and check the address on a second device.
- **A long code was replaced by a wallet address a moment later** (0.6.0): you copied a run of 26 to 110 letters and digits that is not an address (an id, a token, a hash), and within two seconds, with nothing in between, a valid address with the same start (`1`, `3`, `bc1`, `0x`, `T`, `L`, `M`, `D`, `A`, `4`, `8`, `ltc1`) took its place. Some clipper malware matches "this start plus many letters" loosely and swaps such codes too. The alert and the action are those of a swap. Solana and TON addresses have no fixed start, so they are not judged this way.
- **A copied wallet address looks like one you copied earlier** (the same first 3 and last 4 characters, or the same first or last 6, but a different address): "Check this wallet address: it looks like another one", with how address poisoning works. The clipboard is left alone: only you know which address is right.
- **A wallet recovery phrase is on the clipboard** (12 to 24 words from one of the ten BIP-39 lists, English, Spanish, French, Italian, Portuguese, Czech, Japanese, Korean and Chinese in both scripts, with a valid checksum, numbered or not): a warning that whoever gets the words can empty the wallet and that no real wallet, exchange or support person asks for them. In the default mode the phrase is taken off the clipboard after one minute, unless you copied something else first. Phrases copied from a password manager that marks them private are not seen at all.
- **A wallet private key is on the clipboard** (Bitcoin's wallet import format, the 51 or 52 characters starting with 5, K or L, with a valid checksum): the same kind of warning and the same one-minute clearing as for a recovery phrase.
- If Windows notifications are turned off for SafetyCatch, a small window that stays on top is shown instead. Enter and Space do not close it by accident; the button or Esc does.

## Escape hatches (on purpose, with friction)

Sometimes the "dangerous command" is one you copied yourself, for example a developer installing a tool.

- `safetycatch-desktop restore` puts the removed text back. It first explains why the text was removed and asks you to **type a four-digit code that is generated at that moment**. A pasted block of commands cannot know the code, and without a real terminal there is nothing to type into, so a web page cannot talk a script into restoring its own payload.
- The same typed code is required for `safetycatch-desktop stop`, `config set mode warn`, `config set mode off`, `config set browserWatch off`, `config set remoteWatch off` and `config set cryptoWatch off`.
- A pasted command that would do one of these things (for example a page telling you to paste `safetycatch-desktop config set mode off`) is itself treated as a dangerous command. **Type these commands; do not paste them.**

## Privacy

The clipboard holds passwords, private messages and bank details. The program is built around that fact.

**What is read**

- The **text** on the clipboard, when it changes. Nothing else: not images, not files.
- Content that an app marked **"do not monitor"** is **not read at all**. Password managers do this with the Windows clipboard format `ExcludeClipboardContentFromMonitorProcessing`. The helper checks for it before it touches the text.
- Content marked only **"do not keep in clipboard history" or "do not sync"** (`CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0) is read and checked **in memory only** (since 0.5.4). Chrome and Edge mark every copy made in an Incognito or InPrivate window this way, so skipping it let a fake "verify you are human" page in a private window put any command on the clipboard unchecked. For such text the wallet watch keeps no memory, no copy is kept to be put back, and, as for all text, nothing is written anywhere. A browser's own password tool may copy a password with the same markers: it is dropped by the pre-filter at once (a password does not look like a command) and never stored. (One exception that is not private content: an entry you pick from Windows clipboard history with Win+V carries the first marker too, added by Windows itself. Those entries are checked, otherwise a removed command could be fetched back from the history unseen.)
- For the browser watch: the list of running browser processes with their command lines, and the program that started each browser. For a profile folder named on such a command line: whether it exists, when it was created and how large its cookie file is (sizes and dates only; no file is opened).

**What happens to it**

- Clipboard text that does not look like a command (a name, a password, a link, a sentence) is dropped immediately by a cheap pre-filter and never analysed.
- Command-like text is analysed in memory by the engine.
- **Clipboard text is never written to disk, never logged, never put into a notification and never sent anywhere.** The alert log contains the time, the level and rule names such as `cmd.combo.lure`. The log format has no field that could hold text.
- Only when a dangerous command was replaced is its text kept, in memory, for `restoreMinutes`, so that you can restore it. It is forgotten after that time and when the guard stops.
- Of a copied wallet address the guard keeps, in memory only, a salted hash and its first and last six characters (at most 64 addresses), to notice a swap or a look-alike. A recovery phrase is not kept at all: only the clipboard change number, to clear it after a minute. A private key is treated the same way. Of a long code that is not an address only its first four characters and the time are kept, in memory, until the next clipboard change. The log says `coin.swap`, `coin.swap-token`, `coin.lookalike`, `coin.phrase` or `coin.key`, never the address, the words or the key. A removed address, phrase or key cannot be restored.
- Browser command lines and paths are looked at in memory only. The log gets the browser's name, its process number and the file name of the program that started it.

**What is stored on disk** (all under `%APPDATA%\SafetyCatch\desktop\`, per user):

| File | Content |
|---|---|
| `config.json` | Your settings. |
| `alerts.log` (+ `.1`) | One line per alert: time, kind, level, rule names, what was done. At most about 1 MB in total. |
| `service.log` (+ `.1`) | Start, stop and helper restarts, as fixed words. |
| `status.json`, `service.lock`, `control\` | Whether the guard is running, its counters, and requests from the command line (`stop`, `restore`). |

**What it changes on your PC**

| Change | When | How to undo |
|---|---|---|
| The folder above | when it first runs | `safetycatch-desktop cleanup --data` |
| One per-user registry key, `HKCU\Software\Classes\AppUserModelId\SafetyCatch.Desktop`, holding the name Windows shows on notifications | at the first alert | `safetycatch-desktop cleanup` |
| Windows' own entry for SafetyCatch under Settings > System > Notifications | after the first notification | `safetycatch-desktop cleanup` asks Windows to drop it; Windows may keep its entry |
| The Startup shortcut | only when you run `install-startup` | `safetycatch-desktop uninstall-startup` |

Nothing needs administrator rights; nothing is installed for other users.

## Network use

**None.** The program makes no network requests, resolves no names and sends no telemetry. Neither does the helper. The engine's lists are bundled. (A test in the suite fails if the helper script ever contains a networking command.)

## Limitations

Please read these. A guard that overstates what it does is dangerous.

**The clipboard guard**

- **It reads clipboard text only.** It cannot stop anyone from *typing* a command by hand, from being talked through it on the phone, or from downloading and running a file.
- **It is a race.** The clipboard is looked at four times a second, so a command is usually replaced within about 0.3 seconds of being copied (measured: 0.29 to 0.34 s on the development machine). Someone who pastes faster than that, or a program that pastes for you, wins the race. You still get the warning.
- **Clipboard history (Win+V).** If Windows clipboard history is on, the dangerous command stays in the history after the clipboard itself was cleaned. Picking it from the Win+V list pastes it at once; the guard notices and warns right afterwards, but it cannot prevent that paste. Removing the entry from the history is on the roadmap.
- **It only knows what the engine knows.** Detection is by rules, not by running the command. New disguises, long multi-step scripts, and commands in languages the engine has no rules for (Python or Node one-liners that download and run code) can be missed. A plain link on its own is not treated as a command.
- **Very long text.** Only the first 400,000 characters of clipboard text are checked.
- **"I am not a robot" wording alone is not an alert.** The engine rates that wording as high wherever it appears; the desktop guard only acts when there is also something command-like in the text, so that copying a sentence from an article is not a false alarm.
- **False alarms happen.** A legitimate one-liner that downloads and runs a script looks exactly like an attack unless it comes from a project the engine knows. Use `restore`, or `warn` mode.
- **Polling.** Looking at the clipboard four times a second very occasionally collides with another program opening the clipboard at the same instant. Well-behaved programs retry.
- **A clipboard held by another program cannot be read by anyone.** If some program keeps the clipboard open (this happened on the development machine), the guard cannot see what is copied. It does not pretend otherwise: after about ten seconds the guard's window and `safetycatch-desktop status` say "The clipboard cannot be read right now... copied commands are NOT checked", and say so again when it works again.
- **Rich content is not restored.** `restore` gives the text back as plain text.

**Wallet addresses and recovery phrases**

- **A fast swap is missed.** The clipboard is looked at four times a second. Clipper malware that swaps the address within a few milliseconds of the copy, before the guard has looked, leaves only its own address for the guard to see, and a single address cannot be judged. Only slower swappers are caught (some poll the clipboard on a timer). Check the address you pay on a second device either way.
- **Look-alikes are compared only with addresses copied while the guard was running**, and only since it last started: nothing about addresses is written to disk. An address you only ever typed, scanned or picked from a contact list is not known.
- **Only whole addresses are checked**: an address on its own (spaces around it are fine), not inside a sentence or a `bitcoin:` link. Bitcoin (legacy, P2SH, SegWit, Taproot), Litecoin, Dogecoin, TRON, TON and Monero addresses must pass their checksum. Two kinds have no checksum to test: Ethereum-style addresses are 40 hex digits (so the same check covers every EVM chain), and a Solana address is any 32 bytes written in Base58, so other text of that shape (some keys and identifiers) is taken for one. XRP, Cardano, Bitcoin Cash and others are not recognised.
- **Both spellings of a TON wallet count as one address** (the ones starting EQ and UQ), so copying one after the other is not a swap. Test-network addresses of any coin are ignored.
- **Recovery phrases in the BIP-39 format only**, in its ten word lists. Electrum's and Monero's own phrase formats and phrases with a typo are not recognised.
- **Private keys in Bitcoin's wallet import format and Solana's exported form** (since 0.5.4: 64 bytes in Base58, a seed followed by its own public key, which is checked, so a transaction signature is not mistaken for a key). An Ethereum private key is 64 hex digits, which is also what a file hash looks like, so it is not reported.
- Copying two different addresses yourself within two seconds gives a false "swapped" alarm; the alert says so. The same holds for copying a long code and then an address with the same start (0.6.0).

**The browser watch is a tripwire, not prevention**

- It tells you *after* a browser was started in remote-control mode. It does not block the launch, and it cannot tell whether anything was copied.
- The process list is looked at every three seconds. A launch that is over in less time can be missed entirely.
- **Recent Chrome (136 and later) ignores the remote-debugging switches on the default profile**, so thieves now copy the profile to another folder first. The guard tries to notice that (a folder created minutes ago that already holds a sizeable cookie file), but a copy made earlier, or with its dates preserved, looks like any developer's test profile.
- **Stealers have other techniques** that involve no browser launch at all: reading the browser's memory, attaching a debugger, abusing the browser's own elevation service, reading Firefox's files directly. None of these are seen here. Watching which program opens the cookie files needs a signed system service (roadmap).
- The verdict depends on the names and locations of programs, which the launching program controls. A thief who studies the rules can stay under them. Developers who automate their real profile will get alerts; `config set browserWatch off` stops them.
- Only processes named `chrome.exe`, `msedge.exe`, `brave.exe`, `vivaldi.exe`, `opera.exe` and `firefox.exe` are watched. A renamed copy of a browser is not.

**The program itself**

- **Windows only for now.** On macOS and Linux only `status`, `log` and `config` work; nothing is watched. Adapters for them are on the roadmap. (macOS 26.4 and later warns about pasted Terminal commands by itself.)
- **It runs as you, not as a protected service.** Malware that is already running as you can stop it, change its files or its settings. It is a guard for the moment *before* malware runs. A copied command that would do this (write or delete files in `%APPDATA%\SafetyCatch\desktop`, end the SafetyCatch process or remove its start-up entry) is treated as dangerous, and when the settings are lowered while the guard runs, a notification says so, whoever made the change (0.7.0). Neither stops a program that is already running.
- **Unsigned.** The helper is a PowerShell script started with `-ExecutionPolicy Bypass`, checked against a hash built into the program. Organisations that only allow signed scripts will block it. A natively signed service is the plan for version 2.
- **Do Not Disturb** hides notification banners. The clipboard is still replaced; with `notify` set to `auto` the alerts that are your only protection also open a window, and `both` or `window` give one for every alert.
- **Languages.** Alerts and prompts are translated by machine into Spanish, French, Portuguese, Arabic, Hindi, Urdu and Indonesian and still need review by native speakers. Other command-line text is English.
- **Cost.** Two background processes: Node (about 60 MB, 0.15 % of one processor core) and PowerShell (about 80 MB private memory; with the clipboard left alone 0.4 to 0.9 % of one core, more while many browser processes start). Measured on one 8-core laptop; see [docs/PERFORMANCE.md](docs/PERFORMANCE.md).

## How it works, briefly

A Node.js service makes every decision. A small PowerShell script (`helper/safetycatch-helper.ps1`) is the only part that touches Windows: it watches the clipboard and the process list, and shows notifications. They talk over the helper's standard input and output, one JSON object per line. The helper contains no compiled code apart from a one-line declaration of the Windows function that counts clipboard changes, is verified by SHA-256 before every start, is restarted with a growing delay if it stops, and exits by itself when the service is gone. See [docs/HOW_IT_WORKS.md](docs/HOW_IT_WORKS.md).

## Development

```powershell
pnpm run check      # typecheck + tests + build; must pass before a change is merged
pnpm test           # 390+ tests; on Windows a few start the real helper (idle, no clipboard access)
pnpm run smoke      # Windows only: real clipboard, real notification; saves and restores your clipboard text
pnpm run pin-helper # after editing helper/*.ps1: update the pinned hashes
```

The smoke run refuses to start unless called through `pnpm run smoke`, and stops without changing anything if your clipboard holds something it could not put back (private content, an image, files) or cannot be read. It puts your clipboard text back at the end, but its harmless test texts stay in Windows clipboard history (Win+V) if that is switched on. Manual checks are described in [docs/MANUAL_TEST.md](docs/MANUAL_TEST.md).

## Dependencies

| Package | Version | License | Why |
|---|---|---|---|
| [safetycatch-engine](https://github.com/safetycatch/safetycatch-engine) | 0.1.36, pinned by commit in `engine.lock.json` (`link:../safetycatch-engine` during development) | Apache-2.0, rules CC-BY-4.0 | Analyses clipboard text as a possible paste-and-run command and provides the translated rule titles. Pure TypeScript, no network. Bundled into the program file in `dist/` together with its one dependency, `tldts` 7.6.4 (MIT; Public Suffix List data, MPL-2.0). |
| [@scure/bip39](https://github.com/paulmillr/scure-bip39) | 2.4.0 (exact) | MIT | Only its ten BIP-39 word lists are bundled (about 0.4 MB of the program file), to recognise recovery phrases; the checksum is computed with Node's own SHA-256. Released 2026-08-28. |
| [@noble/hashes](https://github.com/paulmillr/noble-hashes) | 2.4.0 (exact) | MIT | Keccak-256, the hash in a Monero address's checksum (Node's own SHA-3 is a different function). Already a dependency of @scure/bip39. No dependencies of its own. Released 2026-08-27. |

No other runtime dependency and no native add-on. Development only: `typescript` 7.0.2, `esbuild` 0.28.2, `@types/node` 24.19.4. `pnpm audit --prod`: 0 vulnerabilities (2026-11-26). Windows components used at run time: Windows PowerShell 5.1, the .NET Framework and the Windows notification API, all part of Windows.

## License

Apache-2.0 (see [LICENSE](LICENSE)); third-party notices in [NOTICE](NOTICE). Copyright 2026 The SafetyCatch Authors.

See also: [THREAT_MODEL.md](THREAT_MODEL.md), [ROADMAP.md](ROADMAP.md), [SECURITY.md](SECURITY.md), [CONTRIBUTING.md](CONTRIBUTING.md), [CHANGELOG.md](CHANGELOG.md).
