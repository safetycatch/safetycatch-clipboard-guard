# Changelog

All notable changes to this project are documented here. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the project uses [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [0.7.6] - 2026-12-17

### Changed

- Built with detection engine 0.1.38 (`engine.lock.json` pins its commit; 0.7.5 was built with 0.1.37). What changes for copied commands: a command is rated "official installer" only when every host it fetches from, in any part of it (also inside `$(...)` or backquotes, as a bare host name or as a value of an option), is a listed installer address; before, an unlisted fetch could hide in a part the 0.1.37 check did not split on. The engine's link and download changes do not affect this guard (it checks commands only).
- Checked with the unit tests (401 pass), the type check, knip and the build. The real-desktop smoke run (`pnpm run smoke`) was tried once for this release and stopped without changing anything: the Windows clipboard on the test PC was still held open by another program.

## [0.7.5] - 2026-12-17

### Changed

- Built with detection engine 0.1.37 (`engine.lock.json` pins commit `a471234`; 0.7.4 was built with 0.1.36). What changes for copied commands: a command that pairs an official installer address with a download from an unlisted host in another part (after `;`, `&&`, `||` or a new line) is no longer rated "official installer"; up to 12 encoded payloads in one command are decoded (was 5), and a command with more is marked as not fully checked instead of passing on the first ones. The engine's link, page and download changes do not affect this guard (it checks commands only).
- Checked with the unit tests (401 pass), the type check, knip and the build. The real-desktop smoke run (`pnpm run smoke`) was not run for this release: the Windows clipboard on the test PC stayed locked by another program for more than ten minutes, and the smoke run stops without changing anything in that case.

## [0.7.4] - 2026-12-17

Documentation fixes from the independent review of 0.7.2 and 0.7.3. No change to what the guard does.

### Fixed

- **README version lines were left at 0.7.2** after 0.7.3 (Status line, download address, attestation command, sample start-up line). `scripts/check-docs.ts` now fails when any of them names another version than package.json, and when a path written in backticks leaves the repository.
- **ROADMAP was still framed around version 0.1** ("Known gaps in 0.1") and repeated engine feedback from November that later engine releases answered. The gaps now point to README "Limitations", and the old feedback links to the suite's archive.

## [0.7.3] - 2026-12-17

### Changed

- Built with detection engine 0.1.36 (`engine.lock.json` pins commit `1f65daf`; 0.7.2 was built with 0.1.34). What changes for copied commands: a command with more than ten addresses, where ten listed installers came first, is no longer rated "official installer" when a later address is a foreign download piped into a shell; engine 0.1.35's UPI wording does not affect this guard (it checks commands only).

## [0.7.2] - 2026-12-17

### Fixed

- **Filler in front of a guard-tampering line hid it from the self-protection check (round-5 finding GRD-F5).** `desktop.self-protect` read only the first 20,000 characters, while the engine analyses up to six windows of 100,000. A line that stops the guard, deletes its files or removes its start-up entry, placed after ordinary text, was not raised to high by this rule. The check now covers the same span as the engine, with the same shortening of long blank padding, and tests only the text around each mention of SafetyCatch, so it stays linear in the length of the text.
- README: the sample start-up line, the engine version (0.1.34, pinned in `engine.lock.json`) and the tldts version were out of date (GRD-F10); links to the engine and suite repositories now use their GitHub addresses.

### Added

- `AGENTS.md` (rules for coding agents) and `scripts/check-docs.ts`, run by `pnpm run check` and therefore in CI: the version has a CHANGELOG heading, SECURITY.md names the current release line, repository-relative links resolve, and the scripts AGENTS.md names exist. SECURITY.md now names 0.7.x.

### Checked

- `test/audit-0.7.2.test.ts` (3 tests). Engine unchanged (0.1.34).

## [0.7.1] - 2026-12-16

### Changed

- Built with engine 0.1.34 (`1a7c37d`, pinned in `engine.lock.json`). For copied commands this means: a download piped into a shell is now caught when the shell or downloader name is split by an empty quote pair, partly quoted, written with a backslash inside it, or given as a `?` pattern after the pipe; and PowerShell command names built from letters picked out of a string (the stock Invoke-Obfuscation forms) are seen as running code. The engine's honest-command false alarms on its benchmark are unchanged (54 of 21,102 on the test split).

## [0.7.0] - 2026-12-16

Fixes from the round-4 review (multi-agent audit with an independent check of every finding).

### Security

- **A release bundled whatever the engine's main branch held.** The tool uses the engine as `link:../safetycatch-engine`, so the lockfile pinned nothing, and the release workflow checked the engine out without a commit. Now `engine.lock.json` names the engine version and commit this version was tested with; the release workflow checks out exactly that commit, `scripts/pack.ts` refuses to pack with any other engine version or commit, and the package carries `dist/BUILDINFO.json` with the pinned values, which the signed build provenance covers. Engine for this release: 0.1.33 (`ff99018`).
- **Self-protection only knew the program's own commands.** A copied first step that wrote `{"mode":"off"}` into `%APPDATA%\SafetyCatch\desktop\config.json`, deleted that folder, or ended the SafetyCatch process or its start-up entry was not treated as weakening the guard. Now text that names the guard's folder next to a file-changing word, or names SafetyCatch next to `taskkill`, `Stop-Process`, `schtasks`, `reg delete` and similar, is `desktop.self-protect` (high, removed in the default mode). A plain `taskkill /im node.exe` with no SafetyCatch wording stays untouched.
- **Lowered settings were announced only in a minimised console.** When the settings change while the guard runs and the change gives less protection, a notification now says so (`SafetyCatch protection was turned down`), whoever made the change, and the service log records `settings-lowered`. THREAT_MODEL T2 no longer says the lure "cannot" turn the guard off; it says what is and is not covered.

### Changed

- **New default `notify: auto`.** An alert that is the person's only protection (warn mode, a failed removal, a look-alike wallet address, a browser started in remote-control mode) now shows the window that stays on top as well as the notification, because warnings that look like routine notifications are dismissed by habit (Vance et al., "The Fog of Warnings", AIS, 2025). When the danger was already removed, a notification is enough, as before. `toast`, `window` and `both` still apply to every alert. Settings files written by an older version that hold `"notify": "toast"` keep it (they cannot be told apart from a deliberate choice): run `safetycatch-desktop config set notify auto` to switch.
- The new notification texts exist in all 8 languages (machine translation, like the other alerts).
- 7 tests (398 in all).

## [0.6.0] - 2026-12-16

### Added

- **`coin.swap-token`: a long code replaced by a wallet address.** Check Point's 2026 report on a clipboard hijacker shows it matching loose patterns ("1" or "0x" plus 26 to about 100 letters or digits), so it also swaps ids, tokens and hashes that only look like an address. When one clipboard change is a single run of 26 to 110 letters and digits that is not a valid address or key, and the very next change, at most two seconds later, is a checksum-valid address with the same fixed start (`1`, `3`, `bc1`, `0x`, `T`, `L`, `M`, `D`, `A`, `4`, `8`, `ltc1`), the guard acts as on a swap: it removes the address in the default mode, warns in warn mode, and the alert says a long code was replaced. A private or "not in history" copy, or any other change in between, ends the watch. Solana and TON addresses have no fixed start and are not judged this way. Of the code only its first four characters and the time are kept, in memory, until the next change. The alert texts exist in all 8 languages (machine translation, like the other alerts).
- 7 tests (391 in all).

## [0.5.4] - 2026-12-15

Fixes from the third audit (multi-agent code review with an independent check of every finding).

### Security

- **Copies made in a private browser window were never checked.** Chrome and Edge mark every copy in an Incognito or InPrivate window "do not keep in clipboard history" and "do not sync" (`CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0). The guard treated those markers like a password manager's "do not monitor" marker and did not read the text, so a fake "verify you are human" page opened in a private window could put any command on the clipboard unseen. Now only `ExcludeClipboardContentFromMonitorProcessing` means "do not read". Text with only the other two markers is checked in memory; the wallet watch does not remember it and no copy is kept to be put back. The README, THREAT_MODEL and SECURITY files say this.
- **A payment link in front of a command skipped the command check.** `bitcoin:<address>/;<command>` was taken as a payment link and the rest was never analysed, although a shell runs the part after `;`. Now only a bare address skips the command check, and the part of a payment link after the address may hold only the characters of a payment request.

### Fixed

- The pre-filter passes `.(gcm('i?x'))`, a wildcard command lookup written without a space; with engine 0.1.33 the whole download-and-run line is high.
- Text longer than the helper sends (400,000 characters) is "could not check" instead of "clean" when the part that was read holds nothing dangerous.
- Solana secret keys (Base58 of a 64-byte seed and public key) are recognised as private keys and cleared from the clipboard like Bitcoin keys. The public half is derived from the seed and compared, so a transaction signature is not mistaken for a key.

### Changed

- Engine 0.1.33 (third-audit fixes: an attacker address could pass as an official installer through shell quoting; more shell forms after a pipe; line continuations; two slow patterns; wildcard command lookups).

## [0.5.3] - 2026-12-15

Carries engine 0.1.31. No change to the guard's own code.

### Changed

- Engine 0.1.31: an install command from an address that only uses a project's name (`claude-code-win.example.com`) is high instead of medium; a CAPTCHA product name or a checking word with a number in a comment at the end of a command counts as a disguise; `%comspec% /c` counts as starting a shell; a download whose address is rebuilt when the command runs is high.

### Checked

- 375 tests (7 new in `test/engine-0.1.31.test.ts`): each new shape gets through the guard's pre-filter and is rated at the level at which the guard acts; the real Claude Code install commands stay low.

## [0.5.2] - 2026-12-15

Three defects found by running the guard against the second audit's samples.

### Fixed

- **Commands that never reached the engine.** The guard first decides cheaply whether copied text can be a command at all. Text built on `InvokeCommand.InvokeScript`, `RunspaceFactory`, `DeflateStream` / `GzipStream`, `Get-Clipboard`, `certreq`, `certoc`, `MpCmdRun`, `msedge`, `esentutl`, `extrac32` or a `dig` lookup was dropped at that step, although the engine has rules for it. These words now pass. Dig in an ordinary sentence still does not.
- **Unrelated addresses called look-alikes.** Two addresses that share a run of four or more of one character at the start or the end (contract and vanity addresses that begin `0x000000`, program ids that end in `1111`) were reported as a look-alike of each other. Such a run no longer counts; what follows it, and the other end, still do. For TON addresses the comparison starts one character later, because the third character is one of four letters for every wallet.
- **Addresses inside payment links.** `bitcoin:<address>?amount=0.1`, `litecoin:`, `dogecoin:`, `ethereum:<address>@1` and `ethereum:pay-<address>`, `tron:`, `solana:`, `monero:` and `ton://transfer/<address>` were not recognised as addresses, so a swap after copying such a link went unseen. The link and the bare address are now the same address. A link with a wrong checksum, or with an address of another coin, is not an address.
- 7 new tests (368). Tested with detection engine 0.1.30.

### Not done yet

- A thief that listens for the copy event itself replaces the address before a guard that looks every 250 ms can see the original. Catching that needs a different signal (the token that was on the clipboard a moment before a valid address appeared); it is planned, not in this release.

## [0.5.1] - 2026-12-15

### Fixed

- **Everyday network commands are left alone.** With engine 0.1.28 the guard rated `net use Z: \\fileserver\share`, `pushd \\nas\media`, `robocopy` from a private address, `msiexec` from an office file server, `certutil -decode` of a certificate and a printer install through `rundll32 printui.dll` as high, and in neutralise mode it would have replaced them on the clipboard. Engine 0.1.29 rates them as ordinary; the same shares on the internet, WebDAV markers and "net use" with a web address still count.

### Added

- Through engine 0.1.29: a download that is unpacked or decoded on its way into a shell (gunzip, base64 -d, tr and similar between the download and `bash`), the 2026 macOS and Linux paste-and-run shape, is rated high.
- 3 new tests (361).

### Changed

- Built with SafetyCatch engine 0.1.29.

## [0.5.0] - 2026-12-11

Second round from the audit against 2025-2026 reports: the clipboard thieves reported in 2026 swap addresses of more coins than the guard knew.

### Added

- **More wallet addresses**: Litecoin (L..., M..., ltc1...), Dogecoin (D..., A..., 9...), TON (the 48-character form), Monero (standard, sub-address and integrated) and Solana. A swapped or look-alike address of these kinds is now reported like a Bitcoin one.
  - Litecoin, Dogecoin, TON and Monero addresses count only when their checksum is right (Base58Check, bech32, CRC-16 and Keccak-256), so a random string of the same shape is not taken for one.
  - A Solana address has no checksum: any 32 bytes in Base58 with a digit, a capital and a small letter count. It is used only to notice a swap or a look-alike, as Ethereum-style addresses are.
  - The two spellings of one TON wallet (EQ... and UQ...) are one address: copying one after the other is not a swap.
  - Test-network addresses are ignored.
- **Private key on the clipboard**: a key in Bitcoin's wallet import format (51 or 52 characters, valid checksum) gets a warning of its own (rule `coin.key`), and in `neutralize` mode it is taken off the clipboard after one minute, like a recovery phrase. In all eight languages. The key is never shown, logged or passed to the command analyser.
- **Recovery phrases in every BIP-39 language**: Spanish, French, Italian, Portuguese, Czech, Japanese (with its wide spaces), Korean, and Chinese in both scripts, next to English. All words must come from one list and the checksum must be right.

### Changed

- **Detection engine 0.1.28**: number lists decoded with an offset (`[char]($_ - 7)` and the like), `cmdkey` saving a password for a public host. A test checks that both shapes pass the quick pre-check.
- The program file grew from 1.6 MB to 2.0 MB (the nine extra word lists).
- New direct dependency `@noble/hashes` 2.4.0 (MIT) for Keccak-256; it was already installed as a dependency of `@scure/bip39`.
- README: the dependency table named engine 0.1.24 and was split by an empty line; both fixed.

### Not done

- **"The clipboard changed more than once" as a sign of a swap.** The audit suggested it; on Windows one ordinary copy already advances the clipboard change number several times (one per format the program offers), so the number alone says nothing. It needs measurements with real programs first, and those overwrite the clipboard of whoever runs them, so it was not tried on the development PC.
- **Ethereum and Solana private keys** (64 hex digits; 64 bytes in Base58): they cannot be told from a file hash or a transaction signature, and a warning for every copied hash would teach people to ignore the alert.
- Electrum's and Monero's own recovery-phrase formats.

### Tests

14 new (358 in all). The address tests build their examples from made-up bytes with a second, independent encoder in the test file, and use published examples (the TON documentation's account in both spellings, the BIP-173 example under Litecoin's prefix, the Bitcoin wiki's key examples, the official Japanese BIP-39 test phrase). One changed character is rejected for every checksummed kind.

## [0.4.1] - 2026-12-11

From an audit against 2025-2026 reports.

### Added

- **More remote-control programs that support scammers install**: Atera, FleetDeck, GoTo Resolve, ITarian and Splashtop, and ScreenConnect's client service (Proofpoint, Huntress and Zscaler reports, 2025-2026; process names from LOLRMM). These are the agents of tools IT departments use, so, like the others, they are reported only when they start during a session, which is what a fresh install looks like, not when they start with Windows. One process name per tool, because the Windows helper watches at most 32.

### Changed

- **Curly quotes** are read as quotes by the quick pre-check, as PowerShell reads them, so a command name split across curly-quoted pieces still reaches the engine.
- **Braille blanks** (U+2800) and the Ogham space count as padding, the run of blank space that pushes a command's end out of view.
- **tar extracting a file** reaches the engine (engine 0.1.27 warns when the archive is named like a document).
- **Detection engine 0.1.27**: MSBuild running a downloaded project, .NET install tools, regsvr32 from a share; a sentence that only names mshta (copied from a threat report) is no longer rated high, so neutralize mode no longer rewrites it.

## [0.4.0] - 2026-12-10

### Added

- **Wallet address and recovery phrase watch** (`cryptoWatch`, on by default). Three ways criminals steal cryptocurrency through the clipboard:
  - **Swapped address ("clipper" malware).** A copied wallet address followed by a different address of the same kind within two seconds, with nothing else copied in between, is a swap. In `neutralize` mode the swapped address is replaced by a one-line notice (marked private) and the alert says to scan the computer and check the address on a second device; in `warn` mode it is reported only. Swaps faster than the guard looks at the clipboard (four times a second) are missed; README says so.
  - **Look-alike address ("address poisoning").** A copied address that shares the first 3 and last 4 characters, or the first or last 6, with a different address copied earlier while the guard was running gets a warning. The clipboard is left alone.
  - **Recovery phrase.** 12, 15, 18, 21 or 24 words of the English BIP-39 list with a valid checksum (numbered lists too) get a warning; in `neutralize` mode the phrase is taken off the clipboard after one minute if nothing else was copied meanwhile.
  - Recognised addresses: Bitcoin (legacy and P2SH with Base58Check, SegWit bech32, Taproot bech32m), TRON (Base58Check) and Ethereum-style 40-hex addresses (every EVM chain). Only an address that is the whole copied text counts.
  - Privacy: only a salted hash and the first and last six characters of each address are kept, in memory (at most 64); nothing of a phrase is kept. Logs and alerts name the rule (`coin.swap`, `coin.lookalike`, `coin.phrase`), never the address or words. Addresses and phrases are never passed to the command analyser.
  - Alerts in all eight languages (machine translations, like the rest). Turning it off (`config set cryptoWatch off`) needs the typed confirmation, and a pasted command that would do it is removed like the other self-protection commands.
  - New dependency: `@scure/bip39` 2.4.0 (MIT), of which only the English word list is bundled.
- 12 new unit tests, 339 in all (BIP-173, BIP-350 and BIP-39 test vectors, Bitcoin wiki example addresses, made-up EVM addresses) and 7 new smoke checks (39 in all) on the real Windows clipboard: a copied address replaced by another one right after is removed and announced, and the BIP-39 test phrase is warned about and taken off the clipboard after a minute.

### Changed

- Built with detection engine 0.1.24.

## [0.3.0] - 2026-12-10

### Added

- **Remote-control warning** (`remoteWatch`, on by default). Phone scams that pose as a bank, tech support or a refund department almost always end with "install this so I can help you". When a remote-control program starts while the guard runs (AnyDesk, TeamViewer and QuickSupport, Quick Assist, ScreenConnect, RustDesk, UltraViewer, Supremo, AeroAdmin, NetSupport, LogMeIn Rescue, Zoho Assist, Chrome Remote Desktop, SimpleHelp, Remote Utilities, AnyViewer, HopToDesk), you get one calm notice in your language: who asked you to open it, what to do if it was a stranger, and what to do if they already saw your screen or you paid.
  - Nothing is blocked or closed; these programs have honest uses.
  - Programs already running when the guard starts, or starting within its first minute (sign-in), are not reported. Background services that IT departments keep running are not in the list.
  - At most one notice per program per ten minutes; every start is logged (tool id and process id only, never a command line or path).
  - Turning it off (`config set remoteWatch off`) needs the typed confirmation, and a pasted command that would do it is removed from the clipboard like the other self-protection commands.
  - Process names come from LOLRMM (Apache-2.0), credited in NOTICE. The Windows helper script is unchanged: the guard asks it to watch these names alongside the browsers.

## [0.2.3] - 2026-12-10

### Changed

- Built with detection engine 0.1.23. A copied command that downloads a file straight into an AI coding agent's settings (for example `.claude/settings.json`, `.gemini/settings.json`, `.cursor/mcp.json`, `.vscode/tasks.json`) is now high, so the clipboard guard removes it. This is how the Mini Shai-Hulud worm and the 8 December 2026 ClickFix installer took over the AI agent already on a computer. Copying a file into those settings without a download is medium, below the guard's threshold, so it is left alone.

## [0.2.2] - 2026-12-10

### Changed

- Built with detection engine 0.1.21. Copied commands are now also checked for what Microsoft's ClickFix report of 8 December 2026 described:
  - "download, remove the Windows download warning (`Unblock-File`), run" is critical and removed from the clipboard;
  - loading a browser extension from a folder (`--load-extension`) or touching the browser's protected `Secure Preferences` file is high and removed;
  - an AI coding agent started without its safety prompts (`--dangerously-skip-permissions`, `--yolo`, `--trust-all-tools` and similar) together with a download is high and removed; on its own it is only noted, because developers do this on purpose;
  - a hidden browser with remote debugging switched on, or `Unblock-File` on its own, is medium in the engine, which the clipboard guard leaves alone (it acts from high up); together with an upload or a download they become critical and are removed.
- The pre-filter now passes these commands to the engine even when they contain no other command word (for example `type "…\Secure Preferences"`).

## [0.2.1] - 2026-12-09

### Changed

- Built with detection engine 0.1.20. A copied `git config --global init.templateDir …` or `git config --global core.hooksPath …` command (Git hooks for every repository on the computer, used by the SANDWORM_MODE npm worm in February 2026) is now rated medium (`check-clipboard` exit code 1). Reading or removing the setting stays quiet.

### Added

- **Signed build provenance** for the release download: `gh attestation verify safetycatch-clipboard-guard-0.2.1.tgz -R safetycatch/safetycatch-clipboard-guard` checks that the file was built by this repository's release workflow from the tagged commit.

## [0.2.0] - 2026-12-09

### Added

- **One-command install.** Each version tag now makes a GitHub release with a ready-made npm package (`safetycatch-clipboard-guard-<version>.tgz`) and `SHA256SUMS.txt`, built by `.github/workflows/release.yml` from the tagged source after the full check. Install with `npm install -g <address of the .tgz>` (README, "Install"); no pnpm, no build and no copy of the engine are needed, and `safetycatch-desktop` works in any folder. `scripts/pack.ts` (`pnpm run release:pack`) makes the package with a package.json that has no build scripts or development tools, then installs it into a throw-away folder and starts it before anything is published.

### Changed

- Built with detection engine 0.1.19. The guard also sees through PowerShell and cmd.exe tricks that build a command name while it runs: `'iZZex'.Replace('ZZ','')`, `('i','e','x') -join ''`, `set a=…` then `%a%` or `%a:~0,3%`, and `$a = 'iex'; & $a`. On the engine's honest command sets nothing changed.
- Built with detection engine 0.1.18. The guard also steps in (high) for copied commands that make Node.js, Deno, Perl, Ruby or PHP download code and run it at once, unpack Base64 with gunzip into a shell, build a program name from cmd `!a!!b!` pieces, run a file hidden in the browser cache, make Git run a script, shred every file in the home folder, or take over the computer through Docker or sudo; and (medium) for cloud credential reads and reverse SSH tunnels.
- Built with detection engine 0.1.15. The guard now also steps in (high) when a copied command pipes a download into a shell through a wrapper (`| nohup bash &`, `| env bash`, `| timeout 60 sh`, `| tee x | sh`, the form newer macOS ClickFix pages use), saves a download and runs it in the next step, looks up a domain built from a command's output (DNS exfiltration), copies a Windows tool such as `finger.exe` out of System32 under a new name ("CrashFix", 2026), wipes a drive or the user folder, or runs Invoke-Expression without naming it (`$ExecutionContext.InvokeCommand.InvokeScript`, `&(gal i?x)`). Honest install commands that download to a file and then run it (`curl … -o install.sh && sh install.sh`) stay the medium question, as in 0.1.14.
- The pre-filter passes `ExecutionContext`, `NewScriptBlock`, `busybox`, `urlopen`, `urlretrieve`, `Resolve-DnsName` and `&(gal …` / `.(gcm …` to the engine, so these forms are not dropped as ordinary text before the engine sees them.
- Built with detection engine 0.1.14. Copying an install command from a developer tool's own website (`curl -fsSL https://get.<project>… | sh`, `irm https://<project>/install.ps1 | iex`) no longer makes the guard replace the clipboard when the project is not on the engine's list of known installers: the engine now rates such a command medium ("downloads and runs an install script from <host>") instead of high. On 50 honest install commands the engine had never seen, the guard would have stepped in on 13 instead of 47; on 399 real ClickFix payloads it steps in exactly as before (353). The command still has to have a plain install address and nothing else suspicious; an attacker who names a script `install.sh` on their own domain would get through as medium too (see the engine's `BENCHMARKS.md`).
- Switched from npm to pnpm 11 (`packageManager: pnpm@11.29.0`, `pnpm-lock.yaml`). pnpm keeps one shared copy of each package on disk and hard-links it into every project, which cut the suite's dependency footprint on a development PC. pnpm 11 is used because it is plain JavaScript; pnpm 12 ships an unsigned native executable. Dependency install scripts are not allowed to run (`pnpm-workspace.yaml`). Package scripts chain with `node --run`. The engine is now linked live (`link:../safetycatch-engine`) instead of copied.
- CI uses `pnpm/action-setup` and current pinned versions of `actions/checkout` and `actions/setup-node`.
- The helper reads the clipboard's change number (`GetClipboardSequenceNumber`) and opens the clipboard only when it changed, instead of reading and hashing its text four times a second. With the clipboard left alone this cuts the helper's CPU use from about 1.2-2.0 % to 0.4-0.9 % of one core (`docs/PERFORMANCE.md`). This needs one fixed line of C# that PowerShell compiles in memory; the helper's rules, its integrity test, the threat model and `docs/HOW_IT_WORKS.md` say so. Without it (for example under an application control policy) the helper reads the clipboard on every look, as before. Helper hashes re-pinned.
- `dist/safetycatch-desktop.mjs` is now a small launcher that turns on Node's compile cache and then loads the program file next to it: about 30-40 ms less per start of the command.
- Requires safetycatch-engine 0.1.1 or later. The guard no longer caps "I am not a robot" wording on its own (the engine rates it low). It still keeps link-only verdicts below "high", because the engine caps them only when one link finding is high, not when several medium ones add up.
- The smoke run accepts "critical" for the harmless test command (engine 0.1.1 rates the fake-verification combination critical).

### Removed

- Unused code: the prefilter's `ignoreLure` option and 10 exports only used inside their own module. `pnpm run knip` (Knip, run in CI on Linux) checks for unused files, exports and dependencies.

## [0.1.0] - 2026-11-26

First version. Windows only.

### Added
- **Clipboard paste-and-run guard.** Watches for new clipboard text, drops ordinary copies with a cheap pre-filter, analyses the rest with `safetycatch-engine` (`analyzeCommand`) and, for high and critical results, replaces the clipboard with a one-line warning (`neutralize`, the default), only warns (`warn`), or does nothing (`off`).
- Privacy rules: clipboard text is never written to disk or logs; content marked private by its owner (`ExcludeClipboardContentFromMonitorProcessing`, `CanIncludeInClipboardHistory` = 0, `CanUploadToCloudClipboard` = 0) is never read; entries re-pasted from Windows clipboard history (`ClipboardHistoryItemId`) are checked.
- `safetycatch-desktop restore`: puts the last blocked text back (kept in memory for 10 minutes by default) after a typed, freshly generated confirmation code.
- Self-protection rule: a pasted command that would stop, switch off or weaken the guard is treated as dangerous.
- Honest failure states: "could not check" when analysis fails, and "the clipboard cannot be read right now" (in the guard's window, the status file and `safetycatch-desktop status`) when another program keeps the clipboard open.
- The guard acts on commands only: a risky link on its own, or "I am not a robot" wording with nothing command-like next to it, is not treated as a dangerous command.
- **Browser remote-control launch watcher** for Chrome, Edge, Brave, Vivaldi, Opera and Firefox: remote-debugging port or pipe, Marionette, the Firefox debugger server, and headless or extension-loading launches on a profile with sign-ins; scored with the profile folder (real, fresh copy, separate, temporary, test build) and the program that started the browser (test tools, a person at a prompt, unknown, script hosts, programs in Temp or Downloads).
- Notifications: Windows toast under a per-user application identity, with an always-on-top window as automatic fallback when notifications are turned off (`notify`: `toast`, `window`, `both`).
- CLI `safetycatch-desktop`: `start`, `stop`, `status`, `check-clipboard`, `log`, `config get|set`, `restore`, `install-startup` (hidden, or `--visible`), `uninstall-startup`, `cleanup`.
- PowerShell helper (`helper/safetycatch-helper.ps1`) as the only component touching Windows APIs: no compiled code, line protocol over stdin/stdout, SHA-256 pinned and verified before every start, restarted with back-off, exits when the service is gone.
- Message catalog in English with machine translations (flagged, need native review) for es, fr, pt, ar, hi, ur, id covering alerts, the replacement text and the confirmation prompts.
- `npm run smoke`: integration run on a real Windows desktop that saves and restores the clipboard text.
