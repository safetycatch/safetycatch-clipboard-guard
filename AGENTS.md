# Instructions for coding agents: safetycatch-clipboard-guard (`safetycatch-desktop`)

This file is for AI coding agents and the people who direct them. CONTRIBUTING.md has the full contributor guide; this page lists the rules that most often go wrong. They apply to every task in this repository.

## Commands

```powershell
pnpm install --frozen-lockfile        # the engine must sit next to this folder and be built (see CONTRIBUTING.md)
pnpm run check                        # docs check, typecheck, all tests, build: must pass
pnpm test                             # tests only (already --test-concurrency=2)
pnpm run knip                         # unused files, exports, dependencies (CI runs it)
pnpm run pin-helper                   # after any change to helper/*.ps1 (the build checks the pinned hashes)
pnpm run release:pack                 # builds and installs the release package into a temp folder
```

Never run a bare `node --test` without the test glob.

## Rules for every change

- Read the files you change and the code that calls them first. `docs/ARCHITECTURE.md` gives the map; `THREAT_MODEL.md` says what must stay true.
- Never write a working attack payload, real credential or real victim data to disk, not even in a test. Build attack shapes from harmless fragments (see the test helpers) and use reserved hosts such as `example.test`.
- Never weaken or delete a test to make a change pass. A test that encodes the old, wrong behaviour may be changed only with a CHANGELOG line that says why.
- A check that fails must never look like "safe": report "could not check" (or fail closed where the code already does).
- No network use and no telemetry in the product. No new runtime dependency without a reason in the CHANGELOG; no native binaries.
- Plain language in everything a person reads (warnings, README, CHANGELOG).
- Every user-visible change gets a CHANGELOG entry, updated README/docs where they describe the behaviour, and tests. When it adds or changes a requirement, update the matching `CLP-` requirement in the suite's SRS (https://github.com/safetycatch/safetycatch/tree/main/docs) or say in the pull request that it needs one.
- Commits: follow CONTRIBUTING.md. Do not tag, publish or release unless the maintainer asked for it.

## Specific to this repository

- **Do not run `pnpm run smoke` or any experiment on the real clipboard** unless the maintainer asked for it: it changes the clipboard of the person at the computer. Unit tests never touch the clipboard.
- The PowerShell helper is pinned by SHA-256 in `src/platform/windows/pinned.ts`; change it only together with `pnpm run pin-helper`.
- The guard acts (replaces the clipboard) only on high or critical engine verdicts; check `src/core/clipboard-policy.ts` before describing behaviour in docs.
- The engine is pinned for releases in `engine.lock.json`; do not change the engine from here.
