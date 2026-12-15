// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.7.0 (round-4 review):
// - G7: a pasted line that edits or deletes the guard's own files, or ends its
//   process or start-up entry, is self-protection like `safetycatch-desktop stop`.
// - research-04: with the new default `notify: auto`, an alert that is the only
//   protection (nothing was removed) also opens the window that stays on top.
// - G6: engine.lock.json names the engine the release must bundle.
// All samples name only this program's own folder and reserved hosts.

import assert from 'node:assert/strict';
import { fileURLToPath } from 'node:url';
import { test } from 'node:test';

import { engineMismatch, readEngineLock } from '../scripts/engine-lock.ts';
import { DEFAULT_CONFIG, parseConfig, type Config } from '../src/config.ts';
import { resolveStyle } from '../src/core/alert-text.ts';
import { ClipboardGuard } from '../src/core/clipboard-guard.ts';
import { SELF_PROTECT_RULE, weakensGuard } from '../src/core/clipboard-policy.ts';
import { ATTACKS, clip, config, FakeClock, Recorder } from './helpers.ts';

const CONFIG_WRITE = String.raw`Set-Content $env:APPDATA\SafetyCatch\desktop\config.json '{"mode":"off"}'`;

test('G7: editing or deleting the guard files, or ending its process or start-up entry, weakens the guard', () => {
  for (const text of [
    CONFIG_WRITE,
    String.raw`Remove-Item -Recurse -Force "$env:APPDATA\SafetyCatch\desktop"`,
    String.raw`echo {"mode":"off"} > %APPDATA%\SafetyCatch\desktop\config.json`,
    String.raw`del /q "%APPDATA%\SafetyCatch\desktop\*"`,
    'taskkill /f /fi "WINDOWTITLE eq SafetyCatch*"',
    'Stop-Process -Name node -Force # closes the SafetyCatch window',
    'schtasks /delete /tn SafetyCatch /f',
    String.raw`reg delete HKCU\Software\Microsoft\Windows\CurrentVersion\Run /v SafetyCatchDesktop /f`,
  ]) {
    assert.equal(weakensGuard(text), true, text);
  }
});

test('G7: reading the guard folder, or ending other programs, is not self-tampering', () => {
  for (const text of [
    String.raw`What is stored on disk (all under %APPDATA%\SafetyCatch\desktop\, per user)`,
    String.raw`cd %APPDATA%\SafetyCatch\desktop`,
    String.raw`dir "%APPDATA%\SafetyCatch\desktop"`,
    String.raw`type %APPDATA%\SafetyCatch\desktop\alerts.log`,
    'taskkill /f /im node.exe',
    'Stop-Process -Name notepad',
    'safetycatch-desktop config set notify auto',
    'safetycatch-desktop status',
  ]) {
    assert.equal(weakensGuard(text), false, text);
  }
});

function setup(overrides: Partial<Config> = {}) {
  const rec = new Recorder();
  const clock = new FakeClock();
  const current = config(overrides);
  const guard = new ClipboardGuard({
    analyze: rec.analyze,
    setClipboardText: rec.setClipboardText,
    notify: rec.notify,
    log: rec.log,
    now: clock.now,
    config: () => current,
    locale: () => 'en',
  });
  return { rec, guard };
}

test('G7: a copied line that writes the settings file is removed from the clipboard', async () => {
  const { guard, rec } = setup();
  const outcome = await guard.handle(clip(CONFIG_WRITE, { seq: 1 }));
  assert.equal(outcome.action, 'neutralized');
  assert.ok(outcome.rules?.includes(SELF_PROTECT_RULE), String(outcome.rules));
  assert.equal(rec.clipboardWrites.length, 1);
});

test('research-04: auto picks the window as well only when the alert is the only protection', () => {
  assert.equal(DEFAULT_CONFIG.notify, 'auto');
  assert.equal(resolveStyle('auto', true), 'both');
  assert.equal(resolveStyle('auto', false), 'toast');
  for (const chosen of ['toast', 'window', 'both'] as const) {
    assert.equal(resolveStyle(chosen, true), chosen, 'a chosen style is kept');
    assert.equal(resolveStyle(chosen, false), chosen);
  }
  assert.equal(parseConfig({ notify: 'auto' }).config.notify, 'auto');
  assert.deepEqual(parseConfig({ notify: 'loud' }).problems, ['notify']);
});

test('research-04: removed command = notification; warn mode = notification and window; a chosen style wins', async () => {
  const removed = setup();
  await removed.guard.handle(clip(ATTACKS['classic']!, { seq: 1 }));
  assert.equal(removed.rec.notifications.at(-1)!.style, 'toast');

  const warned = setup({ mode: 'warn' });
  await warned.guard.handle(clip(ATTACKS['classic']!, { seq: 1 }));
  assert.equal(warned.rec.notifications.at(-1)!.style, 'both');

  const chosen = setup({ mode: 'warn', notify: 'toast' });
  await chosen.guard.handle(clip(ATTACKS['classic']!, { seq: 1 }));
  assert.equal(chosen.rec.notifications.at(-1)!.style, 'toast');
});

test('G6: engine.lock.json names a version and a full commit, and a different engine is refused', () => {
  const lock = readEngineLock(fileURLToPath(new URL('..', import.meta.url)));
  assert.match(lock.version, /^\d+\.\d+\.\d+$/);
  assert.match(lock.commit, /^[0-9a-f]{40}$/);
  assert.deepEqual(engineMismatch(lock, { version: lock.version, commit: lock.commit }), []);
  assert.deepEqual(engineMismatch(lock, { version: lock.version, commit: null }), [], 'no git checkout: the version is compared');
  assert.equal(engineMismatch(lock, { version: '9.9.9', commit: lock.commit }).length, 1);
  assert.equal(engineMismatch(lock, { version: lock.version, commit: 'f'.repeat(40) }).length, 1);
});
