// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.7.2 (round-5 review, GRD-F5): the self-protection check covers the same span as the engine analysis, so filler
// in front of a guard-tampering line no longer hides it. Samples name only this program's own folder.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import { weakensGuard } from '../src/core/clipboard-policy.ts';

const CONFIG_WRITE = String.raw`Set-Content $env:APPDATA\SafetyCatch\desktop\config.json '{"mode":"off"}'`;
const filler = (n: number): string => 'Tip: keep your system up to date and restart it once a week. '.repeat(Math.ceil(n / 62)).slice(0, n);

test('GRD-F5: a tampering line after 30,000 or 250,000 characters of ordinary text is still found', () => {
  assert.equal(weakensGuard(`${filler(30_000)}\n${CONFIG_WRITE}`), true);
  assert.equal(weakensGuard(`${filler(250_000)}\n${CONFIG_WRITE}`), true);
  assert.equal(weakensGuard(`${filler(250_000)}\nschtasks /delete /tn SafetyCatch /f`), true);
});

test('GRD-F5: blank padding between the two halves does not split them', () => {
  assert.equal(weakensGuard(`taskkill /f /fi "WINDOWTITLE eq ${' '.repeat(50_000)}SafetyCatch*"`), true);
});

test('GRD-F5: long honest text that mentions SafetyCatch many times stays quiet and fast', () => {
  const text = 'SafetyCatch checks what you copy. '.repeat(18_000);
  const t = performance.now();
  assert.equal(weakensGuard(text), false);
  assert.ok(performance.now() - t < 2_000, 'bounded time');
  assert.equal(weakensGuard(filler(400_000)), false);
});
