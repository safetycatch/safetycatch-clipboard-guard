// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.6.0: `coin.swap-token`. Clipper malware with a loose pattern ("1" or "0x"
// plus 26 to about 100 letters or digits, Check Point 2026) also replaces ids,
// tokens and hashes that only look like an address. A long code followed within
// two seconds by a valid address with the same start is reported like a swap.
// Addresses are published test vectors (Bitcoin wiki, BIP-173, EIP-55); the
// codes are made-up letters.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import type { Config } from '../src/config.ts';
import { ClipboardGuard } from '../src/core/clipboard-guard.ts';
import { tokenHead, tokenMatchesAddress, walletAddress } from '../src/core/crypto-clip.ts';
import { EN } from '../src/i18n/en.ts';
import { clip, config, FakeClock, Recorder } from './helpers.ts';

const P2PKH = '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2';
const SEGWIT = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const EVM = '0x52908400098527886E0F7030069857D2E4169EE7';
// "1" followed by 33 letters: the shape of a Bitcoin address, but its checksum is wrong.
const CODE_1 = '1' + 'abcdefghijk'.repeat(3);
const CODE_0X = '0x' + 'ab'.repeat(30);
const CODE_BC1 = 'bc1' + 'qpzry'.repeat(6);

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
  return { clock, rec, guard };
}

test('a long code is a token only when it is not an address, a key or ordinary text', () => {
  assert.equal(CODE_1.length, 34);
  assert.equal(walletAddress(CODE_1), null);
  assert.equal(tokenHead(CODE_1), '1abc');
  assert.equal(tokenHead(` ${CODE_0X} `), '0xab');
  assert.equal(tokenHead(P2PKH), null, 'a valid address is not a token');
  assert.equal(tokenHead('abcdef0123456789abcd'), null, '20 characters is too short');
  assert.equal(tokenHead('f'.repeat(120)), null, '120 characters is too long');
  assert.equal(tokenHead('these are ordinary words copied from a page'), null);
  assert.equal(tokenHead('1abcdefghijk-abcdefghijk-abcdefghijk'), null, 'punctuation inside');
});

test('the start of the code must be the fixed start of the address', () => {
  const btc = walletAddress(P2PKH)!;
  const seg = walletAddress(SEGWIT)!;
  const evm = walletAddress(EVM)!;
  assert.ok(tokenMatchesAddress('1abc', btc));
  assert.ok(!tokenMatchesAddress('3abc', btc));
  assert.ok(tokenMatchesAddress('BC1Q', seg));
  assert.ok(!tokenMatchesAddress('1abc', seg));
  assert.ok(tokenMatchesAddress('0XAB', evm));
  assert.ok(!tokenMatchesAddress('xabc', btc));
});

test('a code replaced by a valid address 300 ms later is removed and reported', async () => {
  const { guard, rec, clock } = setup();
  const first = await guard.handle(clip(CODE_1, { seq: 1 }));
  assert.notEqual(first.action, 'coin');
  assert.equal(rec.notifications.length, 0, 'the code alone is not reported');
  clock.advance(300);
  const outcome = await guard.handle(clip(P2PKH, { seq: 2 }));
  assert.deepEqual(outcome.rules, ['coin.swap-token']);
  assert.equal(outcome.action, 'neutralized');
  assert.equal(outcome.level, 'high');
  assert.equal(rec.notifications.length, 1);
  assert.equal(rec.notifications[0]!.title, EN['coin.swap.title']);
  assert.equal(rec.notifications[0]!.body, EN['coin.swaptoken.body.neutralized']);
  const written = rec.everythingWritten();
  for (const part of [CODE_1, P2PKH, CODE_1.slice(0, 4), P2PKH.slice(1, 7)]) assert.ok(!written.includes(part), part);
});

test('Ethereum and Bech32 codes swapped for an address of their kind are reported too', async () => {
  for (const [code, address] of [[CODE_0X, EVM], [CODE_BC1, SEGWIT]] as const) {
    const { guard, clock } = setup();
    await guard.handle(clip(code, { seq: 1 }));
    clock.advance(150);
    assert.deepEqual((await guard.handle(clip(address, { seq: 2 }))).rules, ['coin.swap-token'], code.slice(0, 3));
  }
});

test('in warn mode the address stays and the person is told', async () => {
  const { guard, rec, clock } = setup({ mode: 'warn' });
  await guard.handle(clip(CODE_1, { seq: 1 }));
  clock.advance(300);
  const outcome = await guard.handle(clip(P2PKH, { seq: 2 }));
  assert.equal(outcome.action, 'warned');
  assert.equal(rec.clipboardWrites.length, 0);
  assert.equal(rec.notifications[0]!.body, EN['coin.swaptoken.body.warned']);
});

test('no alert: the same pair 5 s apart, another start, or anything in between', async () => {
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(CODE_1, { seq: 1 }));
    clock.advance(5_000);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip('x' + CODE_1.slice(1), { seq: 1 }));
    clock.advance(300);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // A password manager's private copy in between ends the watch.
    const { guard, rec, clock } = setup();
    await guard.handle(clip(CODE_1, { seq: 1 }));
    clock.advance(100);
    await guard.handle(clip('hunter2-not-shown', { seq: 2, kind: 'private' }));
    clock.advance(100);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 3 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // Ordinary text in between ends the watch too.
    const { guard, rec, clock } = setup();
    await guard.handle(clip(CODE_1, { seq: 1 }));
    clock.advance(100);
    await guard.handle(clip('hello', { seq: 2 }));
    clock.advance(100);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 3 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // A code copied with "not in history" is checked but never remembered.
    const { guard, rec, clock } = setup();
    await guard.handle(clip(CODE_1, { seq: 1, historyAllowed: false }));
    clock.advance(300);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // A 64-character hash with another start, then an address: nothing.
    const { guard, rec, clock } = setup();
    await guard.handle(clip('f'.repeat(32) + '0'.repeat(32), { seq: 1 }));
    clock.advance(300);
    assert.equal((await guard.handle(clip(P2PKH, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // With the crypto watch off nothing is remembered or reported.
    const { guard, rec, clock } = setup({ cryptoWatch: false });
    await guard.handle(clip(CODE_1, { seq: 1 }));
    clock.advance(300);
    await guard.handle(clip(P2PKH, { seq: 2 }));
    assert.equal(rec.notifications.length, 0);
  }
});

test('after a code swap the criminal address is not treated as the one the person copied', async () => {
  const { guard, rec, clock } = setup();
  await guard.handle(clip(CODE_1, { seq: 1 }));
  clock.advance(300);
  await guard.handle(clip(P2PKH, { seq: 2 }));
  clock.advance(300);
  // The person then copies an address of their own (Bitcoin wiki P2SH vector): not a "swap" of the criminal's.
  assert.equal((await guard.handle(clip('3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy', { seq: 3 }))).action, 'coin');
  assert.equal(rec.notifications.length, 1);
});
