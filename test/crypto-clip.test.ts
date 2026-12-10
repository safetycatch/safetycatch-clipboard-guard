// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Wallet addresses and recovery phrases on the clipboard. Addresses are
// published test vectors (BIP-173, BIP-350, the Bitcoin wiki) or made-up
// Ethereum-style hex; recovery phrases are the public BIP-39 test vectors,
// which hold no money.

import assert from 'node:assert/strict';
import { test } from 'node:test';

import type { Config } from '../src/config.ts';
import { weakens } from '../src/config.ts';
import { ClipboardGuard, PHRASE_CLEAR_MS, SWAP_WINDOW_MS } from '../src/core/clipboard-guard.ts';
import { isRecoveryPhrase, looksAlike, walletAddress } from '../src/core/crypto-clip.ts';
import { EN } from '../src/i18n/en.ts';
import { isShellInert, NEUTRAL_KEYS, neutralText, t, UI_LOCALES } from '../src/i18n/index.ts';
import { clip, config, FakeClock, Recorder } from './helpers.ts';

const SEGWIT = 'bc1qw508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4';
const TAPROOT = 'bc1p0xlxvlhemja6c4dqv22uapctqupfhlxm9h8z3k2e72q4k9hcz7vqzk5jj0';
const P2PKH = '1BvBMSEYstWetqTFn5Au4m4GFg7xJaNVN2';
const P2SH = '3J98t1WpEZ73CNmQviecrnyiWrnqRhWNLy';
const TRON = 'TR7NHqjeKQxGTCi8q8ZY4pL8otSzgjLj6t';

/** A made-up Ethereum-style address: 40 hex digits. */
function evm(head: string, tail: string, fill = '5'): string {
  return `0x${head}${fill.repeat(40 - head.length - tail.length)}${tail}`;
}
const MINE = evm('7a25c9', '3f1e9b', '0');
const POISON = evm('7a2', 'e9b', '8'); // first 3 and only the last 3 alike: not enough
const POISON_AB = evm('7a2', '1e9b', '8');
const OTHER = evm('c04d1f', 'a9d2e7', '1');

const PHRASE_12 = 'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon about';
const PHRASE_12B = 'legal winner thank year wave sausage worth useful legal winner thank yellow';
const PHRASE_24 = 'zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo zoo vote';

test('wallet addresses are recognised only in their exact, checked form', () => {
  assert.equal(walletAddress(SEGWIT)?.family, 'bitcoin');
  assert.equal(walletAddress(SEGWIT.toUpperCase())?.canonical, SEGWIT);
  assert.equal(walletAddress(TAPROOT)?.family, 'bitcoin');
  assert.equal(walletAddress(P2PKH)?.family, 'bitcoin');
  assert.equal(walletAddress(P2SH)?.family, 'bitcoin');
  assert.equal(walletAddress(TRON)?.family, 'tron');
  assert.equal(walletAddress(`  ${MINE.toUpperCase().replace('0X', '0x')}\r\n`)?.canonical, MINE);
  assert.equal(walletAddress(MINE)?.family, 'evm');
  for (const bad of [
    SEGWIT.slice(0, -1) + '5', // checksum
    'bc1qW508d6qejxtdg4y5r3zarvary0c5xw7kv8f3t4', // mixed case
    'tb1qw508d6qejxtdg4y5r3zarvary0c5xw7kxpjzsx', // test network
    P2PKH.slice(0, -1) + '3', // checksum
    TRON.slice(0, -1) + 'u',
    `0x${'0'.repeat(40)}`,
    `0x${'5'.repeat(39)}`,
    `Send it to ${MINE} please`,
    `${MINE} ${OTHER}`,
    '',
  ]) {
    assert.equal(walletAddress(bad), null, bad);
  }
});

test('look-alike addresses share the ends that wallets show', () => {
  const ends = (a: string) => {
    const body = walletAddress(a)!.body;
    return { head: body.slice(0, 6), tail: body.slice(-6) };
  };
  assert.equal(looksAlike(ends(MINE), ends(POISON_AB)), true); // 3 first and 4 last
  assert.equal(looksAlike(ends(MINE), ends(evm('000000', '3f1e9b', '2'))), true); // last 6
  assert.equal(looksAlike(ends(MINE), ends(evm('7a25c9', '000000', '2'))), true); // first 6
  assert.equal(looksAlike(ends(MINE), ends(POISON)), false); // 3 first, 3 last
  assert.equal(looksAlike(ends(MINE), ends(OTHER)), false);
});

test('recovery phrases: BIP-39 words with a valid checksum, numbered or not', () => {
  assert.equal(isRecoveryPhrase(PHRASE_12), true);
  assert.equal(isRecoveryPhrase(PHRASE_12B), true);
  assert.equal(isRecoveryPhrase(PHRASE_24), true);
  assert.equal(isRecoveryPhrase(PHRASE_12B.toUpperCase()), true);
  assert.equal(isRecoveryPhrase(PHRASE_12B.split(' ').map((w, i) => `${i + 1}. ${w}`).join('\n')), true);
  assert.equal(isRecoveryPhrase(`  ${PHRASE_12}\n`), true);
  for (const bad of [
    'abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon abandon', // checksum
    PHRASE_12.split(' ').slice(0, 11).join(' '),
    `my words: ${PHRASE_12}`,
    `${PHRASE_12} about`,
    'please call me back about the account access you asked for this morning and the address',
    'I am not a robot - reCAPTCHA Verification ID: 146820',
    '',
  ]) {
    assert.equal(isRecoveryPhrase(bad), false, bad);
  }
});

function setup(overrides: Partial<Config> = {}) {
  const clock = new FakeClock();
  const rec = new Recorder();
  let current = config(overrides);
  const reports: unknown[] = [];
  const guard = new ClipboardGuard({
    analyze: rec.analyze,
    setClipboardText: rec.setClipboardText,
    notify: rec.notify,
    log: rec.log,
    now: clock.now,
    config: () => current,
    locale: () => 'en',
    report: (outcome) => reports.push(outcome),
  });
  return { clock, rec, guard, reports, setConfig: (c: Partial<Config>) => (current = config(c)) };
}

test('an address swapped for another one a moment after it was copied is removed and reported', async () => {
  const { guard, rec, clock, reports } = setup();
  assert.equal((await guard.handle(clip(P2PKH, { seq: 4 }))).action, 'coin');
  clock.advance(300);
  const outcome = await guard.handle(clip(SEGWIT, { seq: 5 }));
  assert.equal(outcome.action, 'neutralized');
  assert.deepEqual(outcome.rules, ['coin.swap']);
  assert.equal(rec.clipboardWrites.length, 1);
  assert.equal(rec.clipboardWrites[0]!.text, neutralText('en', 'coin.neutral'));
  assert.deepEqual(rec.clipboardWrites[0]!.options, { markPrivate: true, ifSeq: 5 });
  assert.equal(rec.notifications.length, 1);
  assert.equal(rec.notifications[0]!.tag, 'crypto');
  assert.equal(rec.notifications[0]!.title, EN['coin.swap.title']);
  assert.equal(rec.logs[0]!.action, 'neutralized');
  assert.deepEqual(rec.logs[0]!.rules, ['coin.swap']);
  assert.equal(reports.length, 1);
  // Addresses are never analysed as commands, logged or shown.
  assert.deepEqual(rec.analysed, []);
  const written = rec.everythingWritten();
  for (const part of [P2PKH, SEGWIT, P2PKH.slice(1, 7), SEGWIT.slice(-6)]) assert.ok(!written.includes(part), part);
});

test('warn mode reports a swap without touching the clipboard', async () => {
  const { guard, rec, clock } = setup({ mode: 'warn' });
  await guard.handle(clip(MINE, { seq: 1 }));
  clock.advance(100);
  const outcome = await guard.handle(clip(OTHER, { seq: 2 }));
  assert.equal(outcome.action, 'warned');
  assert.equal(rec.clipboardWrites.length, 0);
  assert.equal(rec.notifications[0]!.body, EN['coin.swap.body.warned']);
});

test('no swap: the same address again, a slow second copy, or other text in between', async () => {
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(MINE, { seq: 1 }));
    clock.advance(100);
    assert.equal((await guard.handle(clip(MINE.toUpperCase().replace('0X', '0x'), { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(MINE, { seq: 1 }));
    clock.advance(SWAP_WINDOW_MS + 1);
    assert.equal((await guard.handle(clip(OTHER, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(MINE, { seq: 1 }));
    clock.advance(100);
    await guard.handle(clip('see you at noon', { seq: 2 }));
    clock.advance(100);
    assert.equal((await guard.handle(clip(OTHER, { seq: 3 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
  {
    // Different kinds of address are not a swap.
    const { guard, rec, clock } = setup();
    await guard.handle(clip(MINE, { seq: 1 }));
    clock.advance(100);
    await guard.handle(clip(TRON, { seq: 2 }));
    assert.equal(rec.notifications.length, 0);
  }
});

test('a look-alike of an address copied earlier gets a warning; the clipboard is left alone', async () => {
  const { guard, rec, clock } = setup();
  await guard.handle(clip(MINE, { seq: 1 }));
  clock.advance(60 * 60_000);
  await guard.handle(clip(OTHER, { seq: 2 }));
  clock.advance(60_000);
  const outcome = await guard.handle(clip(POISON_AB, { seq: 3 }));
  assert.equal(outcome.action, 'warned');
  assert.deepEqual(outcome.rules, ['coin.lookalike']);
  assert.equal(rec.clipboardWrites.length, 0);
  assert.equal(rec.notifications.length, 1);
  assert.equal(rec.notifications[0]!.title, EN['coin.lookalike.title']);
  assert.ok(!rec.everythingWritten().includes(POISON_AB.slice(2, 8)));
  // The same look-alike again within the repeat window: no second alert.
  clock.advance(5_000);
  const again = await guard.handle(clip(POISON_AB, { seq: 4 }));
  assert.equal(again.repeated, true);
  assert.equal(rec.notifications.length, 1);
  // The real address itself is fine.
  clock.advance(60_000);
  assert.equal((await guard.handle(clip(MINE, { seq: 5 }))).action, 'coin');
});

test('a recovery phrase is warned about and taken off the clipboard after a minute', async () => {
  const { guard, rec, clock } = setup();
  const outcome = await guard.handle(clip(PHRASE_12B, { seq: 9 }));
  assert.equal(outcome.action, 'warned');
  assert.deepEqual(outcome.rules, ['coin.phrase']);
  assert.equal(rec.notifications[0]!.title, EN['coin.phrase.title']);
  assert.equal(rec.notifications[0]!.body, t('en', 'coin.phrase.body.neutralized', { seconds: PHRASE_CLEAR_MS / 1000 }));
  assert.deepEqual(rec.analysed, []);
  clock.advance(PHRASE_CLEAR_MS - 1);
  await guard.sweep();
  assert.equal(rec.clipboardWrites.length, 0);
  clock.advance(1);
  await guard.sweep();
  assert.equal(rec.clipboardWrites.length, 1);
  assert.equal(rec.clipboardWrites[0]!.text, neutralText('en', 'coin.cleared'));
  assert.deepEqual(rec.clipboardWrites[0]!.options, { markPrivate: true, ifSeq: 9 });
  assert.equal(rec.logs.at(-1)!.action, 'cleared');
  // Only once.
  clock.advance(PHRASE_CLEAR_MS);
  await guard.sweep();
  assert.equal(rec.clipboardWrites.length, 1);
  for (const word of ['legal', 'winner', 'sausage', 'yellow']) assert.ok(!rec.everythingWritten().includes(word), word);
});

test('a recovery phrase is not cleared once something else was copied, nor in warn mode', async () => {
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(PHRASE_12, { seq: 1 }));
    clock.advance(1_000);
    await guard.handle(clip('lunch at one', { seq: 2 }));
    clock.advance(PHRASE_CLEAR_MS);
    await guard.sweep();
    assert.equal(rec.clipboardWrites.length, 0);
  }
  {
    const { guard, rec, clock } = setup({ mode: 'warn' });
    await guard.handle(clip(PHRASE_12, { seq: 1 }));
    assert.equal(rec.notifications[0]!.body, EN['coin.phrase.body.warned']);
    clock.advance(PHRASE_CLEAR_MS);
    await guard.sweep();
    assert.equal(rec.clipboardWrites.length, 0);
  }
});

test('with cryptoWatch off, addresses and phrases are treated like any other text', async () => {
  const { guard, rec, clock } = setup({ cryptoWatch: false });
  assert.equal((await guard.handle(clip(MINE, { seq: 1 }))).action, 'dropped');
  clock.advance(100);
  assert.equal((await guard.handle(clip(OTHER, { seq: 2 }))).action, 'dropped');
  assert.equal((await guard.handle(clip(PHRASE_12, { seq: 3 }))).action, 'dropped');
  clock.advance(PHRASE_CLEAR_MS);
  await guard.sweep();
  assert.equal(rec.notifications.length, 0);
  assert.equal(rec.clipboardWrites.length, 0);
});

test('switching cryptoWatch off needs the same confirmation as other protections', () => {
  assert.equal(weakens(config(), config({ cryptoWatch: false })), true);
  assert.equal(weakens(config({ cryptoWatch: false }), config()), false);
});

test('the texts the guard puts on the clipboard are harmless in every language', () => {
  for (const key of NEUTRAL_KEYS) {
    assert.ok(isShellInert(EN[key]), key);
    for (const locale of UI_LOCALES) {
      const text = t(locale, key);
      assert.ok(isShellInert(text), `${locale} ${key}: ${text}`);
      assert.equal(neutralText(locale, key), text);
      assert.ok(text.includes('SafetyCatch'), `${locale} ${key}`);
    }
  }
});
