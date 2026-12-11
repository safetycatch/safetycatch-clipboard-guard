// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.5.0: Litecoin, Dogecoin, TON, Monero and Solana addresses, private keys in
// wallet import format, and recovery phrases in the other BIP-39 languages.
//
// No real wallet is named here. Addresses are built in this file from made-up
// bytes with their own small encoders (so the code under test is checked
// against a second implementation), plus a few published examples: the TON
// documentation's example account in both spellings, the BIP-173 example
// program under Litecoin's prefix, the Bitcoin wiki's wallet-import-format
// examples and the official Japanese BIP-39 test phrase. None holds money.

import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { test } from 'node:test';

import { keccak_256 } from '@noble/hashes/sha3.js';
import { entropyToMnemonic } from '@scure/bip39';
import { wordlist as czech } from '@scure/bip39/wordlists/czech.js';
import { wordlist as french } from '@scure/bip39/wordlists/french.js';
import { wordlist as italian } from '@scure/bip39/wordlists/italian.js';
import { wordlist as japanese } from '@scure/bip39/wordlists/japanese.js';
import { wordlist as korean } from '@scure/bip39/wordlists/korean.js';
import { wordlist as portuguese } from '@scure/bip39/wordlists/portuguese.js';
import { wordlist as simplifiedChinese } from '@scure/bip39/wordlists/simplified-chinese.js';
import { wordlist as spanish } from '@scure/bip39/wordlists/spanish.js';
import { wordlist as traditionalChinese } from '@scure/bip39/wordlists/traditional-chinese.js';
import { analyzeCommand } from 'safetycatch-engine';

import type { Config } from '../src/config.ts';
import { ClipboardGuard, PHRASE_CLEAR_MS } from '../src/core/clipboard-guard.ts';
import { isPrivateKey, isRecoveryPhrase, looksAlike, walletAddress } from '../src/core/crypto-clip.ts';
import { looksLikeCommand } from '../src/core/prefilter.ts';
import { EN } from '../src/i18n/en.ts';
import { hasTranslation, isShellInert, neutralText, t, UI_LOCALES } from '../src/i18n/index.ts';
import { clip, config, FakeClock, Recorder } from './helpers.ts';

// ---------- Encoders used only by these tests ----------

const B58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const sha256 = (d: Uint8Array): Buffer => createHash('sha256').update(d).digest();
/** Made-up bytes that are the same on every run. */
const bytes = (length: number, seed: number): Uint8Array => Uint8Array.from({ length }, (_, i) => (i * 37 + seed * 101 + 13) % 256);

function base58(data: Uint8Array): string {
  let value = 0n;
  for (const b of data) value = value * 256n + BigInt(b);
  let out = '';
  while (value > 0n) {
    out = B58[Number(value % 58n)]! + out;
    value /= 58n;
  }
  for (const b of data) {
    if (b !== 0) break;
    out = `1${out}`;
  }
  return out;
}

function base58check(version: number, payload: Uint8Array): string {
  const body = Uint8Array.from([version, ...payload]);
  return base58(Uint8Array.from([...body, ...sha256(sha256(body)).subarray(0, 4)]));
}

function moneroAddress(net: number, seed: number, paymentId = false): string {
  const body = Uint8Array.from([net, ...bytes(64, seed), ...(paymentId ? bytes(8, seed + 1) : [])]);
  const all = Uint8Array.from([...body, ...keccak_256(body).subarray(0, 4)]);
  let out = '';
  for (let at = 0; at < all.length; at += 8) {
    const block = all.subarray(at, at + 8);
    let value = 0n;
    for (const b of block) value = value * 256n + BigInt(b);
    let text = '';
    for (let i = 0; i < (block.length === 8 ? 11 : 7); i++) {
      text = B58[Number(value % 58n)]! + text;
      value /= 58n;
    }
    out += text;
  }
  return out;
}

function tonAddress(flag: number, seed: number, urlSafe = true): string {
  const body = Uint8Array.from([flag, 0, ...bytes(32, seed)]);
  let crc = 0;
  for (const b of body) {
    crc ^= b << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  const text = Buffer.from([...body, crc >> 8, crc & 255]).toString('base64');
  return urlSafe ? text.replace(/\+/g, '-').replace(/\//g, '_') : text;
}

/** Changes one character in the middle to another character of the same alphabet. */
function mutate(address: string, alphabet = B58): string {
  const at = Math.floor(address.length / 2);
  const other = [...alphabet].find((c) => c !== address[at] && c.toLowerCase() !== address[at]!.toLowerCase())!;
  return address.slice(0, at) + other + address.slice(at + 1);
}

const LTC_L = base58check(0x30, bytes(20, 1));
const LTC_M = base58check(0x32, bytes(20, 2));
const LTC_BECH32 = 'ltc1qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9';
const DOGE_D = base58check(0x1e, bytes(20, 3));
const DOGE_SCRIPT = base58check(0x16, bytes(20, 4));
const XMR = moneroAddress(18, 5);
const XMR_SUB = moneroAddress(42, 6);
const XMR_INTEGRATED = moneroAddress(19, 7, true);
const TON_DOCS_BOUNCEABLE = 'EQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPrHF';
const TON_DOCS_NON_BOUNCEABLE = 'UQDKbjIcfM6ezt8KjKJJLshZJJSqX7XOA4ff-W72r5gqPuwA';
const TON_OTHER = tonAddress(0x11, 8);
const SOL_A = base58(bytes(32, 9));
const SOL_B = base58(bytes(32, 10));
const WIF_UNCOMPRESSED = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ';
const WIF_COMPRESSED = 'KwdMAjGmerYanjeui5SHS7JkmpZvVipYvB2LJGU1ZxJwYvP98617';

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

// ---------- Addresses ----------

test('the hash used for Monero is Keccak-256 (not SHA3-256)', () => {
  assert.equal(Buffer.from(keccak_256(new Uint8Array(0))).toString('hex'), 'c5d2460186f7233c927e7db2dcc703c0e500b653ca82273b7bfad8045d85a470');
});

test('Litecoin and Dogecoin addresses count only with a valid checksum', () => {
  assert.match(LTC_L, /^L/);
  assert.match(LTC_M, /^M/);
  assert.match(DOGE_D, /^D/);
  assert.match(DOGE_SCRIPT, /^[9A]/);
  for (const a of [LTC_L, LTC_M, LTC_BECH32, LTC_BECH32.toUpperCase()]) assert.equal(walletAddress(a)?.family, 'litecoin', a);
  for (const a of [DOGE_D, DOGE_SCRIPT]) assert.equal(walletAddress(a)?.family, 'dogecoin', a);
  assert.equal(walletAddress(LTC_BECH32.toUpperCase())?.canonical, LTC_BECH32, 'upper and lower case are one address');
  for (const a of [LTC_L, LTC_M, DOGE_D, DOGE_SCRIPT]) assert.equal(walletAddress(mutate(a)), null, `one changed character: ${a}`);
  assert.equal(walletAddress(mutate(LTC_BECH32, 'qpzry9x8gf2tvdw0s3jn54khce6mua7l')), null);
  assert.equal(walletAddress('ltc1Qw508d6qejxtdg4y5r3zarvary0c5xw7kgmn4n9'), null, 'mixed case is not valid');
  // The same 20 bytes under an unknown first byte are not an address of any kind.
  assert.equal(walletAddress(base58check(0x6f, bytes(20, 1))), null);
});

test('Monero: standard, sub-address and integrated addresses, by their Keccak checksum', () => {
  assert.equal(XMR.length, 95);
  assert.match(XMR, /^4/);
  assert.match(XMR_SUB, /^8/);
  assert.equal(XMR_INTEGRATED.length, 106);
  for (const a of [XMR, XMR_SUB, XMR_INTEGRATED]) {
    assert.equal(walletAddress(a)?.family, 'monero', a);
    assert.equal(walletAddress(` ${a}\n`)?.canonical, a);
    assert.equal(walletAddress(mutate(a)), null, 'one changed character');
  }
  // Test-network addresses (another first byte) are not main-network addresses.
  assert.equal(walletAddress(moneroAddress(53, 5)), null);
});

test('TON: both spellings of one wallet are the same address', () => {
  const a = walletAddress(TON_DOCS_BOUNCEABLE);
  const b = walletAddress(TON_DOCS_NON_BOUNCEABLE);
  assert.equal(a?.family, 'ton');
  assert.equal(a?.canonical, '00ca6e321c7cce9ecedf0a8ca2492ec8592494aa5fb5ce0387dff96ef6af982a3e');
  assert.equal(b?.canonical, a?.canonical);
  assert.equal(walletAddress(TON_OTHER)?.family, 'ton');
  assert.equal(walletAddress(tonAddress(0x51, 8, false))?.canonical, walletAddress(TON_OTHER)?.canonical, 'plain base64 spelling too');
  assert.equal(walletAddress(mutate(TON_DOCS_BOUNCEABLE, 'ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz')), null, 'the CRC catches one changed character');
  assert.equal(walletAddress(tonAddress(0x91, 8)), null, 'test-network flag');
  // 48 characters of base64 that are not an address: any other text of that shape.
  assert.equal(walletAddress('QUJDREVGR0hJSktMTU5PUFFSU1RVVldYWVphYmNkZWZnaGlq'), null);
});

test('Solana: 32 bytes in Base58, used only for swaps and look-alikes', () => {
  assert.equal(walletAddress(SOL_A)?.family, 'solana');
  assert.equal(walletAddress(SOL_B)?.family, 'solana');
  // Not Solana: an IPFS content id (34 bytes), a transaction signature (64 bytes), a word-like string, and
  // Base58 text without a digit or without both cases.
  assert.equal(walletAddress(`Qm${base58(bytes(32, 11)).slice(0, 44)}`), null);
  assert.equal(walletAddress(base58(bytes(64, 12))), null);
  assert.equal(walletAddress('thisisjustsomelongwordwithoutanydigitsinit'), null);
  assert.equal(walletAddress(SOL_A.toLowerCase().replace(/[0ol]/g, 'x')), null);
  // A 64-digit hex hash is not an address of any kind (and not a private key).
  const hex = Buffer.from(bytes(32, 13)).toString('hex');
  assert.equal(walletAddress(hex), null);
  assert.equal(isPrivateKey(hex), false);
});

test('a Solana address swapped a moment later is reported; two spellings of one TON wallet are not', async () => {
  {
    const { guard, rec, clock } = setup();
    assert.equal((await guard.handle(clip(SOL_A, { seq: 1 }))).action, 'coin');
    clock.advance(300);
    const outcome = await guard.handle(clip(SOL_B, { seq: 2 }));
    assert.deepEqual(outcome.rules, ['coin.swap']);
    assert.equal(outcome.action, 'neutralized');
    assert.equal(rec.notifications[0]!.title, EN['coin.swap.title']);
    assert.ok(!rec.everythingWritten().includes(SOL_B.slice(0, 10)));
  }
  {
    const { guard, rec, clock } = setup();
    await guard.handle(clip(TON_DOCS_BOUNCEABLE, { seq: 1 }));
    clock.advance(300);
    assert.equal((await guard.handle(clip(TON_DOCS_NON_BOUNCEABLE, { seq: 2 }))).action, 'coin');
    clock.advance(300);
    assert.deepEqual((await guard.handle(clip(TON_OTHER, { seq: 3 }))).rules, ['coin.swap']);
    assert.equal(rec.notifications.length, 1);
  }
  {
    // A Litecoin address after a Dogecoin address is two different things, not a swap.
    const { guard, rec, clock } = setup();
    await guard.handle(clip(DOGE_D, { seq: 1 }));
    clock.advance(300);
    assert.equal((await guard.handle(clip(LTC_L, { seq: 2 }))).action, 'coin');
    assert.equal(rec.notifications.length, 0);
  }
});

test('look-alike ends are compared for the new kinds as for the old', () => {
  const ends = (s: string): { head: string; tail: string } => ({ head: s.slice(0, 6), tail: s.slice(-6) });
  const a = walletAddress(XMR)!;
  assert.equal(looksAlike(ends(a.body), ends(`${a.body.slice(0, 6)}${'z'.repeat(80)}${a.body.slice(-6)}`)), true);
  assert.equal(looksAlike(ends(a.body), ends(walletAddress(XMR_SUB)!.body)), false);
});

// ---------- Private keys ----------

test('a private key in wallet import format is recognised by its checksum', () => {
  assert.equal(isPrivateKey(WIF_UNCOMPRESSED), true);
  assert.equal(isPrivateKey(`  ${WIF_COMPRESSED}\r\n`), true);
  assert.equal(isPrivateKey(mutate(WIF_UNCOMPRESSED)), false);
  assert.equal(isPrivateKey(mutate(WIF_COMPRESSED)), false);
  // Right shape and checksum, wrong first byte (a test-network key), and an address: not a key.
  assert.equal(isPrivateKey(base58check(0xef, bytes(32, 14))), false);
  assert.equal(isPrivateKey(LTC_L), false);
  assert.equal(isPrivateKey(`my key is ${WIF_COMPRESSED}`), false, 'only when it is the whole text');
  assert.equal(walletAddress(WIF_COMPRESSED), null);
});

test('a private key is warned about and taken off the clipboard after a minute, without being shown or logged', async () => {
  const { guard, rec, clock } = setup();
  const outcome = await guard.handle(clip(WIF_COMPRESSED, { seq: 4 }));
  assert.equal(outcome.action, 'warned');
  assert.deepEqual(outcome.rules, ['coin.key']);
  assert.equal(rec.notifications[0]!.title, EN['coin.key.title']);
  assert.equal(rec.notifications[0]!.body, t('en', 'coin.key.body.neutralized', { seconds: PHRASE_CLEAR_MS / 1000 }));
  assert.deepEqual(rec.analysed, [], 'the key never reaches the command analyser');
  clock.advance(PHRASE_CLEAR_MS);
  await guard.sweep();
  assert.equal(rec.clipboardWrites.length, 1);
  assert.equal(rec.clipboardWrites[0]!.text, neutralText('en', 'coin.key.cleared'));
  assert.deepEqual(rec.clipboardWrites[0]!.options, { markPrivate: true, ifSeq: 4 });
  assert.ok(!rec.everythingWritten().includes(WIF_COMPRESSED.slice(0, 12)));
  // Warn mode says so and never writes.
  const warn = setup({ mode: 'warn' });
  await warn.guard.handle(clip(WIF_UNCOMPRESSED, { seq: 1 }));
  assert.equal(warn.rec.notifications[0]!.body, EN['coin.key.body.warned']);
  warn.clock.advance(PHRASE_CLEAR_MS * 2);
  await warn.guard.sweep();
  assert.equal(warn.rec.clipboardWrites.length, 0);
});

test('the private-key alert exists in every language and its clipboard text is harmless', () => {
  for (const locale of UI_LOCALES) {
    for (const key of ['coin.key.title', 'coin.key.body.neutralized', 'coin.key.body.warned', 'coin.key.long.do', 'coin.key.cleared'] as const) {
      assert.ok(hasTranslation(locale, key), `${locale} ${key}`);
    }
    assert.ok(t(locale, 'coin.key.body.neutralized', { seconds: 60 }).includes('60'), locale);
    const text = neutralText(locale, 'coin.key.cleared');
    assert.ok(isShellInert(text), `${locale}: ${text}`);
    if (locale !== 'en') assert.notEqual(text, EN['coin.key.cleared'], `${locale} uses its own sentence`);
  }
});

// ---------- Recovery phrases in other languages ----------

test('recovery phrases in the other BIP-39 languages count, with their checksum', () => {
  const lists = { spanish, french, italian, portuguese, czech, japanese, korean, simplifiedChinese, traditionalChinese };
  for (const [name, list] of Object.entries(lists)) {
    for (const size of [16, 32]) {
      const phrase = entropyToMnemonic(bytes(size, name.length + size), list);
      assert.equal(isRecoveryPhrase(phrase), true, `${name} ${size * 8} bits`);
      const words = phrase.split(/\s+/u);
      // The same words with the last one replaced: a list of words, not a phrase.
      const wrong = [...words.slice(0, -1), words.at(-1) === list[0] ? list[1]! : list[0]!].join(' ');
      const alsoValid = isRecoveryPhrase(wrong);
      const other = [...words.slice(0, -1), words.at(-1) === list[5] ? list[6]! : list[5]!].join(' ');
      assert.ok(!alsoValid || !isRecoveryPhrase(other), `${name}: a changed last word is caught`);
    }
  }
  // The official Japanese test phrase, written with ideographic spaces as wallets show it.
  const wide = String.fromCharCode(0x3000);
  assert.equal(isRecoveryPhrase([...Array<string>(11).fill('あいこくしん'), 'あおぞら'].join(wide)), true);
  assert.equal(isRecoveryPhrase([...Array<string>(12).fill('あいこくしん')].join(wide)), false);
  // Numbered, one per line.
  const numbered = entropyToMnemonic(bytes(16, 3), spanish)
    .split(' ')
    .map((w, i) => `${i + 1}. ${w}`)
    .join('\n');
  assert.equal(isRecoveryPhrase(numbered), true);
});

test('ordinary sentences in those languages are not phrases, and lists are not mixed', () => {
  assert.equal(isRecoveryPhrase('ayer fuimos al mercado y compramos pan, queso, tomates y una botella de vino'), false);
  assert.equal(isRecoveryPhrase('le chat dort sur le canapé pendant que la pluie tombe sur le jardin'), false);
  // Six words of one list and six of another, even if a checksum could be made to fit.
  const es = entropyToMnemonic(bytes(16, 1), spanish).split(' ');
  const it = entropyToMnemonic(bytes(16, 2), italian).split(' ');
  assert.equal(isRecoveryPhrase([...es.slice(0, 6), ...it.slice(6)].join(' ')), false);
});

test('a Spanish recovery phrase gets the same alert as an English one', async () => {
  const { guard, rec } = setup();
  const outcome = await guard.handle(clip(entropyToMnemonic(bytes(16, 21), spanish), { seq: 2 }));
  assert.deepEqual(outcome.rules, ['coin.phrase']);
  assert.equal(rec.notifications[0]!.title, EN['coin.phrase.title']);
  assert.deepEqual(rec.analysed, []);
});

// ---------- Detection engine 0.1.28 ----------

test('the command shapes engine 0.1.28 added pass the quick pre-check and reach the engine', () => {
  // Harmless commands (a date, an echo) written in the shape of the trick.
  const CHAR = `[${'char'}]`;
  const shifted = (word: string, k: number): string => [...word].map((c) => c.charCodeAt(0) + k).join(',');
  const list = `(${shifted('Write-Output hello', 7)}) | % {${CHAR}($_ - 7)}`;
  const xored = `(${[...'Get-Date'].map((c) => c.charCodeAt(0) ^ 5).join(',')}) | % {${CHAR}($_ -bxor 5)}`;
  const key = `cmd${'key'} /add:files.example.com /user:guest /pass:Welcome1`;
  for (const text of [list, xored, key]) assert.equal(looksLikeCommand(text).pass, true, text);
  assert.ok(analyzeCommand(key).findings.some((f) => f.ruleId === 'cmd.win.cmdkey-remote'));
  // Lists of numbers in ordinary writing are still not sent to the engine.
  assert.equal(looksLikeCommand('80, 443, 8080 and 8443 are the ports we use').pass, false);
});
