// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Recognises the two kinds of cryptocurrency text that criminals go after on
// the clipboard:
//
//   - A wallet address on its own. "Clipper" malware swaps it for the
//     criminal's address; "address poisoning" plants a look-alike address in
//     the person's transaction history, hoping they copy it from there.
//   - A wallet recovery phrase (BIP-39, in any of its ten word lists) or a
//     private key in wallet import format. Whoever reads it can empty the
//     wallet.
//
// Only exact, checked forms count: an address must pass its checksum
// (Bitcoin, Litecoin, Dogecoin, Tron, TON, Monero), a recovery phrase must be
// 12 to 24 words from one BIP-39 list with a valid checksum. Two kinds have
// no checksum to test, Ethereum-style and Solana addresses; they count by
// shape alone and are used only to notice a swap or a look-alike. Nothing
// here keeps, logs or shows the text.

import { createHash, createPrivateKey, createPublicKey } from 'node:crypto';

import { keccak_256 } from '@noble/hashes/sha3.js';
import { wordlist as czech } from '@scure/bip39/wordlists/czech.js';
import { wordlist as english } from '@scure/bip39/wordlists/english.js';
import { wordlist as french } from '@scure/bip39/wordlists/french.js';
import { wordlist as italian } from '@scure/bip39/wordlists/italian.js';
import { wordlist as japanese } from '@scure/bip39/wordlists/japanese.js';
import { wordlist as korean } from '@scure/bip39/wordlists/korean.js';
import { wordlist as portuguese } from '@scure/bip39/wordlists/portuguese.js';
import { wordlist as simplifiedChinese } from '@scure/bip39/wordlists/simplified-chinese.js';
import { wordlist as spanish } from '@scure/bip39/wordlists/spanish.js';
import { wordlist as traditionalChinese } from '@scure/bip39/wordlists/traditional-chinese.js';

export type AddressFamily = 'bitcoin' | 'evm' | 'tron' | 'litecoin' | 'dogecoin' | 'ton' | 'monero' | 'solana';

export interface WalletAddress {
  family: AddressFamily;
  /** The address in one canonical spelling (lower case where case does not matter). */
  canonical: string;
  /** The part that differs between addresses (without the fixed start such as "0x" or "bc1q"). */
  body: string;
}

// The longest kind is a Monero integrated address (106 characters).
const MAX_ADDRESS_CHARS = 106;
const BASE58 = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz';
const BECH32 = 'qpzry9x8gf2tvdw0s3jn54khce6mua7l';

function sha256(data: Uint8Array): Buffer {
  return createHash('sha256').update(data).digest();
}

/** Decode Base58Check; null when a character or the checksum is wrong. */
function base58check(text: string): Uint8Array | null {
  let value = 0n;
  for (const ch of text) {
    const digit = BASE58.indexOf(ch);
    if (digit < 0) return null;
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.unshift(Number(value % 256n));
    value /= 256n;
  }
  for (const ch of text) {
    if (ch !== '1') break;
    bytes.unshift(0);
  }
  if (bytes.length < 5) return null;
  const data = Uint8Array.from(bytes.slice(0, -4));
  const check = sha256(sha256(data)).subarray(0, 4);
  return check.equals(Uint8Array.from(bytes.slice(-4))) ? data : null;
}

function bech32Polymod(values: readonly number[]): number {
  const GEN = [0x3b6a57b2, 0x26508e6d, 0x1ea119fa, 0x3d4233dd, 0x2a1462b3];
  let chk = 1;
  for (const v of values) {
    const top = chk >>> 25;
    chk = ((chk & 0x1ffffff) << 5) ^ v;
    for (let i = 0; i < 5; i++) if ((top >>> i) & 1) chk ^= GEN[i] ?? 0;
  }
  return chk >>> 0;
}

/** A native SegWit address on the main network of Bitcoin ("bc") or Litecoin ("ltc"): bech32 for version 0, bech32m for 1 and up. */
function isSegwitAddress(text: string, hrp: 'bc' | 'ltc'): boolean {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) return false;
  const lower = text.toLowerCase();
  const start = hrp.length + 1;
  if (!lower.startsWith(`${hrp}1`) || (lower.length !== start + 39 && lower.length !== start + 59)) return false;
  const data: number[] = [];
  for (const ch of lower.slice(start)) {
    const v = BECH32.indexOf(ch);
    if (v < 0) return false;
    data.push(v);
  }
  const version = data[0] ?? -1;
  if (version > 16) return false;
  // The network name expanded for the checksum: high bits, a zero, low bits.
  const expanded = [...[...hrp].map((c) => c.charCodeAt(0) >> 5), 0, ...[...hrp].map((c) => c.charCodeAt(0) & 31), ...data];
  const constant = version === 0 ? 1 : 0x2bc830a3;
  if (bech32Polymod(expanded) !== constant) return false;
  // Version 0 is 20 or 32 bytes; later versions are 32 bytes here.
  return version === 0 || lower.length === start + 59;
}

/** Decode plain Base58 (no checksum) to bytes; null when a character is not in the alphabet. */
function base58(text: string): Uint8Array | null {
  let value = 0n;
  for (const ch of text) {
    const digit = BASE58.indexOf(ch);
    if (digit < 0) return null;
    value = value * 58n + BigInt(digit);
  }
  const bytes: number[] = [];
  while (value > 0n) {
    bytes.unshift(Number(value % 256n));
    value /= 256n;
  }
  for (const ch of text) {
    if (ch !== '1') break;
    bytes.unshift(0);
  }
  return Uint8Array.from(bytes);
}

/**
 * Monero's own Base58: the bytes are cut into blocks of 8, each written as 11
 * characters; a last block of 5 bytes is written as 7. Null when a block is
 * not a number that fits its bytes.
 */
function moneroBase58(text: string): Uint8Array | null {
  const out: number[] = [];
  for (let at = 0; at < text.length; at += 11) {
    const block = text.slice(at, at + 11);
    const size = block.length === 11 ? 8 : block.length === 7 ? 5 : 0;
    if (size === 0) return null;
    let value = 0n;
    for (const ch of block) {
      const digit = BASE58.indexOf(ch);
      if (digit < 0) return null;
      value = value * 58n + BigInt(digit);
    }
    if (value >= 1n << BigInt(size * 8)) return null;
    for (let i = size - 1; i >= 0; i--) out.push(Number((value >> BigInt(i * 8)) & 0xffn));
  }
  return Uint8Array.from(out);
}

/** A Monero main-network address: standard (4...), sub-address (8...) or integrated (4..., longer). */
function isMoneroAddress(text: string): boolean {
  const data = moneroBase58(text);
  if (!data || (data.length !== 69 && data.length !== 77)) return false;
  const net = data[0];
  if (data.length === 69 ? net !== 18 && net !== 42 : net !== 19) return false;
  const check = keccak_256(data.subarray(0, data.length - 4));
  return data.subarray(data.length - 4).every((v, i) => v === check[i]);
}

/** CRC-16/XMODEM, as TON uses for its addresses. */
function crc16(data: Uint8Array): number {
  let crc = 0;
  for (const byte of data) {
    crc ^= byte << 8;
    for (let i = 0; i < 8; i++) crc = crc & 0x8000 ? ((crc << 1) ^ 0x1021) & 0xffff : (crc << 1) & 0xffff;
  }
  return crc;
}

/**
 * A TON main-network address in its "user-friendly" form: 48 characters of
 * base64 holding a flag, the workchain, the 32-byte account and a CRC. The
 * account (not the flag) is returned, so the "bounceable" and
 * "non-bounceable" spellings of one wallet count as the same address.
 */
function tonAccount(text: string): string | null {
  const data = Buffer.from(text.replace(/-/g, '+').replace(/_/g, '/'), 'base64');
  if (data.length !== 36) return null;
  const flag = data[0];
  const workchain = data[1];
  if ((flag !== 0x11 && flag !== 0x51) || (workchain !== 0x00 && workchain !== 0xff)) return null;
  if (crc16(data.subarray(0, 34)) !== ((data[34] ?? 0) << 8 | (data[35] ?? 0))) return null;
  return data.subarray(1, 34).toString('hex');
}

/** Payment links: the scheme and the address family it must hold. */
const PAY_SCHEMES: Readonly<Record<string, AddressFamily>> = { bitcoin: 'bitcoin', litecoin: 'litecoin', dogecoin: 'dogecoin', ethereum: 'evm', tron: 'tron', solana: 'solana', monero: 'monero' };
// 0.5.4: the part after the address may hold only the characters of a payment request (BIP-21, EIP-681).
const PAY_LINK_RE = /^(bitcoin|litecoin|dogecoin|ethereum|tron|solana|monero):(?:pay-)?([A-Za-z0-9]{26,106})(?:[@/?#][A-Za-z0-9._~%=&+@/?#:-]{0,400})?$/i;
const TON_LINK_RE = /^ton:\/\/transfer\/([A-Za-z0-9+/_-]{48})(?:[?#][A-Za-z0-9._~%=&+@/?#:-]{0,400})?$/i;

/** True when the text is an address alone (with blanks around it), not a payment link or anything longer. */
export function isBareAddress(text: string): boolean {
  const s = text.trim();
  return s.length > 0 && !/[\s:?#@/&;|$()\x60{}]/.test(s);
}

/**
 * 0.5.2: the address inside a payment link ("bitcoin:<address>?amount=0.1", "ethereum:0x...@1", "ton://transfer/..."),
 * or null. The address and its link are one address: a wallet that copies the link and a thief that pastes the bare
 * address must still be seen as a swap.
 */
function linkedAddress(s: string): WalletAddress | null {
  const ton = TON_LINK_RE.exec(s);
  if (ton !== null) {
    const inner = walletAddress(ton[1] ?? '');
    return inner?.family === 'ton' ? inner : null;
  }
  const m = PAY_LINK_RE.exec(s);
  if (m === null) return null;
  const inner = walletAddress(m[2] ?? '');
  return inner !== null && inner.family === PAY_SCHEMES[(m[1] ?? '').toLowerCase()] ? inner : null;
}

/** The wallet address that makes up the whole text (spaces around it allowed), or null. */
export function walletAddress(text: string): WalletAddress | null {
  if (text.length > MAX_ADDRESS_CHARS + 20) return text.length <= 540 && text.includes(':') ? linkedAddress(text.trim()) : null;
  const s = text.trim();
  if (s.includes(':')) return linkedAddress(s);
  if (s.length < 26 || s.length > MAX_ADDRESS_CHARS) return null;
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) {
    const canonical = s.toLowerCase();
    if (/^0x0{40}$/.test(canonical)) return null;
    return { family: 'evm', canonical, body: canonical.slice(2) };
  }
  if (/^(?:bc1|BC1)/.test(s)) {
    if (!isSegwitAddress(s, 'bc')) return null;
    const canonical = s.toLowerCase();
    return { family: 'bitcoin', canonical, body: canonical.slice(4) };
  }
  if (/^(?:ltc1|LTC1)/.test(s)) {
    if (!isSegwitAddress(s, 'ltc')) return null;
    const canonical = s.toLowerCase();
    return { family: 'litecoin', canonical, body: canonical.slice(5) };
  }
  if (/^[13][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) {
    const data = base58check(s);
    if (!data || data.length !== 21 || (data[0] !== 0x00 && data[0] !== 0x05)) return null;
    return { family: 'bitcoin', canonical: s, body: s.slice(1) };
  }
  if (/^T[1-9A-HJ-NP-Za-km-z]{33}$/.test(s)) {
    const data = base58check(s);
    if (!data || data.length !== 21 || data[0] !== 0x41) return null;
    return { family: 'tron', canonical: s, body: s.slice(1) };
  }
  // Litecoin (L..., M...) and Dogecoin (D..., A..., 9...): the same format as Bitcoin with another first byte.
  if (/^[LMDA9][1-9A-HJ-NP-Za-km-z]{25,34}$/.test(s)) {
    const data = base58check(s);
    if (data?.length === 21) {
      if (data[0] === 0x30 || data[0] === 0x32) return { family: 'litecoin', canonical: s, body: s.slice(1) };
      if (data[0] === 0x1e || data[0] === 0x16) return { family: 'dogecoin', canonical: s, body: s.slice(1) };
    }
  }
  if (/^[48][1-9A-HJ-NP-Za-km-z]{94}$/.test(s) || /^4[1-9A-HJ-NP-Za-km-z]{105}$/.test(s)) {
    return isMoneroAddress(s) ? { family: 'monero', canonical: s, body: s.slice(1) } : null;
  }
  if (/^[A-Za-z0-9+/_-]{48}$/.test(s)) {
    const account = tonAccount(s);
    // The first two characters only say "bounceable or not", and the third is one of four letters for every
    // wallet on the main chain (0.5.2); what people compare is what follows.
    if (account) return { family: 'ton', canonical: account, body: s.slice(3) };
  }
  // Solana: 32 bytes in Base58 with no checksum, so the shape is all there is to test. Letters of both cases and a
  // digit are asked for, which a real address has and an ordinary word or identifier of that length often has not.
  if (/^[1-9A-HJ-NP-Za-km-z]{32,44}$/.test(s) && /[0-9]/.test(s) && /[a-z]/.test(s) && /[A-Z]/.test(s) && base58(s)?.length === 32) {
    return { family: 'solana', canonical: s, body: s };
  }
  return null;
}

// 0.6.0: a single run of letters and digits of an address's length range. Clipper malware matches loose patterns
// ("1" or "0x" plus 26 to about 100 letters or digits), so it also replaces ids, tokens and hashes that only look
// like an address with one of its own (Check Point, 2026).
const TOKEN_RE = /^[A-Za-z0-9]{26,110}$/;

/** 0.6.0: the start of a long letters-and-digits token that is not a wallet address, or null. Only these few characters are kept. */
export function tokenHead(text: string): string | null {
  const s = text.trim();
  if (!TOKEN_RE.test(s) || walletAddress(s) !== null || isPrivateKey(s)) return null;
  return s.slice(0, 4);
}

/**
 * 0.6.0: true when a token starting with `head` has the fixed start of this address ("1", "3", "bc1", "0x", "T",
 * "L", "M", "D", "A", "4", "8", "ltc1"), the start a clipper's pattern keys on. Kinds with no fixed start
 * (Solana, TON) never match: any token would.
 */
export function tokenMatchesAddress(head: string, address: WalletAddress): boolean {
  const lower = head.toLowerCase();
  switch (address.family) {
    case 'evm':
      return lower.startsWith('0x');
    case 'bitcoin':
      return address.canonical.startsWith('bc1') ? lower.startsWith('bc1') : head[0] === address.canonical[0];
    case 'litecoin':
      return address.canonical.startsWith('ltc1') ? lower.startsWith('ltc1') : head[0] === address.canonical[0];
    case 'tron':
    case 'dogecoin':
    case 'monero':
      return head[0] === address.canonical[0];
    default:
      return false;
  }
}

/**
 * True when the text is a Bitcoin-style private key in wallet import format
 * (51 characters starting with 5, or 52 starting with K or L) with a valid
 * checksum. Like a recovery phrase, whoever reads it controls the money.
 */
export function isPrivateKey(text: string): boolean {
  if (isSolanaSecret(text)) return true;
  if (text.length > 80) return false;
  const s = text.trim();
  if (!/^(?:5[1-9A-HJ-NP-Za-km-z]{50}|[KL][1-9A-HJ-NP-Za-km-z]{51})$/.test(s)) return false;
  const data = base58check(s);
  if (!data || data[0] !== 0x80) return false;
  return data.length === 33 || (data.length === 34 && data[33] === 0x01);
}

// PKCS#8 wrapper for a raw 32-byte Ed25519 seed (RFC 8410).
const ED25519_PKCS8_PREFIX = Buffer.from('302e020100300506032b657004220420', 'hex');

/**
 * 0.5.4: a Solana secret key as wallets export it: Base58 of 64 bytes, the
 * 32-byte seed followed by its own public key. The public half is derived from
 * the seed and compared, so a 64-byte transaction signature (which looks the
 * same) is not mistaken for a key.
 */
export function isSolanaSecret(text: string): boolean {
  if (text.length > 100) return false;
  const s = text.trim();
  if (!/^[1-9A-HJ-NP-Za-km-z]{86,88}$/.test(s)) return false;
  const data = base58(s);
  if (!data || data.length !== 64) return false;
  try {
    const key = createPrivateKey({ key: Buffer.concat([ED25519_PKCS8_PREFIX, Buffer.from(data.subarray(0, 32))]), format: 'der', type: 'pkcs8' });
    const spki = createPublicKey(key).export({ format: 'der', type: 'spki' });
    return Buffer.from(spki.subarray(spki.length - 32)).equals(Buffer.from(data.subarray(32, 64)));
  } catch {
    return false;
  }
}

/** How many characters two address bodies share at the start and at the end. */
function sharedEnds(a: string, b: string): { head: number; tail: number } {
  let head = 0;
  while (head < a.length && head < b.length && a[head] === b[head]) head++;
  let tail = 0;
  while (tail < a.length && tail < b.length && a[a.length - 1 - tail] === b[b.length - 1 - tail]) tail++;
  return { head, tail };
}

/** Characters kept per end for the look-alike comparison. */
export const END_CHARS = 6;

/**
 * True when two different addresses of the same kind start and end alike in
 * the way look-alike ("poisoning") addresses are made: wallets and block
 * explorers show only the first and last few characters. The thresholds keep
 * an accidental match between two real addresses below one in a million.
 */
export function looksAlike(a: { head: string; tail: string }, b: { head: string; tail: string }): boolean {
  const head = sharedEnds(a.head, b.head).head - sharedRun(a.head, b.head, false);
  const tail = sharedEnds(a.tail, b.tail).tail - sharedRun(a.tail, b.tail, true);
  return (head >= 3 && tail >= 4) || head >= END_CHARS || tail >= END_CHARS;
}

/**
 * 0.5.2: length of a run of four or more of one character that both ends share ("0x000000..." contract and vanity
 * addresses, Solana program ids that end in "1111"). Such a run is common to many unrelated addresses, so it does
 * not count towards "alike". 0 when there is no such run.
 */
function sharedRun(a: string, b: string, fromEnd: boolean): number {
  const at = (s: string, i: number): string | undefined => s[fromEnd ? s.length - 1 - i : i];
  const first = at(a, 0);
  let run = 0;
  while (run < a.length && run < b.length && at(a, run) === first && at(b, run) === first) run++;
  return run >= 4 ? run : 0;
}

// The ten BIP-39 word lists. English is looked at first; the index of another list is built the first time a
// phrase that is not English arrives, and kept.
const WORD_LISTS: readonly (readonly string[])[] = [english, spanish, french, italian, portuguese, czech, japanese, korean, simplifiedChinese, traditionalChinese];
const WORD_INDEXES: (ReadonlyMap<string, number> | undefined)[] = [];
const PHRASE_LENGTHS = new Set([12, 15, 18, 21, 24]);
const MAX_PHRASE_CHARS = 600;

function wordIndex(list: number): ReadonlyMap<string, number> {
  let index = WORD_INDEXES[list];
  if (!index) {
    index = new Map((WORD_LISTS[list] ?? []).map((w, i) => [w.normalize('NFKD'), i]));
    WORD_INDEXES[list] = index;
  }
  return index;
}

/**
 * True when the text is a BIP-39 recovery phrase: 12, 15, 18, 21 or 24 words
 * of one of the ten BIP-39 lists (English, Spanish, French, Italian,
 * Portuguese, Czech, Japanese, Korean, Chinese) whose last bits are the right
 * checksum. Numbering ("1. word 2. word") and line breaks are allowed; any
 * other word is not.
 */
export function isRecoveryPhrase(text: string): boolean {
  if (text.length > MAX_PHRASE_CHARS || !/^[\p{L}\p{M}\p{N}\s.,:;)(-]+$/u.test(text)) return false;
  const words = text.normalize('NFKD').toLowerCase().split(/[^\p{L}\p{M}]+/u).filter((w) => w.length > 0);
  if (!PHRASE_LENGTHS.has(words.length)) return false;
  for (let list = 0; list < WORD_LISTS.length; list++) {
    if (phraseChecks(words, wordIndex(list))) return true;
  }
  return false;
}

function phraseChecks(words: readonly string[], index: ReadonlyMap<string, number>): boolean {
  let bits = '';
  for (const word of words) {
    const at = index.get(word);
    if (at === undefined) return false;
    bits += at.toString(2).padStart(11, '0');
  }
  const checksumBits = words.length / 3;
  const entropyBits = bits.slice(0, bits.length - checksumBits);
  const entropy = new Uint8Array(entropyBits.length / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = Number.parseInt(entropyBits.slice(i * 8, i * 8 + 8), 2);
  const hashBits = [...sha256(entropy).subarray(0, 1)].map((b) => b.toString(2).padStart(8, '0')).join('');
  return hashBits.slice(0, checksumBits) === bits.slice(bits.length - checksumBits);
}
