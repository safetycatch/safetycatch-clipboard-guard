// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Recognises the two kinds of cryptocurrency text that criminals go after on
// the clipboard:
//
//   - A wallet address on its own. "Clipper" malware swaps it for the
//     criminal's address; "address poisoning" plants a look-alike address in
//     the person's transaction history, hoping they copy it from there.
//   - A wallet recovery phrase (BIP-39, English word list). Whoever reads it
//     can empty the wallet.
//
// Only exact, checked forms count: a Bitcoin address must pass its checksum,
// a recovery phrase must be 12 to 24 words from the BIP-39 list with a valid
// checksum. Nothing here keeps, logs or shows the text.

import { createHash } from 'node:crypto';

import { wordlist } from '@scure/bip39/wordlists/english.js';

export type AddressFamily = 'bitcoin' | 'evm' | 'tron';

export interface WalletAddress {
  family: AddressFamily;
  /** The address in one canonical spelling (lower case where case does not matter). */
  canonical: string;
  /** The part that differs between addresses (without the fixed start such as "0x" or "bc1q"). */
  body: string;
}

const MAX_ADDRESS_CHARS = 100;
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

/** A native SegWit address on Bitcoin's main network (bech32 for version 0, bech32m for 1 and up). */
function isSegwitAddress(text: string): boolean {
  if (text !== text.toLowerCase() && text !== text.toUpperCase()) return false;
  const lower = text.toLowerCase();
  if (!lower.startsWith('bc1') || (lower.length !== 42 && lower.length !== 62)) return false;
  const data: number[] = [];
  for (const ch of lower.slice(3)) {
    const v = BECH32.indexOf(ch);
    if (v < 0) return false;
    data.push(v);
  }
  const version = data[0] ?? -1;
  if (version > 16) return false;
  const expanded = [3, 3, 0, 2, 3, ...data]; // "bc" expanded for the checksum
  const constant = version === 0 ? 1 : 0x2bc830a3;
  if (bech32Polymod(expanded) !== constant) return false;
  // Version 0 is 20 or 32 bytes (42 or 62 characters); later versions are 32 bytes here.
  return version === 0 || lower.length === 62;
}

/** The wallet address that makes up the whole text (spaces around it allowed), or null. */
export function walletAddress(text: string): WalletAddress | null {
  if (text.length > MAX_ADDRESS_CHARS + 20) return null;
  const s = text.trim();
  if (s.length < 26 || s.length > MAX_ADDRESS_CHARS) return null;
  if (/^0x[0-9a-fA-F]{40}$/.test(s)) {
    const canonical = s.toLowerCase();
    if (/^0x0{40}$/.test(canonical)) return null;
    return { family: 'evm', canonical, body: canonical.slice(2) };
  }
  if (/^(?:bc1|BC1)/.test(s)) {
    if (!isSegwitAddress(s)) return null;
    const canonical = s.toLowerCase();
    return { family: 'bitcoin', canonical, body: canonical.slice(4) };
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
  return null;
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
  const head = sharedEnds(a.head, b.head).head;
  const tail = sharedEnds(a.tail, b.tail).tail;
  return (head >= 3 && tail >= 4) || head >= END_CHARS || tail >= END_CHARS;
}

const WORDS: ReadonlyMap<string, number> = new Map(wordlist.map((w, i) => [w, i]));
const PHRASE_LENGTHS = new Set([12, 15, 18, 21, 24]);
const MAX_PHRASE_CHARS = 600;

/**
 * True when the text is a BIP-39 recovery phrase: 12, 15, 18, 21 or 24 words
 * of the English list whose last bits are the right checksum. Numbering
 * ("1. word 2. word") and line breaks are allowed; any other word is not.
 */
export function isRecoveryPhrase(text: string): boolean {
  if (text.length > MAX_PHRASE_CHARS || !/^[A-Za-z0-9\s.,:;)(-]+$/.test(text)) return false;
  const words = text.toLowerCase().split(/[^a-z]+/).filter((w) => w.length > 0);
  if (!PHRASE_LENGTHS.has(words.length)) return false;
  let bits = '';
  for (const word of words) {
    const index = WORDS.get(word);
    if (index === undefined) return false;
    bits += index.toString(2).padStart(11, '0');
  }
  const checksumBits = words.length / 3;
  const entropyBits = bits.slice(0, bits.length - checksumBits);
  const entropy = new Uint8Array(entropyBits.length / 8);
  for (let i = 0; i < entropy.length; i++) entropy[i] = Number.parseInt(entropyBits.slice(i * 8, i * 8 + 8), 2);
  const hashBits = [...sha256(entropy).subarray(0, 1)].map((b) => b.toString(2).padStart(8, '0')).join('');
  return hashBits.slice(0, checksumBits) === bits.slice(bits.length - checksumBits);
}
