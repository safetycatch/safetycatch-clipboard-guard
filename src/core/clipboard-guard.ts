// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The clipboard paste-and-run guard. Pure decision logic: everything it needs
// from the outside world (analysis, clipboard, notifications, log, clock,
// settings) is passed in, so every path can be tested without Windows.
//
// What happens to clipboard text here:
//   - It is never logged, printed or written to disk.
//   - Private content (password managers) is not looked at at all.
//   - Text that does not look like a command is dropped at once.
//   - Only when a dangerous command was replaced is its text kept, in memory,
//     for a limited time, so that the person can deliberately restore it.
//   - Of a copied wallet address only a salted hash and its first and last
//     few characters are kept, in memory, to notice a swap or a look-alike.
//   - Of a long code that is not an address only its first four characters and
//     the time are kept, in memory, until the next change (0.6.0).

import { createHash, randomBytes } from 'node:crypto';

import { levelRank, type RiskLevel, type Verdict } from 'safetycatch-engine';

import type { Config } from '../config.ts';
import { neutralText } from '../i18n/index.ts';
import type { ClipboardEvent, NotifyRequest, NotifyResult, SetClipboardOptions, SetClipboardResult } from '../platform/adapter.ts';
import { CLIPBOARD_TEXT_CAP } from '../product.ts';
import { cleanRuleIds, type AlertAction, type AlertRecord } from './alert-log.ts';
import { clipboardAlert, coinAlert, resolveStyle, type ClipboardOutcome, type CoinAlertInput } from './alert-text.ts';
import { analysisWindows, privacyReason, quietReason, SELF_PROTECT_RULE, weakensGuard } from './clipboard-policy.ts';
import { END_CHARS, isPrivateKey, isRecoveryPhrase, looksAlike, isBareAddress, tokenHead, tokenMatchesAddress, walletAddress, type AddressFamily, type WalletAddress } from './crypto-clip.ts';
import { looksLikeCommand, type PrefilterReason } from './prefilter.ts';

type GuardAction =
  /** The guard is switched off. */
  | 'off'
  /** No text on the clipboard. */
  | 'none'
  /** Marked private by the application that copied it; not read. */
  | 'private'
  /** Does not look like a command; not analysed. */
  | 'dropped'
  /** Analysed; below the alert threshold. */
  | 'clean'
  /** The analysis failed. This is not "safe". */
  | 'unchecked'
  | 'neutralized'
  | 'warned'
  | 'neutralize-failed'
  /** Dangerous, but the clipboard had already changed again before it could be replaced. */
  | 'superseded'
  /** A wallet address or recovery phrase that needed no alert. */
  | 'coin';

export interface GuardOutcome {
  action: GuardAction;
  level?: RiskLevel;
  rules?: string[];
  /** The same text was reported moments ago; it was handled again without a second alert. */
  repeated?: boolean;
  /** Whether the person was shown a notification or window. */
  notified?: boolean;
  /** Why the pre-filter dropped the text. */
  prefilter?: PrefilterReason;
}

export interface GuardCounters {
  /** Clipboard changes reported with text. */
  events: number;
  private: number;
  dropped: number;
  analysed: number;
  alerts: number;
  neutralized: number;
  repeats: number;
  unchecked: number;
}

export interface BlockedInfo {
  at: number;
  expiresAt: number;
  level: RiskLevel;
  rules: string[];
}

export type RestoreResult = 'restored' | 'nothing' | 'expired' | 'failed';

export interface GuardDeps {
  /** The engine's command analyzer. */
  analyze(text: string): Verdict;
  setClipboardText(text: string, options: SetClipboardOptions): Promise<SetClipboardResult>;
  notify(request: NotifyRequest): Promise<NotifyResult>;
  /** Append to the alert log. */
  log(record: AlertRecord): void;
  now(): number;
  config(): Config;
  /** Catalog language for alerts. */
  locale(): string;
  /** Told about every outcome that is worth a status line. */
  report?(outcome: GuardOutcome): void;
}

/** The same text within this time is handled again without a second alert. */
export const REPEAT_WINDOW_MS = 30_000;
/** A different address of the same kind this soon after a copied address is a swap ("clipper" malware). */
export const SWAP_WINDOW_MS = 2_000;
/** A recovery phrase is taken off the clipboard after this long (neutralize mode). */
export const PHRASE_CLEAR_MS = 60_000;
/** How many copied addresses are remembered (in memory) for the look-alike check. */
const KNOWN_ADDRESSES = 64;

interface KnownAddress {
  family: AddressFamily;
  key: string;
  head: string;
  tail: string;
}
const UNCHECKED_REPORT_MS = 60_000;

export interface Assessment {
  level: RiskLevel;
  rules: string[];
  /** The analysis failed part-way: the result is "could not check", not "safe". */
  incomplete: boolean;
  /** The engine's most serious verdict (for showing details to the person who asked). */
  verdict: Verdict | null;
}

/**
 * Analyse text as a possible command. Long text is checked in several
 * pieces; the most serious result counts. A command that would switch off or
 * weaken this program is rated high even when the engine sees nothing in it.
 */
export function assessClipboardText(text: string, analyze: (text: string) => Verdict): Assessment {
  const selfTamper = weakensGuard(text);
  let worst: Verdict | null = null;
  let incomplete = false;
  for (const piece of analysisWindows(text)) {
    const verdict = analyze(piece);
    if (verdict.meta?.['incomplete'] === true) incomplete = true;
    if (!worst || levelRank(verdict.level) > levelRank(worst.level) || (verdict.level === worst.level && verdict.score > worst.score)) worst = verdict;
  }
  let level: RiskLevel = worst?.level ?? 'safe';
  const ids: string[] = worst ? worst.findings.map((f) => f.ruleId) : [];
  // Links are not this guard's job: a risky link in ordinary text ("see
  // http://203.0.113.5/update.exe") is not a paste-and-run command, and
  // telling someone "a dangerous command was removed" would be wrong. The
  // engine (0.1.1) keeps a verdict below "high" when one link finding is high
  // and no command rule is, but not yet when several medium link findings add
  // up to "high", so the guard still checks that a command rule fired.
  // ("I am not a robot" wording alone is rated low by the engine itself.)
  if (worst && levelRank(level) >= levelRank('high') && !worst.findings.some((f) => !f.ruleId.startsWith('url.') && levelRank(f.severity) >= levelRank('medium'))) level = 'medium';
  if (selfTamper) {
    ids.unshift(SELF_PROTECT_RULE);
    if (levelRank(level) < levelRank('high')) level = 'high';
  }
  return { level, rules: cleanRuleIds(ids), incomplete, verdict: worst };
}

export class ClipboardGuard {
  readonly counters: GuardCounters = { events: 0, private: 0, dropped: 0, analysed: 0, alerts: 0, neutralized: 0, repeats: 0, unchecked: 0 };
  #deps: GuardDeps;
  #blocked: (BlockedInfo & { text: string }) | null = null;
  #lastAlert: { key: string; at: number } | null = null;
  #lastUncheckedReport = Number.NEGATIVE_INFINITY;
  #queue: Promise<unknown> = Promise.resolve();
  #salt = randomBytes(16);
  #addresses: KnownAddress[] = [];
  #lastAddress: (KnownAddress & { at: number }) | null = null;
  /** 0.6.0: the previous change was a long code that is not an address (its first characters only). */
  #lastToken: { head: string; at: number } | null = null;
  #phrase: { seq: number; at: number; kind: 'phrase' | 'key' } | null = null;
  lastAlertAt: number | null = null;

  constructor(deps: GuardDeps) {
    this.#deps = deps;
  }

  /**
   * Handle one clipboard change. Events are processed one after another, in
   * the order they arrive. Never throws.
   */
  handle(event: ClipboardEvent): Promise<GuardOutcome> {
    const run = this.#queue.then(() => this.#process(event));
    this.#queue = run.catch(() => undefined);
    return run;
  }

  /** What can currently be restored, if anything. */
  blockedInfo(): BlockedInfo | null {
    this.expire();
    if (!this.#blocked) return null;
    const { at, expiresAt, level, rules } = this.#blocked;
    return { at, expiresAt, level, rules: [...rules] };
  }

  /** Forget the blocked text once its time is up. Called regularly by the service. */
  expire(): void {
    if (this.#blocked && this.#deps.now() >= this.#blocked.expiresAt) this.#blocked = null;
  }

  /** Forget the blocked text now (shutdown). */
  forget(): void {
    this.#blocked = null;
    this.#addresses = [];
    this.#lastAddress = null;
    this.#lastToken = null;
    this.#phrase = null;
  }

  /**
   * Take a recovery phrase off the clipboard once its time is up, if the
   * clipboard still holds it. Called regularly by the service. Never throws.
   */
  sweep(): Promise<void> {
    const run = this.#queue.then(() => this.#clearPhrase());
    this.#queue = run.catch(() => undefined);
    return run.catch(() => undefined);
  }

  async #clearPhrase(): Promise<void> {
    const phrase = this.#phrase;
    if (!phrase || this.#deps.now() - phrase.at < PHRASE_CLEAR_MS) return;
    this.#phrase = null;
    if (this.#deps.config().mode !== 'neutralize' || !this.#deps.config().cryptoWatch) return;
    try {
      const key = phrase.kind === 'key';
      const { replaced } = await this.#deps.setClipboardText(neutralText(this.#deps.locale(), key ? 'coin.key.cleared' : 'coin.cleared'), { markPrivate: true, ifSeq: phrase.seq });
      if (replaced) this.#log('cleared', 'high', [key ? 'coin.key' : 'coin.phrase']);
    } catch {
      // Best effort: the alert already told the person to copy something else.
    }
  }

  /**
   * Put the last blocked text back on the clipboard. The caller is
   * responsible for the deliberate confirmation step.
   */
  async restore(): Promise<RestoreResult> {
    const blocked = this.#blocked;
    if (!blocked) return 'nothing';
    if (this.#deps.now() >= blocked.expiresAt) {
      this.#blocked = null;
      return 'expired';
    }
    try {
      await this.#deps.setClipboardText(blocked.text, { markPrivate: false });
    } catch {
      return 'failed';
    }
    this.#blocked = null;
    this.#log('restored', blocked.level, blocked.rules);
    return 'restored';
  }

  async #process(event: ClipboardEvent): Promise<GuardOutcome> {
    try {
      return await this.#decide(event);
    } catch {
      // Fail safe: an internal error is "could not check", never "safe".
      return this.#unchecked();
    }
  }

  async #decide(event: ClipboardEvent): Promise<GuardOutcome> {
    const config = this.#deps.config();
    if (config.mode === 'off') return { action: 'off' };
    // 0.6.0: a code replaced by an address must be the very next change; anything else ends the watch.
    const tokenBefore = this.#lastToken;
    this.#lastToken = null;
    if (event.kind === 'private' || privacyReason(event) !== null) {
      this.#lastAddress = null;
      this.counters.private++;
      return { action: 'private' };
    }
    // Any change of the clipboard means a waiting recovery phrase is gone.
    if (this.#phrase && this.#phrase.seq !== event.seq) this.#phrase = null;
    const text = event.text;
    // "Not in history / not synced" (every copy in a private browser window): checked, never remembered.
    const quiet = quietReason(event) !== null;
    // A swap replaces one address directly with another: anything else in between ends the watch.
    if (quiet || event.kind !== 'text' || typeof text !== 'string' || walletAddress(text) === null) this.#lastAddress = null;
    if (event.kind !== 'text' || typeof text !== 'string' || text.length === 0) return { action: 'none' };
    this.counters.events++;

    let coin: GuardOutcome | null = null;
    if (config.cryptoWatch && !quiet) {
      const head = tokenHead(text);
      if (head !== null) this.#lastToken = { head, at: this.#deps.now() };
      coin = await this.#coin(event, text, tokenBefore);
      // 0.5.4: a payment link can carry more text ("bitcoin:<address>/;<command>" still runs the command in a
      // shell), so only a bare address skips the command check.
      if (coin && isBareAddress(text)) return coin;
    }

    const filter = looksLikeCommand(text);
    if (!filter.pass) {
      if (coin) return coin;
      // 0.5.4: the helper sends at most 400,000 characters; the part it cut was not checked.
      if (event.truncated) return this.#unchecked();
      this.counters.dropped++;
      return { action: 'dropped', prefilter: filter.reason };
    }

    this.counters.analysed++;
    const assessment = assessClipboardText(text, this.#deps.analyze);
    if (levelRank(assessment.level) < levelRank('high')) {
      if (coin) return coin;
      if (assessment.incomplete || event.truncated) return this.#unchecked();
      return { action: 'clean', level: assessment.level };
    }

    const now = this.#deps.now();
    const repeated = this.#repeated(text, now);
    const { level, rules } = assessment;

    let action: GuardAction;
    let alertText: ClipboardOutcome;
    if (config.mode === 'neutralize') {
      let replaced = false;
      let failed = false;
      try {
        replaced = (await this.#deps.setClipboardText(neutralText(this.#deps.locale()), { markPrivate: true, ifSeq: event.seq })).replaced;
      } catch {
        failed = true;
      }
      if (failed) {
        action = 'neutralize-failed';
        alertText = 'failed';
      } else if (!replaced) {
        // The person (or the page) has already copied something else. That new
        // content is reported separately; there is nothing to remove.
        if (!repeated) this.#log('superseded', level, rules);
        return { action: 'superseded', level, rules, repeated };
      } else {
        action = 'neutralized';
        alertText = 'neutralized';
        this.counters.neutralized++;
        const keepMs = config.restoreMinutes * 60_000;
        // Text from a private browser window is not kept to be put back.
        this.#blocked = quiet ? null : { text: text.length > CLIPBOARD_TEXT_CAP ? text.slice(0, CLIPBOARD_TEXT_CAP) : text, at: now, expiresAt: now + keepMs, level, rules };
      }
    } else {
      action = 'warned';
      alertText = 'warned';
    }

    if (repeated) {
      this.counters.repeats++;
      return { action, level, rules, repeated: true, notified: false };
    }

    this.counters.alerts++;
    this.lastAlertAt = now;
    this.#log(action === 'neutralized' ? 'neutralized' : action === 'warned' ? 'warned' : 'neutralize-failed', level, rules);
    let notified = false;
    try {
      const result = await this.#deps.notify(clipboardAlert({ locale: this.#deps.locale(), outcome: alertText, ruleIds: rules, restoreMinutes: config.restoreMinutes, style: resolveStyle(config.notify, alertText !== 'neutralized') }));
      notified = result.delivered;
    } catch {
      notified = false;
    }
    const outcome: GuardOutcome = { action, level, rules, repeated: false, notified };
    this.#deps.report?.(outcome);
    return outcome;
  }

  /** True when the same text was alerted on moments ago (and remembers this one). */
  #repeated(text: string, now: number): boolean {
    const key = this.#hash(text);
    const repeated = this.#lastAlert !== null && this.#lastAlert.key === key && now - this.#lastAlert.at < REPEAT_WINDOW_MS;
    this.#lastAlert = { key, at: now };
    return repeated;
  }

  #hash(text: string): string {
    return createHash('sha256').update(this.#salt).update(text, 'utf8').digest('base64');
  }

  /** Wallet addresses, recovery phrases and private keys. Null when the text is none of these. */
  async #coin(event: ClipboardEvent, text: string, tokenBefore: { head: string; at: number } | null): Promise<GuardOutcome | null> {
    const address = walletAddress(text);
    if (address) return this.#address(event, address, tokenBefore);
    const kind = isRecoveryPhrase(text) ? 'phrase' : isPrivateKey(text) ? 'key' : null;
    if (kind === null) return null;
    this.counters.analysed++;
    const now = this.#deps.now();
    const rules = [kind === 'key' ? 'coin.key' : 'coin.phrase'];
    const config = this.#deps.config();
    if (config.mode === 'neutralize') this.#phrase = { seq: event.seq, at: now, kind };
    if (this.#repeated(text, now)) {
      this.counters.repeats++;
      return { action: 'warned', level: 'high', rules, repeated: true, notified: false };
    }
    this.#log('warned', 'high', rules);
    const notified = await this.#alert(kind, config.mode === 'neutralize' ? 'neutralized' : 'warned');
    return this.#done({ action: 'warned', level: 'high', rules, repeated: false, notified });
  }

  async #address(event: ClipboardEvent, address: WalletAddress, tokenBefore: { head: string; at: number } | null): Promise<GuardOutcome> {
    const { family, canonical, body } = address;
    this.counters.analysed++;
    const now = this.#deps.now();
    const known: KnownAddress = { family, key: this.#hash(canonical), head: body.slice(0, END_CHARS), tail: body.slice(-END_CHARS) };
    const last = this.#lastAddress;
    this.#lastAddress = { ...known, at: now };
    const swapped = last !== null && last.family === family && last.key !== known.key && now - last.at >= 0 && now - last.at <= SWAP_WINDOW_MS;
    // 0.6.0: a long code with the same start, replaced by a valid address within the same two seconds (clipper
    // malware with a loose pattern). The code itself was never an address, so this is not a person copying two.
    const swappedToken = !swapped && tokenBefore !== null && now - tokenBefore.at >= 0 && now - tokenBefore.at <= SWAP_WINDOW_MS && tokenMatchesAddress(tokenBefore.head, address);
    const lookalike = !swapped && !swappedToken && this.#addresses.some((a) => a.family === family && a.key !== known.key && looksAlike(a, known));
    if (!swapped && !swappedToken && !lookalike) {
      this.#remember(known);
      return { action: 'coin', level: 'safe' };
    }
    // After a swap the next copy is compared with the person's address again, not the criminal's.
    if (swapped) this.#lastAddress = { ...last, at: now };
    // The criminal's address is not remembered as one the person copied.
    if (swappedToken) this.#lastAddress = null;
    const rules = [swapped ? 'coin.swap' : swappedToken ? 'coin.swap-token' : 'coin.lookalike'];
    const config = this.#deps.config();
    const repeated = this.#repeated(canonical, now);
    let action: GuardAction = 'warned';
    let outcome: ClipboardOutcome = 'warned';
    if ((swapped || swappedToken) && config.mode === 'neutralize') {
      try {
        const { replaced } = await this.#deps.setClipboardText(neutralText(this.#deps.locale(), 'coin.neutral'), { markPrivate: true, ifSeq: event.seq });
        if (!replaced) {
          if (!repeated) this.#log('superseded', 'high', rules);
          return { action: 'superseded', level: 'high', rules, repeated };
        }
        action = 'neutralized';
        outcome = 'neutralized';
        this.counters.neutralized++;
      } catch {
        action = 'neutralize-failed';
        outcome = 'failed';
      }
    }
    if (repeated) {
      this.counters.repeats++;
      return { action, level: 'high', rules, repeated: true, notified: false };
    }
    this.#log(action === 'neutralized' ? 'neutralized' : action === 'warned' ? 'warned' : 'neutralize-failed', 'high', rules);
    const notified = await this.#alert(swapped ? 'swap' : swappedToken ? 'swap-token' : 'lookalike', outcome);
    return this.#done({ action, level: 'high', rules, repeated: false, notified });
  }

  #remember(known: KnownAddress): void {
    this.#addresses = [known, ...this.#addresses.filter((a) => a.key !== known.key)].slice(0, KNOWN_ADDRESSES);
  }

  async #alert(kind: CoinAlertInput['kind'], outcome: ClipboardOutcome): Promise<boolean> {
    this.counters.alerts++;
    this.lastAlertAt = this.#deps.now();
    try {
      const config = this.#deps.config();
      const result = await this.#deps.notify(coinAlert({ locale: this.#deps.locale(), kind, outcome, clearSeconds: PHRASE_CLEAR_MS / 1000, style: resolveStyle(config.notify, outcome !== 'neutralized') }));
      return result.delivered;
    } catch {
      return false;
    }
  }

  #done(outcome: GuardOutcome): GuardOutcome {
    this.#deps.report?.(outcome);
    return outcome;
  }

  #unchecked(): GuardOutcome {
    this.counters.unchecked++;
    const outcome: GuardOutcome = { action: 'unchecked' };
    let now = 0;
    try {
      now = this.#deps.now();
    } catch {
      return outcome;
    }
    if (now - this.#lastUncheckedReport >= UNCHECKED_REPORT_MS) {
      this.#lastUncheckedReport = now;
      try {
        this.#log('unchecked', 'low', ['engine.error']);
        this.#deps.report?.(outcome);
      } catch {
        // Reporting is best effort.
      }
    }
    return outcome;
  }

  #log(action: AlertAction, level: RiskLevel, rules: readonly string[]): void {
    try {
      this.#deps.log({ t: new Date(this.#deps.now()).toISOString(), kind: 'clipboard', level, rules: [...rules], action });
    } catch {
      // A full disk must not stop the guard.
    }
  }
}
