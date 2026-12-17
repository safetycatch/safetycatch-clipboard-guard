// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Pure rules about clipboard content: which content is off limits, and how
// long text is cut into pieces the engine can analyse.

import { MAX_INPUT_CHARS } from 'safetycatch-engine';

/**
 * Clipboard formats an application adds to say "do not record or process
 * this". Password managers and browsers' password tools set them. See
 * https://learn.microsoft.com/windows/win32/dataxchg/clipboard-formats
 * ("Cloud Clipboard and Clipboard History Formats").
 */
export const FORMAT_EXCLUDE = 'ExcludeClipboardContentFromMonitorProcessing';
export const FORMAT_HISTORY = 'CanIncludeInClipboardHistory';
export const FORMAT_CLOUD = 'CanUploadToCloudClipboard';
/**
 * Present (together with the "exclude" format) when the person picked an
 * entry from Windows clipboard history (Win+V). The "exclude" format is then
 * only Windows telling its own history not to record the entry twice. The
 * entry itself was allowed into the history when it was first copied, so it
 * is not private, and it must be checked: otherwise a command the guard
 * removed could be fetched back from the history without being looked at.
 */
export const FORMAT_HISTORY_ITEM = 'ClipboardHistoryItemId';

export type PrivacyReason = 'exclude-format';

/** Content that may be read and checked in memory, but must not be remembered (see {@link quietReason}). */
export type QuietReason = 'history-off' | 'cloud-off';

export interface PrivacyInput {
  formats: readonly string[];
  historyAllowed: boolean | null;
  cloudAllowed: boolean | null;
}

/**
 * Decide whether clipboard content must be left unread. Returns the reason,
 * or null when the content may be analysed.
 *
 * The platform helper applies the same rule before it reads the text; this
 * second check means a helper bug cannot make the service analyse private
 * content. A marker that is present but whose value is unknown counts as "no".
 */
export function privacyReason(input: PrivacyInput): PrivacyReason | null {
  const names = input.formats.map((f) => f.toLowerCase());
  if (names.includes(FORMAT_EXCLUDE.toLowerCase()) && !names.includes(FORMAT_HISTORY_ITEM.toLowerCase())) return 'exclude-format';
  return null;
}

/**
 * 0.5.4: content marked "do not keep in clipboard history" or "do not sync",
 * without the "do not monitor" marker. Chromium marks every copy made in an
 * Incognito or InPrivate window this way (ClipboardHostImpl::CommitWrite calls
 * MarkAsOffTheRecord), so treating these markers as "do not read" let a fake
 * "verify you are human" page in a private window put any command on the
 * clipboard unchecked. Such text is checked in memory (pre-filter, then the
 * engine), but the wallet watch does not remember it, no copy is kept to put
 * back, and nothing about it is written anywhere. A marker that is present but
 * whose value is unknown counts as "no".
 */
export function quietReason(input: PrivacyInput): QuietReason | null {
  const names = input.formats.map((f) => f.toLowerCase());
  if (input.historyAllowed === false) return 'history-off';
  if (input.cloudAllowed === false) return 'cloud-off';
  if (names.includes(FORMAT_HISTORY.toLowerCase()) && input.historyAllowed !== true) return 'history-off';
  if (names.includes(FORMAT_CLOUD.toLowerCase()) && input.cloudAllowed !== true) return 'cloud-off';
  return null;
}

const LONG_BLANK_RE = /[ \t  -   　]{201,}/g;
const MANY_NEWLINES_RE = /(?:\r?\n[ \t]{0,8}){41,}/g;
const WINDOW = MAX_INPUT_CHARS;
const OVERLAP = 4_000;
const MAX_WINDOWS = 6;

/**
 * Cut text into pieces the engine accepts (it reads at most 100,000
 * characters per call). Very long runs of blanks or empty lines are shortened
 * first: padding is a known way to push a command out of sight, and it must
 * not push it out of the analysed part either. The shortened runs are still
 * long enough for the engine's own padding rules to fire.
 */
export function analysisWindows(text: string): string[] {
  let t = text;
  if (t.length > 2_000) {
    t = t.replace(LONG_BLANK_RE, (run) => run.slice(0, 200)).replace(MANY_NEWLINES_RE, (run) => run.slice(0, 80));
  }
  if (t.length <= WINDOW) return [t];
  const windows: string[] = [];
  for (let start = 0; start < t.length && windows.length < MAX_WINDOWS; start += WINDOW - OVERLAP) {
    windows.push(t.slice(start, start + WINDOW));
    if (start + WINDOW >= t.length) break;
  }
  return windows;
}

// A pasted command that turns the guard off, weakens it, or puts a blocked
// command back. The engine cannot know about this program, so the guard
// checks for it itself.
const SELF_TAMPER_RE =
  /(?<![a-z0-9_-])safetycatch-desktop(?:\.mjs|\.cmd|\.ps1)?["']?\s{1,8}(?:[-a-z]{1,20}\s{1,8}){0,2}(?:restore|stop|uninstall-startup|cleanup|config\s{1,8}set\s{1,8}(?:mode\s{1,8}(?:off|warn)|(?:browser|remote|crypto)watch\s{1,8}off))(?![a-z0-9-])/i;

/** Rule id recorded when pasted text would switch off or weaken this program. */
export const SELF_PROTECT_RULE = 'desktop.self-protect';

// 0.7.0: the same without going through the program. A pasted line can also
// write, empty or delete the guard's own files (settings, logs, helper under
// %APPDATA%\SafetyCatch\desktop) or end its process or its start-up entry.
// There is no honest reason for a web page to ask for either, so text that
// names the guard's folder next to a file-changing word, or names SafetyCatch
// next to a process- or start-up-ending word, counts as weakening it.
const GUARD_FOLDER = String.raw`safetycatch["']?[\\/]+["']?desktop(?![a-z0-9-])`;
const FILE_CHANGE = String.raw`(?<![a-z0-9_-])(?:set-content|add-content|out-file|clear-content|remove-item|new-item|copy-item|move-item|rename-item|set-item|sc|ac|ni|ri|rm|del|erase|rd|rmdir|copy|xcopy|robocopy|move|ren|icacls|attrib|takeown|writealltext|writealllines|writeallbytes|delete)(?![a-z0-9_-])|>`;
const PROCESS_END = String.raw`(?<![a-z0-9_-])(?:taskkill|stop-process|spps|pkill|killall|wmic|schtasks|unregister-scheduledtask|disable-scheduledtask|remove-itemproperty|rp|reg(?:\.exe)?\s{1,8}delete)(?![a-z0-9_-])`;
const NAMES_GUARD = String.raw`(?<![a-z0-9_-])safetycatch`;
const near = (a: string, b: string): RegExp => new RegExp(String.raw`(?:${a})[\s\S]{0,300}?(?:${b})|(?:${b})[\s\S]{0,300}?(?:${a})`, 'i');
const GUARD_FILES_RE = near(GUARD_FOLDER, FILE_CHANGE);
const GUARD_PROCESS_RE = near(NAMES_GUARD, PROCESS_END);

/** True when the text contains a command that would switch off or weaken the guard. */
export function weakensGuard(text: string): boolean {
  // 0.7.2 (round-5 GRD-F5): the check used to stop at 20,000 characters while the engine reads up to six 100,000-
  // character windows, so filler in front of the command hid it from this rule. Every pattern needs the word
  // "safetycatch", so only the text around each occurrence is tested, over the same span the engine analyses and
  // with the same shortening of blank padding. That keeps the work linear in the text length.
  const t = analysisWindows(text).join('\n');
  const lower = t.toLowerCase();
  let from = 0;
  for (let n = 0; n < 200; n++) {
    const at = lower.indexOf('safetycatch', from);
    if (at === -1) return false;
    const piece = t.slice(Math.max(0, at - 700), at + 700);
    if (SELF_TAMPER_RE.test(piece) || GUARD_FILES_RE.test(piece) || GUARD_PROCESS_RE.test(piece)) return true;
    from = at + 1;
  }
  // More than 200 mentions: test the whole analysed span once (bounded patterns, capped text).
  return SELF_TAMPER_RE.test(t) || GUARD_FILES_RE.test(t) || GUARD_PROCESS_RE.test(t);
}
