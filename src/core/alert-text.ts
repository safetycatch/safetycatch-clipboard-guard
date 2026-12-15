// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Builds the words of an alert.
//
// Privacy rule: Windows keeps notifications in its notification centre (on
// disk) and may show them on the lock screen. So alert text is made only from
// fixed catalog sentences. Nothing taken from the clipboard is ever put into
// it: not the text, not an excerpt, not a host name from inside it. A rule
// title is used only when it is a fixed sentence without placeholders.

import { listRules, translate } from 'safetycatch-engine';

import { isRtl, t } from '../i18n/index.ts';
import type { NotifyRequest, NotifySetting, NotifyStyle } from '../platform/adapter.ts';
import { cleanName } from './alert-log.ts';
import { SELF_PROTECT_RULE } from './clipboard-policy.ts';

export type ClipboardOutcome = 'neutralized' | 'warned' | 'failed';

/**
 * The style for one alert. A person who chose a style gets it everywhere. With
 * `auto`, an alert that is the only protection (nothing was removed, so the
 * danger is still one paste away) also opens the window that stays on top:
 * warnings that look like every other notification are dismissed by habit
 * (Vance et al., "The Fog of Warnings", 2025). When the danger was already
 * removed, a notification is enough.
 */
export function resolveStyle(setting: NotifySetting, onlyProtection: boolean): NotifyStyle {
  if (setting !== 'auto') return setting;
  return onlyProtection ? 'both' : 'toast';
}

/**
 * The engine's title for a rule, in the given language, when that title is a
 * fixed sentence. Titles with placeholders are filled from the analysed text
 * and are therefore not used in alerts.
 */
export function staticRuleTitle(ruleId: string, locale: string): string | null {
  if (!staticTitleIds().has(ruleId)) return null;
  const template = translate(`${ruleId}.title`, locale);
  if (typeof template !== 'string' || template.length === 0 || template.length > 160) return null;
  if (template.includes('{') || template.includes('}')) return null;
  return template;
}

let staticIds: Set<string> | null = null;

/** Ids of the engine rules whose title has no placeholder (checked on the rule definitions themselves). */
function staticTitleIds(): Set<string> {
  staticIds ??= new Set(
    listRules()
      .filter((rule) => !/[{}]/.test(rule.title))
      .map((rule) => rule.id),
  );
  return staticIds;
}

export interface ClipboardAlertInput {
  locale: string;
  outcome: ClipboardOutcome;
  ruleIds: readonly string[];
  restoreMinutes: number;
  style: NotifyStyle;
}

export function clipboardAlert(input: ClipboardAlertInput): NotifyRequest {
  const { locale, outcome, ruleIds } = input;
  const body = t(locale, outcome === 'neutralized' ? 'clip.body.neutralized' : outcome === 'warned' ? 'clip.body.warned' : 'clip.body.failed');
  let why: string;
  if (ruleIds.includes(SELF_PROTECT_RULE)) {
    why = t(locale, 'clip.why.self');
  } else {
    let reason: string | null = null;
    for (const id of ruleIds) {
      reason = staticRuleTitle(id, locale);
      if (reason) break;
    }
    why = reason ? t(locale, 'clip.why', { reason }) : t(locale, 'clip.why.generic');
  }
  const long = [body, '', why, '', t(locale, 'clip.long.happened'), t(locale, 'clip.long.risk'), t(locale, 'clip.long.do'), t(locale, 'clip.long.ran')];
  if (outcome === 'neutralized') long.push('', t(locale, 'clip.long.restore', { minutes: input.restoreMinutes }));
  return {
    tag: 'clipboard',
    style: input.style,
    title: t(locale, 'clip.title'),
    body,
    more: why,
    long: long.join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}

export interface CoinAlertInput {
  locale: string;
  kind: 'swap' | 'swap-token' | 'lookalike' | 'phrase' | 'key';
  outcome: ClipboardOutcome;
  /** When a recovery phrase or private key is taken off the clipboard. */
  clearSeconds: number;
  style: NotifyStyle;
}

/** Alert for a swapped or look-alike wallet address, a recovery phrase or a private key. Fixed sentences only: never the address, the words or the key. */
export function coinAlert(input: CoinAlertInput): NotifyRequest {
  const { locale, kind, outcome } = input;
  let title: string;
  let body: string;
  let why: string;
  let steps: string[];
  if (kind === 'swap') {
    title = t(locale, 'coin.swap.title');
    body = t(locale, outcome === 'neutralized' ? 'coin.swap.body.neutralized' : outcome === 'warned' ? 'coin.swap.body.warned' : 'coin.swap.body.failed');
    why = t(locale, 'coin.swap.why');
    steps = [t(locale, 'coin.swap.long.do'), t(locale, 'coin.swap.long.ok')];
  } else if (kind === 'swap-token') {
    title = t(locale, 'coin.swap.title');
    body = t(locale, outcome === 'neutralized' ? 'coin.swaptoken.body.neutralized' : outcome === 'warned' ? 'coin.swaptoken.body.warned' : 'coin.swaptoken.body.failed');
    why = t(locale, 'coin.swap.why');
    steps = [t(locale, 'coin.swap.long.do'), t(locale, 'coin.swaptoken.long.ok')];
  } else if (kind === 'lookalike') {
    title = t(locale, 'coin.lookalike.title');
    body = t(locale, 'coin.lookalike.body');
    why = t(locale, 'coin.lookalike.why');
    steps = [t(locale, 'coin.lookalike.long.do')];
  } else if (kind === 'key') {
    title = t(locale, 'coin.key.title');
    body = outcome === 'neutralized' ? t(locale, 'coin.key.body.neutralized', { seconds: input.clearSeconds }) : t(locale, 'coin.key.body.warned');
    why = t(locale, 'coin.phrase.why');
    steps = [t(locale, 'coin.key.long.do')];
  } else {
    title = t(locale, 'coin.phrase.title');
    body = outcome === 'neutralized' ? t(locale, 'coin.phrase.body.neutralized', { seconds: input.clearSeconds }) : t(locale, 'coin.phrase.body.warned');
    why = t(locale, 'coin.phrase.why');
    steps = [t(locale, 'coin.phrase.long.do')];
  }
  return {
    tag: 'crypto',
    style: input.style,
    title,
    body,
    more: why,
    long: [body, '', why, '', ...steps, '', t(locale, 'coin.long.off')].join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}

/** Protection was switched down: fixed sentences only. */
export function settingsLoweredAlert(input: { locale: string; style: NotifyStyle }): NotifyRequest {
  const { locale } = input;
  const body = t(locale, 'settings.lowered.body');
  const why = t(locale, 'settings.lowered.why');
  return {
    tag: 'settings',
    style: input.style,
    title: t(locale, 'settings.lowered.title'),
    body,
    more: why,
    long: [body, '', why, '', t(locale, 'settings.lowered.long.do'), t(locale, 'settings.lowered.long.ok')].join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}

export interface BrowserAlertInput {
  locale: string;
  /** Display name from our own browser table, never from the process. */
  browserName: string;
  profile: 'real' | 'copy' | 'other';
  /** File name of the program that started the browser, or null when it is gone. Shown in the window only. */
  parentName: string | null;
  style: NotifyStyle;
}

export interface RemoteAlertInput {
  locale: string;
  /** Display name from our own table, never from the process. */
  toolName: string;
  style: NotifyStyle;
}

export function remoteAlert(input: RemoteAlertInput): NotifyRequest {
  const { locale, toolName } = input;
  const body = t(locale, 'remote.body', { tool: toolName });
  const why = t(locale, 'remote.why');
  const long = [body, '', why, '', t(locale, 'remote.long.happened', { tool: toolName }), t(locale, 'remote.long.do'), t(locale, 'remote.long.paid'), '', t(locale, 'remote.long.ok'), t(locale, 'remote.long.off')];
  return {
    tag: 'remote',
    style: input.style,
    title: t(locale, 'remote.title', { tool: toolName }),
    body,
    more: why,
    long: long.join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}

export function browserAlert(input: BrowserAlertInput): NotifyRequest {
  const { locale, browserName } = input;
  const body = t(locale, 'browser.body', { browser: browserName });
  const why = t(locale, input.profile === 'real' ? 'browser.why.real' : input.profile === 'copy' ? 'browser.why.copy' : 'browser.why.other');
  const parent = input.parentName ? t(locale, 'browser.long.parent', { parent: cleanName(input.parentName) }) : t(locale, 'browser.long.parent.unknown');
  const long = [
    body,
    '',
    why,
    '',
    t(locale, 'browser.long.happened', { browser: browserName }),
    parent,
    t(locale, 'browser.long.do'),
    '',
    t(locale, 'browser.long.dev'),
    t(locale, 'browser.long.limit'),
  ];
  return {
    // One tag for all browser alerts: a newer alert replaces the older one
    // instead of stacking windows.
    tag: 'browser',
    style: input.style,
    title: t(locale, 'browser.title', { browser: browserName }),
    body,
    more: why,
    long: long.join('\n'),
    closeLabel: t(locale, 'alert.close'),
    rightToLeft: isRtl(locale),
  };
}
