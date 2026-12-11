// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// 0.4.1 (code audit, 2026-12-11): curly quotes and Braille-blank padding in the quick pre-check, and the agents of
// RMM tools that support scammers now install. Commands are harmless (dates, echo) in the shape of the trick.

import assert from 'node:assert/strict';
import { describe, test } from 'node:test';

import { looksLikeCommand, plainView } from '../src/core/prefilter.ts';
import { remoteToolOf } from '../src/core/remote-tools.ts';

describe('pre-check', () => {
  test('curly quotes fold so a split word is joined again', () => {
    assert.equal(plainView('\u2018Get-\u2019+\u2018Date\u2019'), "'Get-Date'");
    assert.equal(plainView('\u201chello\u201d'), '"hello"');
  });

  test('Braille blanks used as padding count as padding', () => {
    const text = `echo hi${'\u2800'.repeat(60)}# I am not a robot`;
    assert.equal(looksLikeCommand(text).pass, true);
  });

  test('a short note with one Braille blank is not padding', () => {
    assert.equal(looksLikeCommand('see you\u2800soon').pass, false);
  });
});

describe('remote-control tools', () => {
  test('newly listed agents are recognised by process name', () => {
    for (const [name, id] of [
      ['AteraAgent.exe', 'atera'],
      ['C:\\Program Files (x86)\\FleetDeck Agent\\1.0\\fleetdeck_agent.exe', 'fleetdeck'],
      ['GoToResolveRemoteControl.exe', 'gotoresolve'],
      ['ITSMAgent.exe', 'itarian'],
      ['strwinclt.exe', 'splashtop'],
      ['ScreenConnect.ClientService.exe', 'screenconnect'],
    ] as const) {
      assert.equal(remoteToolOf(name)?.id, id, name);
    }
  });

  test('ordinary programs are not', () => {
    for (const name of ['explorer.exe', 'agent.exe', 'teams.exe', 'code.exe']) assert.equal(remoteToolOf(name), undefined, name);
  });
});
