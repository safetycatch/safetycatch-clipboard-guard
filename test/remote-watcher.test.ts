// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The remote-control watcher (0.3.0).

import assert from 'node:assert/strict';
import path from 'node:path';
import { test } from 'node:test';

import { analyzeCommand } from 'safetycatch-engine';

import { weakens, type Config } from '../src/config.ts';
import { parseLogLine, formatLogLine } from '../src/core/alert-log.ts';
import { weakensGuard } from '../src/core/clipboard-policy.ts';
import { REMOTE_NOTIFY_GAP_MS, REMOTE_RULE, RemoteWatcher, STARTUP_GRACE_MS } from '../src/core/remote-watcher.ts';
import { REMOTE_PROCESS_NAMES, REMOTE_TOOLS, remoteToolOf } from '../src/core/remote-tools.ts';
import { WATCHED_PROCESS_NAMES } from '../src/core/browsers.ts';
import { REQUIRED_KEYS, t, UI_LOCALES } from '../src/i18n/index.ts';
import { GuardService } from '../src/service.ts';
import { Store } from '../src/store.ts';
import { config, FakeAdapter, FakeClock, flush, launch, proc, Recorder, tempDir } from './helpers.ts';

function setup(overrides: Partial<Config> = {}) {
  const clock = new FakeClock();
  const startedAt = clock.ms;
  const rec = new Recorder();
  const reports: unknown[] = [];
  const watcher = new RemoteWatcher({
    notify: rec.notify,
    log: rec.log,
    now: clock.now,
    startedAt: () => startedAt,
    config: () => config(overrides),
    locale: () => 'en',
    report: (a) => reports.push(a),
  });
  return { clock, rec, watcher, reports, startedAt };
}

/** A process that started `afterMs` after the guard. */
const started = (name: string, at: number, pid = 7000) => launch(proc(name, null, { pid, createdMs: at }));

test('the table: lower-case names, short ids, fits the helper (32 names, safe characters)', () => {
  const all = [...WATCHED_PROCESS_NAMES, ...REMOTE_PROCESS_NAMES];
  assert.ok(all.length <= 32, `${all.length} names`);
  assert.equal(new Set(all).size, all.length, 'no duplicates');
  for (const name of all) assert.match(name, /^[a-z0-9_.-]{1,48}$/);
  for (const tool of REMOTE_TOOLS) assert.match(tool.id, /^[a-z]{2,16}$/);
  assert.equal(remoteToolOf('C:\\Program Files\\AnyDesk\\AnyDesk.exe')?.id, 'anydesk');
  assert.equal(remoteToolOf('QuickAssist.exe')?.display, 'Quick Assist');
  assert.equal(remoteToolOf('ScreenConnect.WindowsClient.exe')?.id, 'screenconnect');
  assert.equal(remoteToolOf('chrome.exe'), undefined);
  assert.equal(remoteToolOf('anydesk-helper.exe'), undefined);
});

test('a remote-control program that starts while the guard runs: one notice, one log line, no command line', async () => {
  const { watcher, rec, reports, startedAt } = setup();
  const at = startedAt + STARTUP_GRACE_MS + 5_000;
  const alerts = await watcher.handle([launch(proc('AnyDesk.exe', 'AnyDesk.exe --secret-arg SECRET-77', { pid: 7001, createdMs: at, path: 'C:\\Users\\Sam\\Downloads\\SECRET-DIR\\AnyDesk.exe' }))]);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0]!.notified, true);
  assert.equal(rec.notifications.length, 1);
  assert.match(rec.notifications[0]!.title, /AnyDesk just started\. Who asked you to open it\?/);
  assert.match(rec.notifications[0]!.body, /see and control this computer/);
  assert.match(rec.notifications[0]!.long ?? '', /never asks you to install remote-control software/);
  assert.match(rec.notifications[0]!.long ?? '', /config set remoteWatch off/);
  assert.deepEqual(rec.logs[0], { t: new Date(startedAt).toISOString(), kind: 'remote', level: 'medium', rules: [REMOTE_RULE], action: 'reported', tool: 'anydesk', pid: 7001 });
  assert.equal(reports.length, 1);
  const written = rec.everythingWritten();
  for (const leaked of ['SECRET-77', 'SECRET-DIR', '--secret-arg', 'Downloads']) assert.ok(!written.includes(leaked), leaked);
});

test('programs already running at start, or starting with sign-in, are not reported', async () => {
  const { watcher, rec, startedAt } = setup();
  assert.deepEqual(await watcher.handle([started('TeamViewer.exe', startedAt - 3_600_000, 1), started('AnyDesk.exe', startedAt + STARTUP_GRACE_MS - 1, 2)]), []);
  assert.equal(rec.notifications.length + rec.logs.length, 0);
});

test('unknown start time: judged by when it was first seen', async () => {
  const { watcher, clock } = setup();
  assert.equal((await watcher.handle([launch(proc('rustdesk.exe', null, { pid: 3, createdMs: null }))])).length, 0);
  clock.advance(STARTUP_GRACE_MS);
  assert.equal((await watcher.handle([launch(proc('rustdesk.exe', null, { pid: 4, createdMs: null }))])).length, 1);
});

test('the same process is judged once; notices for one program are at most one per ten minutes', async () => {
  const { watcher, rec, clock, startedAt } = setup();
  const at = startedAt + STARTUP_GRACE_MS * 2;
  await watcher.handle([started('QuickAssist.exe', at, 10)]);
  await watcher.handle([started('QuickAssist.exe', at, 10)]);
  assert.equal(rec.logs.length, 1);
  clock.advance(60_000);
  await watcher.handle([started('QuickAssist.exe', at + 60_000, 11)]);
  assert.equal(rec.logs.length, 2, 'every start is logged');
  assert.equal(rec.notifications.length, 1, 'but not notified again so soon');
  await watcher.handle([started('AnyDesk.exe', at + 60_000, 12)]);
  assert.equal(rec.notifications.length, 2, 'another program gets its own notice');
  clock.advance(REMOTE_NOTIFY_GAP_MS);
  await watcher.handle([started('QuickAssist.exe', at + REMOTE_NOTIFY_GAP_MS + 60_000, 13)]);
  assert.equal(rec.notifications.length, 3);
});

test('remoteWatch off: nothing is reported; browsers are left to the browser watcher', async () => {
  const off = setup({ remoteWatch: false });
  assert.deepEqual(await off.watcher.handle([started('AnyDesk.exe', off.startedAt + STARTUP_GRACE_MS * 2)]), []);
  const on = setup();
  assert.deepEqual(await on.watcher.handle([started('chrome.exe', on.startedAt + STARTUP_GRACE_MS * 2)]), []);
});

test('log records of kind "remote" round-trip and keep only a clean tool id', () => {
  const line = formatLogLine({ t: '2026-12-10T10:00:00.000Z', kind: 'remote', level: 'medium', rules: [REMOTE_RULE], action: 'reported', tool: 'anydesk', pid: 9 });
  assert.deepEqual(parseLogLine(line), { t: '2026-12-10T10:00:00.000Z', kind: 'remote', level: 'medium', rules: [REMOTE_RULE], action: 'reported', tool: 'anydesk', pid: 9 });
  const forged = parseLogLine(JSON.stringify({ t: '2026-12-10T10:00:00.000Z', kind: 'remote', level: 'medium', rules: [], action: 'reported', tool: 'Any Desk <script>', pid: 9, parent: 'x' }));
  assert.equal(forged?.tool, undefined);
  assert.equal(forged?.parent, undefined);
});

test('turning the watch off is a weakening: typed confirmation, and a pasted command to do it is blocked', () => {
  assert.equal(weakens(config(), config({ remoteWatch: false })), true);
  assert.equal(weakens(config({ remoteWatch: false }), config()), false);
  assert.equal(weakensGuard('safetycatch-desktop config set remoteWatch off'), true);
  assert.equal(weakensGuard('safetycatch-desktop config set remoteWatch on'), false);
});

test('every language has the remote-control notice', () => {
  for (const key of ['remote.title', 'remote.body', 'remote.why', 'remote.long.do', 'svc.remote.alert'] as const) {
    assert.ok(REQUIRED_KEYS.includes(key), key);
    for (const locale of UI_LOCALES) {
      const text = t(locale, key, { tool: 'AnyDesk', pid: 1 });
      if (locale !== 'en') assert.notEqual(text, t('en', key, { tool: 'AnyDesk', pid: 1 }), `${locale} ${key}`);
      if (key === 'remote.title' || key === 'remote.body' || key === 'svc.remote.alert') assert.ok(text.includes('AnyDesk'), `${locale} ${key}`);
    }
  }
});

test('service: the helper watches remote-control names even with the browser watch off', async () => {
  const temp = tempDir();
  const clock = new FakeClock();
  const adapter = new FakeAdapter();
  const store = new Store(path.join(temp.dir, 'data'));
  store.ensure();
  store.writeConfig(config({ browserWatch: false }));
  const lines: string[] = [];
  const svc = new GuardService({ adapter, store, analyze: analyzeCommand, inspector: { inspect: () => Promise.reject(new Error('unused')) }, env: {}, now: clock.now, print: (l) => lines.push(l), every: () => () => undefined, language: 'en', pid: process.pid });
  try {
    await svc.start();
    const watch = adapter.watchCalls.at(-1)!;
    assert.equal(watch.browsers, true);
    assert.deepEqual(watch.browserProcessNames, [...REMOTE_PROCESS_NAMES]);
    clock.advance(STARTUP_GRACE_MS + 1_000);
    adapter.handlers!.onBrowserProcesses([started('AnyDesk.exe', clock.ms, 4242)]);
    await flush(40);
    assert.ok(lines.some((l) => l === 'Remote-control note: AnyDesk started (process 4242).'), lines.join('\n'));
    assert.equal(svc.remote.counters.alerts, 1);
    assert.equal(svc.watcher.counters.processes, 0, 'the browser watcher is off');
    await svc.stop();
  } finally {
    temp.remove();
  }
});
