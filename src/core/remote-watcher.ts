// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// The remote-control watcher. When a remote-control program starts while the
// guard runs, the person gets one calm notice: who asked you to open this?
// It does not block or close anything: these programs have honest uses, and
// only the person knows whether they asked for help themselves.
//
// Programs that were already running when the guard started (or that start
// in the first minute after it, together with everything else at sign-in)
// are not reported, so a computer that is always reachable by its owner's IT
// department does not get an alert at every sign-in.
//
// Privacy: the log gets the tool id from our own table and the process id.
// No command line, path or window title is kept.

import type { BrowserProcessEvent, NotifyRequest, NotifyResult } from '../platform/adapter.ts';
import type { Config } from '../config.ts';
import type { AlertRecord } from './alert-log.ts';
import { remoteAlert, resolveStyle } from './alert-text.ts';
import { remoteToolOf, type RemoteTool } from './remote-tools.ts';

export const REMOTE_RULE = 'desktop.remote-tool';

/** Processes that start this soon after the guard are part of sign-in, not of a phone call. */
export const STARTUP_GRACE_MS = 60_000;
/** At most one notice per program in this time. */
export const REMOTE_NOTIFY_GAP_MS = 10 * 60_000;
const MAX_TRACKED = 5_000;

export interface RemoteAlert {
  tool: RemoteTool;
  pid: number;
  notified: boolean;
}

export interface RemoteWatcherDeps {
  notify(request: NotifyRequest): Promise<NotifyResult>;
  log(record: AlertRecord): void;
  now(): number;
  /** When the guard started (milliseconds). */
  startedAt(): number;
  config(): Config;
  locale(): string;
  report?(alert: RemoteAlert): void;
}

export interface RemoteWatcherCounters {
  /** Remote-control program starts that were reported. */
  starts: number;
  /** Notices shown. */
  alerts: number;
}

export class RemoteWatcher {
  readonly counters: RemoteWatcherCounters = { starts: 0, alerts: 0 };
  lastAlertAt: number | null = null;
  #deps: RemoteWatcherDeps;
  #seen = new Set<string>();
  #lastNotify = new Map<string, number>();
  #queue: Promise<unknown> = Promise.resolve();

  constructor(deps: RemoteWatcherDeps) {
    this.#deps = deps;
  }

  /** Handle a batch of newly seen processes; anything that is not a remote-control program is ignored. Never throws. */
  handle(events: readonly BrowserProcessEvent[]): Promise<RemoteAlert[]> {
    const run = this.#queue.then(() => this.#process(events)).catch(() => [] as RemoteAlert[]);
    this.#queue = run;
    return run;
  }

  async #process(events: readonly BrowserProcessEvent[]): Promise<RemoteAlert[]> {
    const alerts: RemoteAlert[] = [];
    if (!this.#deps.config().remoteWatch) return alerts;
    for (const { process } of events) {
      const tool = remoteToolOf(process.name);
      if (!tool) continue;
      const key = `${process.pid}:${process.createdMs ?? 0}`;
      if (this.#seen.has(key)) continue;
      if (this.#seen.size >= MAX_TRACKED) this.#seen.clear();
      this.#seen.add(key);
      const now = this.#deps.now();
      // Unknown start time: judge by when we first saw it.
      const started = process.createdMs ?? now;
      if (started < this.#deps.startedAt() + STARTUP_GRACE_MS) continue;
      alerts.push(await this.#alert(tool, process.pid, now));
    }
    return alerts;
  }

  async #alert(tool: RemoteTool, pid: number, now: number): Promise<RemoteAlert> {
    this.counters.starts++;
    try {
      this.#deps.log({ t: new Date(now).toISOString(), kind: 'remote', level: 'medium', rules: [REMOTE_RULE], action: 'reported', tool: tool.id, pid });
    } catch {
      // A full disk must not stop the watcher.
    }
    let notified = false;
    const last = this.#lastNotify.get(tool.id);
    if (last === undefined || now - last >= REMOTE_NOTIFY_GAP_MS) {
      this.#lastNotify.set(tool.id, now);
      this.counters.alerts++;
      this.lastAlertAt = now;
      try {
        const result = await this.#deps.notify(remoteAlert({ locale: this.#deps.locale(), toolName: tool.display, style: resolveStyle(this.#deps.config().notify, false) }));
        notified = result.delivered;
      } catch {
        notified = false;
      }
    }
    const alert: RemoteAlert = { tool, pid, notified };
    this.#deps.report?.(alert);
    return alert;
  }
}
