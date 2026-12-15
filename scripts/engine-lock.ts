// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// engine.lock.json names the detection engine this version was tested with:
// its version and its git commit. The tool uses the engine as
// "link:../safetycatch-engine", so the lockfile pins nothing; without this,
// a release would bundle whatever the engine's main branch held on the day
// it was built. The release workflow checks out exactly this commit, and
// scripts/pack.ts refuses to pack with any other engine and writes the
// pinned values into the package (dist/BUILDINFO.json), which the signed
// build provenance then covers.

import { readFileSync } from 'node:fs';
import path from 'node:path';

export interface EngineLock {
  version: string;
  commit: string;
}

const VERSION_RE = /^\d+\.\d+\.\d+$/;
const COMMIT_RE = /^[0-9a-f]{40}$/;

/** Reads and checks engine.lock.json; throws when it is missing or malformed. */
export function readEngineLock(root: string): EngineLock {
  const raw = JSON.parse(readFileSync(path.join(root, 'engine.lock.json'), 'utf8')) as Record<string, unknown>;
  const version = raw['version'];
  const commit = raw['commit'];
  if (typeof version !== 'string' || !VERSION_RE.test(version)) throw new Error('engine.lock.json: "version" must look like 0.1.33');
  if (typeof commit !== 'string' || !COMMIT_RE.test(commit)) throw new Error('engine.lock.json: "commit" must be a full 40-character git commit');
  return { version, commit };
}

/**
 * Compares the engine that is actually there with the lock. `commit` is null
 * when the engine folder is not a git checkout; then only the version is
 * compared. Returns a list of problems (empty when it matches).
 */
export function engineMismatch(lock: EngineLock, found: { version: string; commit: string | null }): string[] {
  const problems: string[] = [];
  if (found.version !== lock.version) problems.push(`engine version is ${found.version}, engine.lock.json says ${lock.version}`);
  if (found.commit !== null && found.commit !== lock.commit) problems.push(`engine commit is ${found.commit}, engine.lock.json says ${lock.commit}`);
  return problems;
}
