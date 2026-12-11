// Copyright 2026 The SafetyCatch Authors
// SPDX-License-Identifier: Apache-2.0
//
// Remote-control programs. Phone scams ("your bank", "Microsoft support",
// "refund department") almost always end with: "install this so I can help
// you". Once the program runs, the caller sees and controls the computer.
//
// The process names come from LOLRMM (https://lolrmm.io, github.com/magicsword-io/LOLRMM,
// Apache-2.0), read on 2026-12-10 and 2026-12-11. The watcher ignores programs
// already running at sign-in, so an IT department's own tools do not raise an
// alert every day. 0.4.1 (2026-12-11): the agents of RMM tools that support
// scammers now install on the victim's computer (Atera, FleetDeck, GoTo
// Resolve, ITarian, Splashtop; Proofpoint, Huntress and Zscaler reports,
// 2025-2026) are listed too: they are reported only when they start during a
// session, which is what a fresh install looks like.
//
// Everything here is pure.

export interface RemoteTool {
  /** Short id used in logs. Lower-case letters only. */
  id: string;
  /** Name shown to people. Comes from this table, never from the process. */
  display: string;
  /** Process names without extension, lower case. */
  processNames: readonly string[];
}

export const REMOTE_TOOLS: readonly RemoteTool[] = [
  { id: 'anydesk', display: 'AnyDesk', processNames: ['anydesk'] },
  { id: 'teamviewer', display: 'TeamViewer', processNames: ['teamviewer', 'teamviewerqs', 'teamviewer_desktop'] },
  { id: 'quickassist', display: 'Quick Assist', processNames: ['quickassist'] },
  { id: 'screenconnect', display: 'ScreenConnect', processNames: ['screenconnect.windowsclient', 'screenconnect.clientservice'] },
  { id: 'rustdesk', display: 'RustDesk', processNames: ['rustdesk'] },
  { id: 'ultraviewer', display: 'UltraViewer', processNames: ['ultraviewer_desktop'] },
  { id: 'supremo', display: 'Supremo', processNames: ['supremo'] },
  { id: 'aeroadmin', display: 'AeroAdmin', processNames: ['aeroadmin'] },
  { id: 'netsupport', display: 'NetSupport', processNames: ['client32'] },
  { id: 'logmeinrescue', display: 'LogMeIn Rescue', processNames: ['lmi_rescue', 'support-logmeinrescue'] },
  { id: 'zohoassist', display: 'Zoho Assist', processNames: ['za_connect'] },
  { id: 'chromeremote', display: 'Chrome Remote Desktop', processNames: ['remoting_host'] },
  { id: 'simplehelp', display: 'SimpleHelp', processNames: ['simplehelpcustomer'] },
  { id: 'remoteutilities', display: 'Remote Utilities', processNames: ['rutserv'] },
  { id: 'anyviewer', display: 'AnyViewer', processNames: ['anyviewer'] },
  { id: 'hoptodesk', display: 'HopToDesk', processNames: ['hoptodesk'] },
  // one name each: the Windows helper watches at most 32 names in all (browsers included)
  { id: 'atera', display: 'Atera', processNames: ['ateraagent'] },
  { id: 'fleetdeck', display: 'FleetDeck', processNames: ['fleetdeck_agent'] },
  { id: 'gotoresolve', display: 'GoTo Resolve', processNames: ['gotoresolveremotecontrol'] },
  { id: 'itarian', display: 'ITarian', processNames: ['itsmagent'] },
  { id: 'splashtop', display: 'Splashtop', processNames: ['strwinclt'] },
];

/** Process names of all remote-control programs. */
export const REMOTE_PROCESS_NAMES: readonly string[] = REMOTE_TOOLS.flatMap((tool) => tool.processNames);

export function remoteToolOf(processName: string): RemoteTool | undefined {
  const base = processName.replace(/^.*[\\/]/, '').toLowerCase().replace(/\.exe$/, '');
  return REMOTE_TOOLS.find((tool) => tool.processNames.includes(base));
}
