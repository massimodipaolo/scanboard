/**
 * Finding the CodeQL CLI, and the one install mistake that makes it very slow. Shared by the scanner (codeql.mts) and
 * `scanboard doctor`; no side effects beyond looking at the disk and the PATH.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readdirSync, realpathSync } from 'node:fs';
import { dirname, join, resolve } from 'node:path';

export const CODEQL_NOT_FOUND =
  'CodeQL CLI not found: install it in a folder of its own, e.g. %LOCALAPPDATA%\\codeql-home\\codeql on Windows or ' +
  '~/.local/share/codeql-home/codeql, with the scripts in https://github.com/websolutespa/scanboard/blob/main/docs/install-codeql.md, ' +
  'or set CODEQL to the executable.';

/** $CODEQL, then the PATH, then the usual install folders. Undefined when there's none. */
export function locateCodeql(): string | undefined {
  if (process.env.CODEQL) return process.env.CODEQL;
  if (process.platform === 'win32') {
    // the PATH also holds an extension-less `codeql` shell script, which can't be spawned: ask for the .exe
    const where = spawnSync('where.exe', ['codeql.exe'], { encoding: 'utf8' });
    const exe = where.status === 0 ? where.stdout.split(/\r?\n/)[0].trim() : '';
    if (exe) return exe;
    for (const dir of [['codeql-home', 'codeql'], ['codeql']]) {
      const win = process.env.LOCALAPPDATA && join(process.env.LOCALAPPDATA, ...dir, 'codeql.exe');
      if (win && existsSync(win)) return win;
    }
    return undefined;
  }
  const which = spawnSync('which', ['codeql'], { encoding: 'utf8' });
  const onPath = which.status === 0 ? which.stdout.trim() : '';
  if (onPath) {
    try {
      return realpathSync(onPath); // often a symlink: the install folder is where it points
    } catch {
      return onPath;
    }
  }
  // where docs/install-codeql.md's script installs it, then the folder the README used to suggest
  for (const dir of [['.local', 'share', 'codeql-home'], ['codeql-home']]) {
    const home = process.env.HOME && join(process.env.HOME, ...dir, 'codeql', 'codeql');
    if (home && existsSync(home)) return home;
  }
  return undefined;
}

/**
 * CodeQL looks for query packs in every folder next to its own, recursively, on each command that resolves packs.
 * Installed in a crowded folder (e.g. %LOCALAPPDATA%\codeql, next to Temp, caches and the pnpm store), that walk took
 * minutes per command: a 1-minute scan became 28. Its own folder should be alone in its parent.
 */
export function crowdedInstall(cli: string): { dist: string; parent: string; others: number } | undefined {
  if (!/[\\/]/.test(cli)) return undefined; // a bare name: its folder is unknown
  const dist = dirname(resolve(cli));
  const parent = dirname(dist);
  try {
    const others = readdirSync(parent).filter((n) => join(parent, n) !== dist).length;
    return others > 3 ? { dist, parent, others } : undefined;
  } catch {
    return undefined;
  }
}

export const crowdedAdvice = (c: { dist: string; parent: string; others: number }) =>
  `${c.parent} holds ${c.others} other entries, and CodeQL searches all of them for packs on every command: ` +
  `move ${c.dist} into a folder of its own (e.g. ${join(c.parent, 'codeql-home', 'codeql')}) and update the PATH, to save many minutes`;
