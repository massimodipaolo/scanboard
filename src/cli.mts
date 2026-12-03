#!/usr/bin/env node
/**
 * The `scanboard` command.
 *
 *   scanboard [checks…] [--build] [--image <name>] [--report-only]   the checks, in parallel, and the report (run.mts)
 *   scanboard tool <gitleaks|semgrep|codeql> [options]               one scanner on its own, with all its options
 *   scanboard init [--skill]                                         set up the current project
 *   scanboard doctor                                                 check this machine and the project's setup
 *   scanboard sbom [--out <folder>]                                  a CycloneDX SBOM per project (sbom-run.mts)
 *
 * `--data-dir <folder>`, anywhere on the line of every command but init: the folder for all output in place of dataDir
 * (.scanboard), relative to where scanboard starts. Outside the project, scanboard changes nothing in it: nothing to
 * git-ignore, no config needed. Taken out of the arguments here and handed on as SCANBOARD_DATA_DIR, absolute, so
 * every command and the processes they start see it. init has its own --data-dir: the dataDir of the config it writes.
 */
import { spawnSync } from 'node:child_process';
import { readFileSync } from 'node:fs';
import { join, resolve } from 'node:path';
import { DATA_DIR_ENV, findRoot, scannerArgs, SCANNERS } from './config.mjs';

if (process.argv[2] !== 'init') {
  const args = process.argv;
  for (let i = 2; i < args.length; i++) {
    const m = /^--data-dir(?:=(.*))?$/.exec(args[i]);
    if (!m) continue;
    const value = m[1] ?? args[i + 1];
    if (!value || (m[1] === undefined && value.startsWith('-'))) {
      console.error('--data-dir needs a folder: --data-dir <folder>');
      process.exit(2);
    }
    process.env[DATA_DIR_ENV] = resolve(value); // from where scanboard started, before any chdir
    args.splice(i, m[1] === undefined ? 2 : 1);
    i--;
  }
}

const [command, ...rest] = process.argv.slice(2);

if (command === '--version' || command === '-v') {
  const pkg = JSON.parse(readFileSync(join(import.meta.dirname, '..', 'package.json'), 'utf8')) as { version: string };
  console.log(pkg.version);
} else if (command === 'tool') {
  const [name, ...args] = rest;
  if (!SCANNERS.includes(name as (typeof SCANNERS)[number])) {
    console.error(`Usage: scanboard tool <${SCANNERS.join('|')}> [options]   (--help after the name for its options)`);
    process.exit(2);
  }
  // its own process: the scanners parse their own options and call process.exit
  const r = spawnSync(process.execPath, [...scannerArgs(name), ...args], { cwd: findRoot(), stdio: 'inherit' });
  process.exit(r.status ?? 1);
} else if (command === 'init') {
  await import('./init.mjs');
} else if (command === 'doctor') {
  await import('./doctor.mjs');
} else if (command === 'sbom') {
  process.chdir(findRoot());
  await import('./sbom-run.mjs');
} else {
  // the checks and the report: run.mts reads its options from process.argv itself
  process.chdir(findRoot());
  await import('./run.mjs');
}
