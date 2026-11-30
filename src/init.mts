/**
 * `scanboard init [--skill] [--plugin]`: sets up the project in the current folder. Only ever adds: an existing file
 * is extended or left alone, never overwritten (except the skill copy, which scanboard owns).
 *
 *   scanboard.config.json        settings, with the data folder (git-ignored: added to .gitignore)
 *   scanboard.suppressions.json  accepted findings, with their reasons
 *   package.json                 "security": "scanboard"
 *   .env.example                 the optional SEMGREP_APP_TOKEN
 *   .vscode/launch.json          Run and Debug entries: created if missing, else printed to paste (it holds comments)
 *   --skill                      copies the scanboard-fix skill to .claude/skills/
 *   --plugin                     declares the scanboard plugin in .claude/settings.json instead (updates with it)
 */
import { spawnSync } from 'node:child_process';
import { copyFileSync, existsSync, mkdirSync, readFileSync, writeFileSync } from 'node:fs';
import { dirname, join } from 'node:path';
import { parseArgs } from 'node:util';
import { CONFIG_FILE, DEFAULTS, findRoot, loadProject, SUPPRESSIONS_FILE } from './config.mjs';

const USAGE = `Usage: scanboard init [--skill | --plugin] [--data-dir <folder>]

  --skill              copy the scanboard-fix skill (Claude Code) to .claude/skills/scanboard-fix/
  --plugin             declare the scanboard plugin in .claude/settings.json instead: the skill then updates with it
  --data-dir <folder>  where scanners write (default ${DEFAULTS.dataDir}; git-ignored)
  -h, --help`;

let opts: { skill?: boolean; plugin?: boolean; 'data-dir'?: string; help?: boolean };
try {
  opts = parseArgs({
    args: process.argv.slice(3),
    options: {
      skill: { type: 'boolean' },
      plugin: { type: 'boolean' },
      'data-dir': { type: 'string' },
      help: { type: 'boolean', short: 'h' },
    },
  }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (opts.help) {
  console.log(USAGE);
  process.exit(0);
}
if (opts.skill && opts.plugin) {
  console.error('--skill and --plugin are two ways to get the same skill: choose one.');
  process.exit(2);
}

const root = findRoot();
const done: string[] = [];
const todo: string[] = [];
const read = (f: string) => (existsSync(join(root, f)) ? readFileSync(join(root, f), 'utf8') : undefined);
/** A JSON file's own indentation, so an edit doesn't reformat it. */
const indentOf = (text: string) => /^\{\r?\n([ \t]+)"/.exec(text)?.[1] ?? '  ';
const eol = (text: string) => (text.includes('\r\n') ? '\r\n' : '\n');

// ---------- scanboard.config.json
if (!read(CONFIG_FILE)) {
  const dataDir = opts['data-dir'] ?? DEFAULTS.dataDir;
  // no Dockerfile: no image for Scout to scan, so it starts out of "checks" (added back once the project has one)
  const noImage = !existsSync(join(root, 'Dockerfile'));
  const config = {
    $schema: './node_modules/@massimo.dipaolo/scanboard/config.schema.json',
    dataDir,
    ...(noImage ? { checks: DEFAULTS.checks.filter((c) => c !== 'scout') } : {}),
  };
  writeFileSync(join(root, CONFIG_FILE), `${JSON.stringify(config, null, 2)}\n`);
  done.push(
    `${CONFIG_FILE}: created (dataDir ${dataDir}${noImage ? '; no Dockerfile, so scout is left out of "checks": add it when there is one' : ''}; every other setting has a default, see the README)`,
  );
}
let project;
try {
  project = loadProject(root);
} catch (e) {
  console.error((e as Error).message);
  process.exit(2);
}
const { dataDir } = project.config;

// ---------- .gitignore: the data folder holds databases, reports and copies of matched code
const ignored = spawnSync('git', ['check-ignore', '-q', `${dataDir}/probe`], { cwd: root }).status === 0;
if (!ignored) {
  const gi = read('.gitignore') ?? '';
  const nl = eol(gi || '\n');
  writeFileSync(
    join(root, '.gitignore'),
    `${gi}${gi && !gi.endsWith('\n') ? nl : ''}${nl}# scanboard: scanner output (databases, reports)${nl}/${dataDir}/${nl}`,
  );
  done.push(`.gitignore: /${dataDir}/ added`);
}

// ---------- scanboard.suppressions.json
if (!read(SUPPRESSIONS_FILE)) {
  writeFileSync(
    join(root, SUPPRESSIONS_FILE),
    `${JSON.stringify({ $schema: './node_modules/@massimo.dipaolo/scanboard/suppressions.schema.json', suppressions: [] }, null, 2)}\n`,
  );
  done.push(`${SUPPRESSIONS_FILE}: created (an accepted finding goes here, with its reason)`);
}

// ---------- package.json script
const pkgText = read('package.json');
if (pkgText) {
  const pkg = JSON.parse(pkgText) as { scripts?: Record<string, string> };
  if (!pkg.scripts?.security) {
    pkg.scripts = { ...pkg.scripts, security: 'scanboard' };
    writeFileSync(
      join(root, 'package.json'),
      `${JSON.stringify(pkg, null, indentOf(pkgText))}${eol(pkgText)}`.replace(/\n/g, eol(pkgText)),
    );
    done.push('package.json: "security": "scanboard" (pnpm security, pnpm security codeql, …)');
  } else if (!pkg.scripts.security.includes('scanboard'))
    todo.push(`package.json already has a "security" script (${pkg.scripts.security}): point it to scanboard if you want`);
}

// ---------- .env.example
const envExample = read('.env.example');
if (envExample !== undefined && !envExample.includes('SEMGREP_APP_TOKEN')) {
  const nl = eol(envExample || '\n');
  writeFileSync(
    join(root, '.env.example'),
    `${envExample}${envExample && !envExample.endsWith('\n') ? nl : ''}${nl}# optional: Semgrep token for scanboard (semgrep.dev > Settings > Tokens): also runs the rules your account can${nl}# use. Read from .env.local or .env; never needed in an image.${nl}# SEMGREP_APP_TOKEN=${nl}`,
  );
  done.push('.env.example: optional SEMGREP_APP_TOKEN documented');
}

// ---------- VS Code Run and Debug entries
const entry = (name: string, command: string, order: number, comment: string) =>
  [
    `    {`,
    `      // ${comment}`,
    `      "name": "${name}",`,
    `      "type": "node-terminal",`,
    `      "request": "launch",`,
    `      "command": "${command}",`,
    `      "cwd": "\${workspaceFolder}",`,
    `      "presentation": { "group": "security", "order": ${order} }`,
    `    }`,
  ].join('\n');
const entries = [
  entry(
    'security:all',
    'pnpm security --build',
    1,
    'every check in parallel, after rebuilding the image: one report of every open finding',
  ),
  entry('security:audit', 'pnpm security audit', 2, 'known vulnerabilities in the dependencies (pnpm-lock.yaml)'),
  entry('security:scout', 'pnpm security scout', 3, 'Docker Scout: CVEs in the image as built (security:all rebuilds it)'),
  entry('security:secrets', 'pnpm security secrets', 4, 'gitleaks: git history, working tree and image, including own .env values'),
  entry('security:semgrep', 'pnpm security semgrep', 5, 'Semgrep registry rulesets on the sources, in Docker'),
  entry('security:codeql', 'pnpm security codeql', 6, 'CodeQL security-extended queries on the sources'),
].join(',\n');
const launch = read('.vscode/launch.json');
if (launch === undefined) {
  mkdirSync(join(root, '.vscode'), { recursive: true });
  writeFileSync(
    join(root, '.vscode/launch.json'),
    `{\n  // scanboard: every entry updates the one report (${dataDir}/security/report.md)\n  "version": "0.2.0",\n  "configurations": [\n${entries}\n  ]\n}\n`,
  );
  done.push('.vscode/launch.json: created with the security entries');
} else if (!launch.includes('pnpm security')) {
  todo.push(`.vscode/launch.json exists (and may hold comments): add these to "configurations" yourself:\n\n${entries}\n`);
}

// ---------- the skill
const pluginSkill = join(import.meta.dirname, '..', 'plugins', 'scanboard', 'skills', 'scanboard-fix', 'SKILL.md');
if (opts.skill) {
  const target = join(root, '.claude', 'skills', 'scanboard-fix', 'SKILL.md');
  mkdirSync(dirname(target), { recursive: true });
  copyFileSync(pluginSkill, target);
  done.push('.claude/skills/scanboard-fix/SKILL.md: the skill, copied (re-run init --skill after updating scanboard)');
} else if (opts.plugin) {
  const settingsPath = join(root, '.claude', 'settings.json');
  const text = read('.claude/settings.json');
  let settings: Record<string, unknown> = {};
  try {
    settings = text ? (JSON.parse(text) as Record<string, unknown>) : {};
  } catch {
    console.error('.claude/settings.json is not plain JSON: add the plugin by hand (see the README).');
    process.exit(2);
  }
  const markets = { ...(settings.extraKnownMarketplaces as object | undefined) } as Record<string, unknown>;
  const enabled = { ...(settings.enabledPlugins as object | undefined) } as Record<string, unknown>;
  if (!markets.scanboard || enabled['scanboard@scanboard'] !== true) {
    markets.scanboard ??= { source: { source: 'github', repo: 'massimodipaolo/scanboard' } };
    enabled['scanboard@scanboard'] = true;
    mkdirSync(dirname(settingsPath), { recursive: true });
    writeFileSync(settingsPath, `${JSON.stringify({ ...settings, extraKnownMarketplaces: markets, enabledPlugins: enabled }, null, 2)}\n`);
    done.push('.claude/settings.json: the scanboard plugin declared');
  }
  todo.push('Install the plugin once on each machine, if not yet: claude plugin install scanboard@scanboard --scope project');
} else todo.push('The scanboard-fix skill (Claude Code): scanboard init --plugin (updates with scanboard) or --skill (a copy)');

console.log(done.length ? `Done:\n${done.map((d) => `  ✔ ${d}`).join('\n')}` : 'Nothing to add: the project is set up.');
if (todo.length) console.log(`\nTo do:\n${todo.map((t) => `  • ${t}`).join('\n')}`);
console.log('\nNext: scanboard doctor (checks the tools on this machine), then pnpm security.');
