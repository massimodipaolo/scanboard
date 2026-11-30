/**
 * `scanboard doctor`: what each check needs, on this machine and in this project, with what to do about anything
 * missing. Changes nothing. Exit code: 0 everything ready · 1 something missing (the checks that need it are skipped).
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { crowdedAdvice, crowdedInstall, locateCodeql, CODEQL_NOT_FOUND } from './codeql-cli.mjs';
import { CONFIG_FILE, findRoot, loadProject, type Project } from './config.mjs';

type Level = 'ok' | 'warn' | 'fail';
const lines: { level: Level; what: string; detail: string }[] = [];
const add = (level: Level, what: string, detail: string) => lines.push({ level, what, detail });
const run = (cmd: string, args: string[]) => {
  const r = spawnSync(cmd, args, { encoding: 'utf8', shell: process.platform === 'win32' && cmd === 'pnpm' });
  return { ok: r.status === 0, out: (r.stdout ?? '').trim(), err: (r.stderr ?? r.error?.message ?? '').trim() };
};
const firstLine = (s: string) => s.split(/\r?\n/)[0];

// ---------- the project
const root = findRoot();
let project: Project | undefined;
try {
  project = loadProject(root);
  add(
    'ok',
    'config',
    existsSync(join(root, CONFIG_FILE)) ? `${CONFIG_FILE} valid` : `no ${CONFIG_FILE}: defaults (scanboard init creates one)`,
  );
} catch (e) {
  add('fail', 'config', (e as Error).message);
}
if (project) {
  const ignored = spawnSync('git', ['check-ignore', '-q', `${project.config.dataDir}/probe`], { cwd: root }).status === 0;
  add(
    ignored ? 'ok' : 'fail',
    'data folder',
    ignored
      ? `${project.config.dataDir}/ is git-ignored`
      : `${project.config.dataDir}/ is not git-ignored: add /${project.config.dataDir}/ to .gitignore (scanboard init does)`,
  );
}

// ---------- tools
const major = Number(process.versions.node.split('.')[0]);
add(major >= 22 ? 'ok' : 'fail', 'node', `${process.versions.node}${major >= 22 ? '' : ': scanboard needs 22 or later'}`);
const git = run('git', ['--version']);
add(git.ok ? 'ok' : 'fail', 'git', git.ok ? git.out : 'not found: every check needs it');
const pnpm = run('pnpm', ['--version']);
add(pnpm.ok ? 'ok' : 'fail', 'pnpm', pnpm.ok ? pnpm.out : 'not found: the audit check needs it (npm i -g pnpm)');

const docker = run('docker', ['version', '--format', '{{.Server.Version}}']);
add(
  docker.ok ? 'ok' : 'warn',
  'docker',
  docker.ok ? `engine ${docker.out}` : 'not running or not installed: scout, semgrep and the image secret scan are skipped',
);
if (docker.ok) {
  const scout = run('docker', ['scout', 'version']);
  add(
    scout.ok ? 'ok' : 'warn',
    'docker scout',
    scout.ok
      ? firstLine(scout.out.replace(/^.*?version:?\s*/is, 'version '))
      : 'plugin missing: the scout check is skipped (it comes with Docker Desktop)',
  );
  if (project) {
    const image = run('docker', ['image', 'inspect', project.imageName, '--format', '{{.Created}}']);
    add(
      image.ok ? 'ok' : 'warn',
      'image',
      image.ok
        ? `${project.imageName} built ${new Date(image.out).toLocaleString('en-GB')}`
        : `${project.imageName} not built yet: scanboard --build builds it`,
    );
  }
}

const gitleaks = run('gitleaks', ['version']);
add(
  gitleaks.ok ? 'ok' : 'warn',
  'gitleaks',
  gitleaks.ok ? gitleaks.out : 'not found: the secrets check is skipped (https://github.com/gitleaks/gitleaks#installing)',
);

// the Semgrep token: only whether it's there, never its value
const tokenSource = process.env.SEMGREP_APP_TOKEN
  ? 'the environment'
  : ['.env.local', '.env'].find((f) => {
      try {
        return /^\s*(?:export\s+)?SEMGREP_APP_TOKEN\s*=\s*\S/m.test(readFileSync(join(root, f), 'utf8'));
      } catch {
        return false;
      }
    });
add('ok', 'semgrep token', tokenSource ? `set (in ${tokenSource})` : 'not set: optional, Semgrep runs without signing in');

const cli = locateCodeql();
if (!cli) add('warn', 'codeql', `${CODEQL_NOT_FOUND} Until then the codeql check is skipped.`);
else {
  const v = run(cli, ['version', '--format=terse']);
  const crowded = crowdedInstall(cli);
  add(
    crowded ? 'warn' : v.ok ? 'ok' : 'fail',
    'codeql',
    crowded ? crowdedAdvice(crowded) : v.ok ? `${v.out} (${cli})` : `${cli} doesn't start: ${firstLine(v.err)}`,
  );
}

// ---------- report
const icon: Record<Level, string> = { ok: '✔', warn: '⚠', fail: '✖' };
const width = Math.max(...lines.map((l) => l.what.length));
for (const l of lines) console.log(`${icon[l.level]} ${l.what.padEnd(width)}  ${l.detail}`);
const missing = lines.filter((l) => l.level !== 'ok').length;
console.log(
  missing
    ? `\n${missing} thing(s) to look at: the checks that need them are skipped until then.`
    : '\nReady: pnpm security runs every check.',
);
process.exit(missing ? 1 : 0);
