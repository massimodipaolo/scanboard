/**
 * Local CodeQL scan of the JavaScript/TypeScript sources (security-extended queries).
 *
 *   scanboard tool codeql                      # build the database (only if the sources changed), analyze, list the findings
 *   scanboard tool codeql --rebuild            # always rebuild the database
 *   scanboard tool codeql --report md,html     # also write <dataDir>/codeql/results.md / results.html (or one of them)
 *   scanboard tool codeql --report-only        # no scan: rewrite the reports from the last results.sarif (default md,html)
 *   scanboard tool codeql --update-queries     # get the latest query pack first
 *
 * The CLI comes from $CODEQL, then PATH, then %LOCALAPPDATA%\codeql-home\codeql (a folder of its own: see
 * warnCrowdedInstall), then %LOCALAPPDATA%\codeql. The query pack
 * (codeql/javascript-queries: the queries and their library models, not a vulnerability feed) is downloaded only when
 * it isn't installed, every codeql.packCheckDays (14), or with --update-queries (query-pack.json records the last check).
 * Database, SARIF and reports go to <dataDir>/codeql/ (git-ignored). Exits 1 when it finds anything, 2 on a usage error,
 * a missing CLI or a scan already running.
 *
 * CodeQL can't update a JavaScript database incrementally, so any change means a full rebuild. To skip the rebuild when
 * nothing changed, the script fingerprints the files git sees (tracked plus untracked, not ignored), the CLI and the
 * config. A change to a git-ignored file that CodeQL still extracts isn't detected: use --rebuild for that.
 */
import { spawnSync } from 'node:child_process';
import { createHash } from 'node:crypto';
import { existsSync, mkdirSync, readFileSync, rmSync, statSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { pathToFileURL } from 'node:url';
import { parseArgs } from 'node:util';
import { createSteps, fmt } from './cli-steps.mjs';
import { CODEQL_NOT_FOUND, crowdedAdvice, crowdedInstall, locateCodeql } from './codeql-cli.mjs';
import { loadProjectOrExit } from './config.mjs';
import {
  REPORT_FORMATS,
  loadFindings,
  plain,
  severityLabel,
  where,
  writeReports,
  type ReportFormat,
  type ReportMeta,
} from './codeql-report.mjs';

const USAGE = `Usage: scanboard tool codeql [--rebuild] [--update-queries] [--report md|html|md,html] [--report-only]

  --rebuild          always rebuild the CodeQL database (default: only when the sources changed)
  --update-queries   download the latest query pack first (default: the installed one; downloaded if there's none)
  --report <fmt>     also write a report: md, html, or both (comma-separated or repeated)
  --report-only      skip the scan and rewrite the reports from the last results.sarif (default formats: md,html)
  -h, --help`;

let args: { rebuild?: boolean; 'update-queries'?: boolean; report?: string[]; 'report-only'?: boolean; help?: boolean };
try {
  args = parseArgs({
    options: {
      rebuild: { type: 'boolean' },
      'update-queries': { type: 'boolean' },
      report: { type: 'string', multiple: true },
      'report-only': { type: 'boolean' },
      help: { type: 'boolean', short: 'h' },
    },
  }).values;
} catch (e) {
  console.error(`${(e as Error).message}\n\n${USAGE}`);
  process.exit(2);
}
if (args.help) {
  console.log(USAGE);
  process.exit(0);
}

const reportOnly = !!args['report-only'];
const formats = [
  ...new Set((args.report ?? (reportOnly ? ['md,html'] : [])).flatMap((r) => r.split(',')).map((r) => r.trim().toLowerCase())),
];
const badFormat = formats.find((f) => !REPORT_FORMATS.includes(f as ReportFormat));
if (badFormat !== undefined) {
  console.error(`Unknown report format "${badFormat}": use ${REPORT_FORMATS.join(', ')} (comma-separated for both).\n\n${USAGE}`);
  process.exit(2);
}
if (reportOnly && (args.rebuild || args['update-queries'])) {
  console.error('--report-only skips the scan, so --rebuild and --update-queries have no effect: drop one of them.');
  process.exit(2);
}
const reportFormats = formats as ReportFormat[];

const project = loadProjectOrExit();
const { root } = project;
const out = project.dirs.codeql;
const db = join(out, 'db');
const fingerprintFile = join(out, 'db.fingerprint');
const sarif = join(out, 'results.sarif');
const reportBase = join(out, 'results');
const config = join(out, 'config.yml');
const queryPack = 'codeql/javascript-queries';
const suite = `${queryPack}:codeql-suites/javascript-security-extended.qls`;
/** how often to look for a newer query pack: new ones come out every couple of weeks */
const PACK_CHECK_DAYS = project.config.codeql.packCheckDays;
const packStateFile = join(out, 'query-pack.json');
interface PackState {
  version?: string;
  /** when a download of the latest pack last succeeded (ms) */
  checkedAt?: number;
}

/**
 * The newest installed version of the query pack, from the local pack cache (no network), or undefined if there's
 * none. In `resolve packs` the cache is the step that lists versions per pack: found[name][version].
 */
function installedPack(cli: string): string | undefined {
  const r = spawnSync(cli, ['resolve', 'packs', '--kind=query', '--format=json'], { cwd: root, encoding: 'utf8' });
  let steps: { type: string; found?: Record<string, Record<string, unknown>> }[];
  try {
    steps = (JSON.parse(r.stdout) as { steps: typeof steps }).steps;
  } catch {
    return undefined;
  }
  const versions = steps.filter((s) => s.type === 'by-name-and-version').flatMap((s) => Object.keys(s.found?.[queryPack] ?? {}));
  const num = (v: string) => v.split(/[.-]/).map((p) => Number.parseInt(p, 10) || 0);
  const newer = (a: string, b: string) => {
    const [x, y] = [num(a), num(b)];
    for (let i = 0; i < Math.max(x.length, y.length); i++) if ((x[i] ?? 0) !== (y[i] ?? 0)) return (x[i] ?? 0) - (y[i] ?? 0);
    return 0;
  };
  return versions.sort(newer).at(-1);
}
const forceRebuild = !!args.rebuild;
const updateQueries = !!args['update-queries'];

const { log, step, elapsed } = createSteps((reportOnly ? 1 : 5) + (reportFormats.length ? 1 : 0));

function findCli(): string {
  const cli = locateCodeql();
  if (cli) return cli;
  console.error(CODEQL_NOT_FOUND);
  process.exit(2);
}

/** See crowdedInstall: a CLI in a crowded folder makes every command walk that folder's neighbours. */
function warnCrowdedInstall(cli: string): void {
  const crowded = crowdedInstall(cli);
  if (crowded) log(`  ⚠ ${crowdedAdvice(crowded)}`);
}

function codeql(cli: string, args: string[]) {
  log(`$ codeql ${args.join(' ')}`);
  const r = spawnSync(cli, args, { cwd: root, stdio: 'inherit' });
  if (r.status !== 0) {
    log(`✖ codeql exited with ${r.status ?? r.signal ?? r.error?.message} after ${fmt(elapsed())}`);
    process.exit(r.status ?? 1);
  }
}

function git(args: string[]): string | undefined {
  const r = spawnSync('git', args, { cwd: root, encoding: 'utf8' });
  return r.status === 0 ? r.stdout.trim() : undefined;
}

/** Hash of everything the database depends on: the source files git sees, the CLI and the extractor config. */
function sourceFingerprint(cli: string, configText: string): { hash: string; files: number } {
  const ls = spawnSync('git', ['ls-files', '-z', '--cached', '--others', '--exclude-standard'], { cwd: root, encoding: 'utf8' });
  if (ls.status !== 0) throw new Error(`git ls-files failed: ${ls.stderr}`);
  const files = ls.stdout.split('\0').filter(Boolean).sort();
  const h = createHash('sha256')
    .update(`cli:${cli}:${statSync(cli, { throwIfNoEntry: false })?.mtimeMs ?? ''}\n`)
    .update(`config:${configText}\n`);
  let count = 0;
  for (const f of files) {
    // read directly rather than checking first: a check followed by a read races with a change in between
    let data: Buffer;
    try {
      data = readFileSync(join(root, f));
    } catch (e) {
      if (isMissing(e)) continue; // deleted from the working tree, or a submodule (a directory)
      throw e;
    }
    h.update(`${f}\0`).update(data).update('\0');
    count++;
  }
  return { hash: h.digest('hex'), files: count };
}

function isMissing(e: unknown): boolean {
  return ['ENOENT', 'EISDIR'].includes((e as NodeJS.ErrnoException).code ?? '');
}

/** The file's text, or '' if it doesn't exist. */
function readIfExists(path: string): string {
  try {
    return readFileSync(path, 'utf8');
  } catch (e) {
    if (isMissing(e)) return '';
    throw e;
  }
}

const meta: ReportMeta = [];

log(
  `CodeQL ${reportOnly ? 'report' : 'scan'} · root ${root}${forceRebuild ? ' · --rebuild' : ''}${reportFormats.length ? ` · report ${reportFormats.join(',')}` : ''}`,
);
mkdirSync(out, { recursive: true });

if (reportOnly) {
  const lock = join(out, 'scan.lock');
  if (existsSync(lock)) log(`  note: a scan is running (${lock}); this report uses the previous results`);
} else {
  const cli = step('Locate CodeQL CLI', () => {
    const found = findCli();
    log(`  using ${found}`);
    warnCrowdedInstall(found);
    return found;
  });

  // one scan at a time: two would rebuild the same database under each other
  const lock = join(out, 'scan.lock');
  try {
    writeFileSync(lock, `${process.pid}\n`, { flag: 'wx' });
  } catch {
    console.error(`Another CodeQL scan is running (${lock} exists). If none is, a scan crashed: delete the file and retry.`);
    process.exit(2);
  }
  process.on('exit', () => rmSync(lock, { force: true }));
  process.on('SIGINT', () => process.exit(130));

  // the installed pack is used as is; every PACK_CHECK_DAYS days (or with --update-queries) the latest is downloaded
  const packVersion = step('Query pack', () => {
    let state: PackState = {};
    try {
      state = JSON.parse(readFileSync(packStateFile, 'utf8')) as PackState;
    } catch {
      // never checked by this script
    }
    const have = installedPack(cli);
    const days = state.checkedAt ? Math.floor((Date.now() - state.checkedAt) / 86_400_000) : undefined;
    if (have && !updateQueries && days !== undefined && days <= PACK_CHECK_DAYS)
      log(`  ${queryPack}@${have}, checked for updates ${days} day(s) ago (every ${PACK_CHECK_DAYS} days; --update-queries now)`);
    else {
      const why = !have
        ? 'not installed'
        : updateQueries
          ? '--update-queries'
          : days === undefined
            ? 'never checked for updates'
            : `last checked ${days} days ago`;
      log(`  ${why}: downloading the latest ${queryPack}`);
      log(`$ codeql pack download ${queryPack}`);
      const r = spawnSync(cli, ['pack', 'download', queryPack], { cwd: root, stdio: 'inherit' });
      if (r.status === 0) state = { checkedAt: Date.now() };
      else if (!have) {
        log(`✖ codeql pack download exited with ${r.status ?? r.signal ?? r.error?.message}, and no pack is installed`);
        process.exit(r.status ?? 1);
      } else log(`  ⚠ download failed (exit ${r.status}), offline? Using the installed ${have}; the next scan tries again`);
    }
    const version = installedPack(cli) ?? have;
    // for `scanboard`, which shows the pack and its last check in the report
    writeFileSync(packStateFile, JSON.stringify({ version, checkedAt: state.checkedAt } satisfies PackState, null, 2));
    return version;
  });

  // what the extractor skips: codeql.pathsIgnore (dependencies, build output, …) and the data folder
  const ignored = [...new Set([...project.config.codeql.pathsIgnore, project.config.dataDir])];
  const configText = ['paths-ignore:', ...ignored.map((p) => `  - ${JSON.stringify(p)}`), ''].join('\n');
  writeFileSync(config, configText);

  // the state of the code being scanned: read now, when the sources are fingerprinted (a commit made while the scan
  // runs, which takes many minutes, must not be reported as the one scanned)
  const head = git(['rev-parse', '--short', 'HEAD']);
  const dirty = git(['status', '--porcelain']);

  const dbState = step('Build database', () => {
    const fp = sourceFingerprint(cli, configText);
    const dbExists = existsSync(join(db, 'codeql-database.yml'));
    const previous = readIfExists(fingerprintFile).trim();
    log(`  fingerprint ${fp.hash.slice(0, 12)} over ${fp.files} files (previous: ${previous ? previous.slice(0, 12) : 'none'})`);

    if (!forceRebuild && dbExists && previous === fp.hash) {
      log('  sources unchanged since the last build: reusing the database (pass --rebuild to force)');
      return 'reused (sources unchanged)';
    }
    const why = forceRebuild ? '--rebuild given' : !dbExists ? 'no database yet' : 'sources changed';
    log(`  rebuilding: ${why}`);
    rmSync(fingerprintFile, { force: true }); // a failed build must not leave a fingerprint that matches a broken database
    codeql(cli, [
      'database',
      'create',
      db,
      '--language=javascript-typescript',
      `--source-root=${root}`,
      `--codescanning-config=${config}`,
      '--overwrite',
      '--quiet', // otherwise one line per extracted file
    ]);
    writeFileSync(fingerprintFile, `${fp.hash}\n`);
    return `rebuilt (${why})`;
  });

  step('Run security-extended queries', () => {
    codeql(cli, [
      'database',
      'analyze',
      db,
      suite, // never --download: the "Query pack" step made sure it's installed, without a registry check every run
      '--format=sarif-latest',
      `--output=${sarif}`,
      '--sarif-add-snippets', // the code around each location, for the reports
      '--sarif-include-query-help=always', // each rule's explanation and fix advice, for the reports
    ]);
  });

  if (head) meta.push(['Commit', `${head}${dirty ? ' + uncommitted changes' : ''}`]);
  meta.push(['Database', dbState]);
  if (packVersion) meta.push(['Query pack', `${queryPack}@${packVersion}`]);
}

const loaded = step('Read SARIF results', () => loadFindings(sarif, root));
if (!loaded) {
  // only with --report-only: a scan always writes the file
  console.error(`No ${sarif} yet: run a scan first (scanboard tool codeql --report ${reportFormats.join(',')}).`);
  process.exit(2);
}
const { findings, info } = loaded;
meta.unshift(['Scan finished', new Date(info.scanTime).toLocaleString('en-GB')]);
meta.push(['Query suite', suite]);
if (info.codeqlVersion) meta.push(['CodeQL', info.codeqlVersion]);
meta.push(['Rules run', String(info.rulesRun)]);
if (info.filesExtracted !== undefined) meta.push(['Files scanned', String(info.filesExtracted)]);
if (!reportOnly) meta.push(['Duration', fmt(elapsed())]);
meta.push(['SARIF', sarif]);

const reports = reportFormats.length
  ? step(`Write ${reportFormats.join(' + ')} report`, () => writeReports(reportFormats, reportBase, findings, meta, root))
  : new Map<ReportFormat, string>();

console.log(`\n${findings.length} finding(s)`);
for (const f of findings) {
  console.log(`  [${severityLabel(f)}] ${f.ruleId}  ${where(f.loc)}\n    ${plain(f.message).split('\n')[0]}`);
}

console.log('\nOutput:');
console.log(`  SARIF     ${sarif}`);
if (reports.has('md')) console.log(`  Markdown  ${reports.get('md')}   (Ctrl+Shift+V in VS Code for the preview)`);
if (reports.has('html')) console.log(`  HTML      ${pathToFileURL(reports.get('html')!).href}`);
if (!reports.size) console.log('  (add --report md,html for a readable report)');
console.log();
log(`Done in ${fmt(elapsed())}`);
process.exit(findings.length ? 1 : 0);
