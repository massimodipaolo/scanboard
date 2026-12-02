/**
 * The audit check end to end, from dist/: each sample assembled by make.mts, `scanboard audit` run in it, the result
 * checked. Run by CI on Linux and Windows, and by hand before a release:
 *
 *   pnpm build && pnpm e2e:audit               # every case
 *   pnpm e2e:audit node-npm                     # some of them
 *
 * Needs the network (the registries answer the audits) and the tools of each case: npm; pnpm and the .NET SDK
 * (8 or later) for `mixed`; Composer 2.6 or later (and PHP) for `php-composer`. Counts aren't checked, since a newly published advisory adds findings: known advisories
 * are, with their IDs (a public API), area and package manager. The same npm advisory has the same ID through npm and
 * pnpm: both cases check `audit-aa7c1914`.
 */
import { spawnSync } from 'node:child_process';
import { existsSync, readFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join } from 'node:path';
import type { CheckResult } from '../src/findings.mjs';

const repo = join(import.meta.dirname, '..');
const cli = join(repo, 'dist', 'cli.mjs');

interface Case {
  /** a sample in test/fixtures/ */
  sample: string;
  /** what `tool` must name (each project's tool) */
  tools: RegExp[];
  /** finding ID → its area and package */
  expect: Record<string, { area: 'prod-dependency' | 'dev-dependency'; ecosystem: string; name: string }>;
}

const CASES: Case[] = [
  {
    sample: 'node-npm',
    tools: [/^npm \d+\./],
    expect: {
      'audit-7bd4dcd7': { area: 'prod-dependency', ecosystem: 'npm', name: 'express' }, // direct
      'audit-aa7c1914': { area: 'prod-dependency', ecosystem: 'npm', name: 'qs' }, // transitive, through express
      'audit-0755dbcf': { area: 'dev-dependency', ecosystem: 'npm', name: 'lodash' },
    },
  },
  {
    sample: 'mixed',
    tools: [/pnpm \d+\./, /\.NET SDK \d+\./],
    expect: {
      'audit-aa7c1914': { area: 'prod-dependency', ecosystem: 'npm', name: 'qs' }, // the same ID as through npm
      'audit-ad5d12e8': { area: 'prod-dependency', ecosystem: 'nuget', name: 'Newtonsoft.Json' },
      'audit-a2438034': { area: 'dev-dependency', ecosystem: 'nuget', name: 'System.Text.Json' }, // test project only
    },
  },
  {
    sample: 'php-composer',
    tools: [/^Composer 2\.\d+/],
    expect: {
      'audit-b067a158': { area: 'prod-dependency', ecosystem: 'packagist', name: 'guzzlehttp/guzzle' }, // GHSA, direct
      'audit-74ca8dd8': { area: 'dev-dependency', ecosystem: 'packagist', name: 'twig/twig' }, // FriendsOfPHP's: a CVE
      'audit-2ace8ac4': { area: 'prod-dependency', ecosystem: 'packagist', name: 'swiftmailer/swiftmailer' }, // abandoned
    },
  },
];

const only = process.argv.slice(2);
const unknown = only.filter((s) => !CASES.some((c) => c.sample === s));
if (unknown.length) {
  console.error(`Unknown case: ${unknown.join(', ')}. Cases: ${CASES.map((c) => c.sample).join(', ')}`);
  process.exit(2);
}
if (!existsSync(cli)) {
  console.error('No dist/cli.mjs: pnpm build first.');
  process.exit(2);
}

function check(c: Case): string[] {
  const dir = join(tmpdir(), 'scanboard-e2e', c.sample);
  const made = spawnSync(process.execPath, ['--import', 'tsx', join(repo, 'test', 'fixtures', 'make.mts'), c.sample, dir], {
    cwd: repo,
    encoding: 'utf8',
  });
  if (made.status !== 0) return [`assembling the sample failed: ${made.stderr || made.stdout}`];
  const ran = spawnSync(process.execPath, [cli, 'audit'], { cwd: dir, encoding: 'utf8', timeout: 10 * 60_000 });
  process.stdout.write(ran.stdout ?? '');
  process.stderr.write(ran.stderr ?? '');
  // 1: open findings, as expected
  if (ran.status !== 1) return [`scanboard audit exited ${ran.status}, expected 1 (open findings)`];
  let result: CheckResult;
  try {
    result = JSON.parse(readFileSync(join(dir, '.scanboard', 'security', 'checks', 'audit.json'), 'utf8')) as CheckResult;
  } catch (e) {
    return [`no audit result: ${(e as Error).message}`];
  }
  const problems: string[] = [];
  if (result.status !== 'findings') problems.push(`status ${result.status}, expected findings`);
  // a reason on a findings status: a project couldn't be audited
  if (result.reason) problems.push(`a project wasn't audited: ${result.reason}`);
  for (const t of c.tools) if (!t.test(result.tool ?? '')) problems.push(`tool "${result.tool ?? ''}" doesn't match ${t}`);
  for (const [id, want] of Object.entries(c.expect)) {
    const f = result.findings.find((x) => x.id === id);
    if (!f) problems.push(`${id} (${want.name}) missing`);
    else if (f.area !== want.area || f.package?.ecosystem !== want.ecosystem || f.package?.name !== want.name)
      problems.push(`${id}: ${f.package?.ecosystem}/${f.package?.name} ${f.area}, expected ${want.ecosystem}/${want.name} ${want.area}`);
  }
  if (!problems.length) console.log(`\n✔ ${c.sample}: ${result.findings.length} findings, ${result.tool}`);
  return problems;
}

let failed = false;
for (const c of CASES.filter((x) => !only.length || only.includes(x.sample))) {
  console.log(`\n▶ ${c.sample}`);
  const problems = check(c);
  if (problems.length) {
    failed = true;
    console.error(`\n✘ ${c.sample}:\n${problems.map((p) => `  - ${p}`).join('\n')}`);
  }
}
process.exit(failed ? 1 : 0);
