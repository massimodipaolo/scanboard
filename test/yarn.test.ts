/**
 * Yarn projects (src/yarn.mts, fromAudit and fromBulkAudit in src/findings.mts), on output recorded for the node-npm
 * sample's dependencies (express 4.17.1; lodash 4.17.20 as a dev dependency): yarn 1.22's `yarn audit --json`, all
 * and production groups (test/samples/yarn1-audit-*.ndjson); yarn 3.8's `yarn npm audit --json`
 * (yarn3-audit-all.json); yarn 4.19's, all and `--environment production` (yarn-berry-audit-*.ndjson), with the
 * node-yarn-berry sample's yarn.lock. The same advisory and package must keep the ID npm and pnpm give it.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { bulkKey, fromAudit, fromBulkAudit, type AuditReport, type BulkAdvisory } from '../src/findings.mjs';
import { descriptorName, yarnBerryAdvisories, yarnBerryGraph, yarnClassicReport, yarnNpm6Report } from '../src/yarn.mjs';

const text = (...path: string[]) => readFileSync(join(import.meta.dirname, ...path), 'utf8');
/** IDs the e2e checks for npm and pnpm: express (direct), qs (through express), lodash (dev) */
const SAME_AS_NPM = { express: 'audit-7bd4dcd7', qs: 'audit-aa7c1914', lodash: 'audit-0755dbcf' };

describe('yarn 1', () => {
  const all = yarnClassicReport(text('samples', 'yarn1-audit-all.ndjson')) as AuditReport;
  const prod = yarnClassicReport(text('samples', 'yarn1-audit-prod.ndjson')) as AuditReport;
  const findings = fromAudit(all, new Set(Object.keys(prod.advisories ?? {})), 'yarn');
  const byId = (id: string) => findings.find((f) => f.id === id)!;

  it("one advisory per line and path, read once each, as pnpm's report", () => {
    expect(Object.keys(all.advisories ?? {})).toHaveLength(20);
    expect(findings).toHaveLength(20);
    // yarn's "express>qs" paths become pnpm's
    const paths = Object.values(all.advisories ?? {}).flatMap((a) => (a.findings ?? []).flatMap((f) => f.paths));
    expect(paths).toContain('. > express > body-parser > qs');
    for (const p of paths) expect(p).toMatch(/^\. > /);
  });

  it('the same IDs as npm and pnpm; the production groups tell dev dependencies apart', () => {
    expect(byId(SAME_AS_NPM.express)).toMatchObject({ area: 'prod-dependency', package: { name: 'express', version: '4.17.1' } });
    expect(byId(SAME_AS_NPM.qs)).toMatchObject({ area: 'prod-dependency', package: { name: 'qs', via: ['express'] } });
    expect(byId(SAME_AS_NPM.lodash)).toMatchObject({ area: 'dev-dependency', package: { name: 'lodash' } });
  });

  it('a transitive package: the override is a yarn resolution', () => {
    expect(byId(SAME_AS_NPM.qs).fix).toMatch(
      /^Upgrade the dependency that pulls it in \(express\).*resolution "qs": ">=6\.7\.3" in package\.json's "resolutions"/,
    );
  });

  it('a summary must end the output: an error or a cut-off output never reads as clean', () => {
    const clean = '{"type":"warning","data":"package.json: No license field"}\n{"type":"auditSummary","data":{"vulnerabilities":{}}}\n';
    expect(yarnClassicReport(clean)).toEqual({ advisories: {} });
    expect(yarnClassicReport('')).toMatch(/no audit summary/);
    expect(yarnClassicReport(text('samples', 'yarn1-audit-all.ndjson').split('\n').slice(0, 3).join('\n'))).toMatch(/no audit summary/);
    expect(yarnClassicReport('{"type":"error","data":"Request failed \\"500\\""}\n')).toMatch(/Request failed/);
  });
});

describe('yarn 2 and 3', () => {
  it("npm 6's report, as pnpm's, with pnpm's paths and the same IDs", () => {
    const report = yarnNpm6Report(JSON.parse(text('samples', 'yarn3-audit-all.json'))) as AuditReport;
    const findings = fromAudit(report, new Set(Object.keys(report.advisories ?? {})), 'yarn');
    expect(findings).toHaveLength(20);
    expect(findings.find((f) => f.id === SAME_AS_NPM.qs)?.package?.via).toEqual(['express']);
    expect(yarnNpm6Report({ error: 'x' })).toMatch(/no "advisories"/);
    expect(yarnNpm6Report('x')).toMatch(/not a JSON object/);
  });
});

describe('yarn 4', () => {
  const graph = yarnBerryGraph(text('fixtures', 'node-yarn-berry', 'yarn.lock.fixture'));
  const all = yarnBerryAdvisories(text('samples', 'yarn-berry-audit-all.ndjson'), 1) as BulkAdvisory[];
  const prod = yarnBerryAdvisories(text('samples', 'yarn-berry-audit-prod.ndjson'), 1) as BulkAdvisory[];
  const findings = fromBulkAudit(all, new Set(prod.map(bulkKey)), graph, 'yarn');
  const byId = (id: string) => findings.find((f) => f.id === id)!;

  it('reads yarn.lock: who depends on what, and the workspaces own dependencies', () => {
    expect([...graph.direct].sort()).toEqual(['express', 'lodash']);
    expect([...(graph.parents.get('qs') ?? [])].sort()).toEqual(['body-parser', 'express']);
    expect(descriptorName('@types/node@npm:^20.0.0')).toBe('@types/node');
    expect(descriptorName('shop-api@workspace:.')).toBe('shop-api');
  });

  it('the same IDs as npm and pnpm, the production run telling dev dependencies apart', () => {
    expect(findings).toHaveLength(20);
    expect(byId(SAME_AS_NPM.express)).toMatchObject({
      area: 'prod-dependency',
      rule: 'GHSA-rv95-896h-c2vc',
      package: { name: 'express', version: '4.17.1', fixedIn: '4.19.2', ecosystem: 'npm' },
      fix: 'Upgrade express to 4.19.2 or later, then run the tests.',
    });
    expect(byId(SAME_AS_NPM.lodash)).toMatchObject({ area: 'dev-dependency', severity: 'high' });
  });

  it('a transitive package: the direct dependency that pulls it in, from the lockfile, and a yarn resolution', () => {
    const qs = byId(SAME_AS_NPM.qs);
    expect(qs.package).toMatchObject({ name: 'qs', version: '6.7.0', fixedIn: '6.7.3', via: ['express'] });
    expect(qs.fix).toMatch(
      /^Upgrade the dependency that pulls it in \(express\) to a release with qs 6\.7\.3 or later; .*"qs": "\^6\.7\.3" in package\.json's "resolutions"/,
    );
  });

  it('a range with only "<=": a release after the last vulnerable one', () => {
    const f = findings.find((x) => x.rule === 'GHSA-r5fr-rjxr-66jc')!;
    expect(f).toMatchObject({ fixable: true, package: { fixedIn: '>4.17.23' } });
    expect(f.fix).toBe('Upgrade lodash to a release after 4.17.23, then run the tests.');
  });

  it('clean: no output and exit 0; no output and an error exit is a failure', () => {
    expect(yarnBerryAdvisories('', 0)).toEqual([]);
    expect(yarnBerryAdvisories('warning package.json: No license field\n', 0)).toEqual([]);
    expect(yarnBerryAdvisories('Usage Error: ...', 1)).toMatch(/no advisories and exit 1/);
  });
});
