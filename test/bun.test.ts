/**
 * Bun projects (src/bun.mts, fromBulkAudit in src/findings.mts), on `bun audit --json` and `--prod` recorded from
 * bun 1.4 for the node-npm sample's dependencies (test/samples/bun-audit-*.json), with the node-bun sample's bun.lock.
 * The same advisory and package must keep the ID npm and pnpm give it.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import { bunAdvisories, bunLockGraph, checkBunReport, parseBunLock } from '../src/bun.mjs';
import { bulkKey, fromBulkAudit } from '../src/findings.mjs';

const text = (...path: string[]) => readFileSync(join(import.meta.dirname, ...path), 'utf8');
const graph = bunLockGraph(parseBunLock(text('fixtures', 'node-bun', 'bun.lock.fixture')));
const report = (file: string) => {
  const r = checkBunReport(JSON.parse(text('samples', file)));
  if (typeof r === 'string') throw new Error(r);
  return bunAdvisories(r, graph);
};
const all = report('bun-audit-all.json');
const findings = fromBulkAudit(all, new Set(report('bun-audit-prod.json').map(bulkKey)), graph, 'bun');
const byId = (id: string) => findings.find((f) => f.id === id)!;

describe('bun.lock', () => {
  it('JSON once the trailing commas are gone, commas inside strings kept', () => {
    expect(parseBunLock('{ "a": [1, 2,], "b": { "c": "x,}", }, }')).toEqual({ a: [1, 2], b: { c: 'x,}' } });
    expect(parseBunLock('{ "a": "say \\"hi\\",", }')).toEqual({ a: 'say "hi",' });
  });

  it('each package with its versions and parents, and the workspaces own dependencies', () => {
    expect([...graph.direct].sort()).toEqual(['express', 'lodash']);
    expect([...graph.versions.get('qs')!]).toEqual(['6.7.0']);
    expect([...graph.parents.get('qs')!].sort()).toEqual(['body-parser', 'express']);
    // a scoped name keeps its scope
    const scoped = bunLockGraph({ packages: { '@types/node': ['@types/node@20.1.0', '', {}, 'sha512-x'] } });
    expect([...scoped.versions.get('@types/node')!]).toEqual(['20.1.0']);
  });
});

describe('bun audit', () => {
  it('only a map of advisory lists is a report: an error never reads as clean', () => {
    expect(checkBunReport({})).toEqual({});
    expect(checkBunReport([])).toMatch(/not a JSON object/);
    expect(checkBunReport({ qs: 'x' })).toMatch(/"qs" is not a list/);
  });

  it('the same IDs as npm and pnpm, the production run telling dev dependencies apart', () => {
    expect(findings).toHaveLength(20);
    expect(byId('audit-7bd4dcd7')).toMatchObject({ area: 'prod-dependency', score: 6.1, package: { name: 'express', version: '4.17.1' } });
    expect(byId('audit-0755dbcf')).toMatchObject({ area: 'dev-dependency', package: { name: 'lodash', version: '4.17.20' } });
  });

  it('a transitive package: its version from bun.lock, the direct dependency that pulls it in, a bun override', () => {
    const qs = byId('audit-aa7c1914');
    expect(qs.package).toMatchObject({ name: 'qs', version: '6.7.0', fixedIn: '6.7.3', via: ['express'] });
    expect(qs.fix).toMatch(
      /\(express\) to a release with qs 6\.7\.3 or later; .*override "qs": "\^6\.7\.3" in package\.json's "overrides"/,
    );
  });

  it('only the installed versions the advisory range takes in', () => {
    const lock = bunLockGraph({
      packages: { a: ['a@1.0.0', '', {}, ''], 'x/a': ['a@2.5.0', '', {}, ''] },
    });
    const [advisory] = bunAdvisories(
      {
        a: [
          { id: 1, url: 'https://github.com/advisories/GHSA-aaaa-bbbb-cccc', title: 't', severity: 'high', vulnerable_versions: '<2.0.0' },
        ],
      },
      lock,
    );
    expect(advisory.versions).toEqual(['1.0.0']);
  });

  it('bun.lockb, unreadable: the findings go without versions', () => {
    const [f] = fromBulkAudit(
      bunAdvisories({ qs: JSON.parse(text('samples', 'bun-audit-all.json')).qs }, bunLockGraph(undefined)),
      new Set(),
      bunLockGraph(undefined),
      'bun',
    );
    expect(f).toMatchObject({ location: 'qs@?', area: 'dev-dependency' });
  });
});
