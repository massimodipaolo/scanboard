/**
 * A node project's production packages from its lockfile (src/node-lock.mts), on lockfiles npm 10, pnpm 12, yarn
 * 1.22, yarn 4.19 and bun 1.4 wrote for the same package.json (test/samples/devdep/): express 4.17.1, and as a dev
 * dependency debug 4.3.4, which pulls in ms 2.1.2. express pulls in debug 2.6.9 (with ms 2.0.0) and ms 2.1.1: the dev
 * dependency's own packages must go, the same names at production's versions stay. syft keeps them for all but npm.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import type { PackageLock } from '../src/npm.mjs';
import { bunProduction, npmProduction, pnpmProduction, yarnProduction, type Manifest } from '../src/node-lock.mjs';

const sample = (file: string) => readFileSync(join(import.meta.dirname, 'samples', 'devdep', file), 'utf8');
const manifest = JSON.parse(sample('package.json.sample')) as Manifest;

const SETS: [string, () => Set<string> | undefined][] = [
  ['package-lock.json', () => npmProduction(JSON.parse(sample('package-lock.json.sample')) as PackageLock)],
  ['pnpm-lock.yaml', () => pnpmProduction(sample('pnpm-lock.yaml.sample'))],
  ['yarn.lock, yarn 1', () => yarnProduction(sample('yarn1.lock.sample'), [manifest])],
  ['yarn.lock, yarn 4', () => yarnProduction(sample('yarn4.lock.sample'), [manifest])],
  ['bun.lock', () => bunProduction(sample('bun.lock.sample'))],
];

describe.each(SETS)('%s', (_, production) => {
  const prod = production()!;

  it("production's packages in, the dev dependency's own out", () => {
    expect(prod.has('express@4.17.1')).toBe(true);
    expect(prod.has('debug@2.6.9')).toBe(true);
    expect(prod.has('ms@2.0.0')).toBe(true);
    expect(prod.has('ms@2.1.1')).toBe(true); // through send
    expect(prod.has('qs@6.7.0')).toBe(true);
    expect(prod.has('debug@4.3.4')).toBe(false);
    expect(prod.has('ms@2.1.2')).toBe(false);
  });

  it('only packages, named name@version, not the project', () => {
    expect(prod.size).toBeGreaterThanOrEqual(50);
    for (const p of prod) expect(p).toMatch(/^(@[^/@]+\/)?[^/@]+@\d+\.\d+\.\d+/);
    expect([...prod].some((p) => p.startsWith('t@'))).toBe(false);
  });
});

describe('every lockfile, the same packages', () => {
  it("what they share; yarn and pnpm also keep http-errors 1.7.3 under send, where npm's and bun's dedupe it", () => {
    const [npm, ...others] = SETS.map(([, f]) => f()!);
    for (const o of others) for (const p of npm) expect(o.has(p)).toBe(true);
  });
});

describe('edge cases', () => {
  it('pnpm: peer suffixes and quoted scoped names, workspace links skipped', () => {
    const lock = [
      "lockfileVersion: '9.0'",
      'importers:',
      '  .:',
      '    dependencies:',
      "      '@scope/a':",
      '        specifier: ^1.0.0',
      '        version: 1.0.0(react@18.2.0)',
      '      local:',
      '        specifier: workspace:*',
      '        version: link:packages/local',
      'packages:',
      "  '@scope/a@1.0.0':",
      '    resolution: {integrity: x}',
      'snapshots:',
      "  '@scope/a@1.0.0(react@18.2.0)':",
      '    dependencies:',
      '      react: 18.2.0',
      '  react@18.2.0: {}',
    ].join('\n');
    expect([...pnpmProduction(lock)!].sort()).toEqual(['@scope/a@1.0.0', 'react@18.2.0']);
  });

  it("pnpm 8's lockfile v6 without workspaces: the dependencies at the top level, packages keyed /name@version", () => {
    const lock = [
      "lockfileVersion: '6.0'",
      'dependencies:',
      '  a:',
      '    specifier: ^1.0.0',
      '    version: 1.0.0',
      'devDependencies:',
      '  d:',
      '    specifier: ^1.0.0',
      '    version: 1.0.0',
      'packages:',
      '  /a@1.0.0:',
      '    dependencies:',
      '      b: 2.0.0',
      '    dev: false',
      '  /b@2.0.0:',
      '    dev: false',
      '  /d@1.0.0:',
      '    dev: true',
    ].join('\n');
    expect([...pnpmProduction(lock)!].sort()).toEqual(['a@1.0.0', 'b@2.0.0']);
  });

  it("yarn: every workspace's production dependencies; yarn 4's workspace entries aren't packages", () => {
    const lock = [
      '__metadata:',
      '  version: 8',
      '',
      '"a@npm:^1.0.0, a@npm:^1.1.0":',
      '  version: 1.2.0',
      '',
      '"b@npm:2.0.0":',
      '  version: 2.0.0',
      '',
      '"web@workspace:apps/web":',
      '  version: 0.0.0-use.local',
      '  dependencies:',
      '    a: "npm:^1.1.0"',
    ].join('\n');
    const prod = yarnProduction(lock, [
      { dependencies: { web: 'workspace:*' } },
      { dependencies: { a: '^1.1.0' } },
      { optionalDependencies: { b: '2.0.0' } },
    ]);
    expect([...prod!].sort()).toEqual(['a@1.2.0', 'b@2.0.0']);
  });

  it("npm: the workspaces' sources and links aren't packages", () => {
    const lock: PackageLock = {
      packages: {
        '': { version: '1.0.0' },
        'packages/web': { version: '0.1.0' },
        'node_modules/web': { link: true },
        'node_modules/@scope/a': { version: '1.0.0' },
        'node_modules/dev-only': { version: '1.0.0', dev: true },
      },
    } as unknown as PackageLock;
    expect([...npmProduction(lock)]).toEqual(['@scope/a@1.0.0']);
  });

  it('unreadable lockfiles: undefined, never an empty production', () => {
    expect(pnpmProduction('')).toBeUndefined();
    expect(yarnProduction('', [manifest])).toBeUndefined();
    expect(bunProduction('{ not json')).toBeUndefined();
  });
});
