/**
 * PHP projects (src/composer.mts, fromComposerAudit in src/findings.mts): `composer audit --format=json --locked`
 * turned into findings, on output recorded from Composer 2.11 for the php-composer sample (guzzlehttp/guzzle 7.4.0,
 * guzzlehttp/psr7 2.1.0, the abandoned swiftmailer/swiftmailer; as dev dependencies twig/twig 3.4.0 and the abandoned
 * fzaninotto/faker): test/samples/composer-audit.json, with the sample's own composer.json and composer.lock.
 */
import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { describe, expect, it } from 'vitest';
import {
  abandonedPackages,
  checkComposerReport,
  composerAdvisories,
  fixedFromConstraint,
  lockedPackages,
  type ComposerAuditReport,
  type ComposerJson,
  type ComposerLock,
} from '../src/composer.mjs';
import { fromComposerAudit } from '../src/findings.mjs';
import type { OsvInfo } from '../src/osv.mjs';

const read = <T>(...path: string[]) => JSON.parse(readFileSync(join(import.meta.dirname, ...path), 'utf8')) as T;
const report = read<ComposerAuditReport>('samples', 'composer-audit.json');
const lock = read<ComposerLock>('fixtures', 'php-composer', 'composer.lock.fixture');
const manifest = read<ComposerJson>('fixtures', 'php-composer', 'composer.json.fixture');
const locked = lockedPackages(lock, manifest);
const findings = fromComposerAudit(report, locked, new Map(), 'php .');
const byId = (id: string) => findings.find((f) => f.id === id);

describe('composer audit report', () => {
  it('only a map of advisories by package is one: an error or another shape never reads as clean', () => {
    expect(checkComposerReport(report)).toBe(report);
    // PHP writes an empty map as []
    expect(checkComposerReport({ advisories: [], abandoned: [] })).toMatchObject({ advisories: [] });
    expect(checkComposerReport({ vulnerabilities: {} })).toMatch(/no "advisories".*vulnerabilities/);
    expect(checkComposerReport({ advisories: [{ advisoryId: 'PKSA-x' }] })).toMatch(/a list, not a map/);
    expect(checkComposerReport('')).toMatch(/not a JSON object/);
  });

  it('every advisory, also from a list Composer filtered into an object; abandoned packages with their replacement', () => {
    expect(composerAdvisories(report)).toHaveLength(42);
    const first = report.advisories as Record<string, unknown[]>;
    const filtered = { advisories: { 'twig/twig': { 3: first['twig/twig'][3], 7: first['twig/twig'][7] } } } as ComposerAuditReport;
    expect(composerAdvisories(filtered)).toHaveLength(2);
    expect(abandonedPackages(report)).toEqual([
      { name: 'swiftmailer/swiftmailer', replacement: 'symfony/mailer' },
      { name: 'fzaninotto/faker', replacement: undefined },
    ]);
    expect(abandonedPackages({ advisories: [], abandoned: [] })).toEqual([]);
  });

  it("the fixed version from the advisory's own constraints: the alternative the locked version is in", () => {
    expect(fixedFromConstraint('>=8.0.0,<8.0.1|<7.15.2', '7.4.0')).toBe('7.15.2');
    expect(fixedFromConstraint('>=8.0.0,<8.0.1|<7.15.2', '8.0.0')).toBe('8.0.1');
    expect(fixedFromConstraint('>=7,<7.4.5|>=4,<6.5.8', 'v7.4.0')).toBe('7.4.5');
    expect(fixedFromConstraint('>=1.0.0,<2.0.0|>=2.0.0,<3.0.0|>=3.0.0,<3.31.1', 'v3.4.0')).toBe('3.31.1');
    expect(fixedFromConstraint('>=1.0 <1.2 || >=2.0,<2.1', '1.1.9')).toBe('1.2');
    // no fix in that line, not affected, not a version
    expect(fixedFromConstraint('<=2.0.0', '1.0.0')).toBeUndefined();
    expect(fixedFromConstraint('<7.15.2', '7.15.2')).toBeUndefined();
    expect(fixedFromConstraint('<7.15.2', 'dev-main')).toBeUndefined();
    expect(fixedFromConstraint('<7.15.2', undefined)).toBeUndefined();
  });

  it('composer.lock: versions, dev packages, and the requirements that pull each in', () => {
    expect(locked.get('guzzlehttp/guzzle')).toEqual({ version: '7.4.0', dev: false, direct: true, via: ['guzzlehttp/guzzle'] });
    expect(locked.get('guzzlehttp/promises')).toMatchObject({ dev: false, direct: false, via: ['guzzlehttp/guzzle'] });
    expect(locked.get('twig/twig')).toMatchObject({ version: 'v3.4.0', dev: true, direct: true });
    // php and extensions are platform requirements, not packages
    expect([...locked.values()].flatMap((p) => p.via)).not.toContain('php');
  });
});

describe('composer audit findings', () => {
  it('one per advisory and package, abandoned ones as notes; production and dev from composer.lock', () => {
    expect(findings).toHaveLength(44);
    const count = (pred: (f: (typeof findings)[number]) => boolean) => findings.filter(pred).length;
    expect(count((f) => f.area === 'prod-dependency')).toBe(21);
    expect(count((f) => f.area === 'dev-dependency')).toBe(23);
    expect(count((f) => f.package?.ecosystem === 'packagist')).toBe(44);
  });

  it('stable IDs: GHSA, else CVE, then ecosystem and package', () => {
    expect(byId('audit-b067a158')).toMatchObject({
      rule: 'GHSA-v5mv-p594-2x33',
      severity: 'high',
      area: 'prod-dependency',
      title: 'Guzzle: Noncanonical host can bypass host-based checks',
      location: 'guzzlehttp/guzzle@7.4.0',
      package: { name: 'guzzlehttp/guzzle', version: '7.4.0', ecosystem: 'packagist', fixedIn: '7.15.2' },
      fixable: true,
      url: 'https://github.com/advisories/GHSA-v5mv-p594-2x33',
    });
    expect(byId('audit-b067a158')?.fix).toBe(
      "Upgrade guzzlehttp/guzzle to 7.15.2 or later: composer update guzzlehttp/guzzle --with-dependencies (raise its constraint in composer.json first if it doesn't allow 7.15.2), then run the tests.",
    );
    expect(byId('audit-b067a158')?.details).toBe('CVE-2026-69246, PKSA-gcrk-3vtt-1r14 · locked 7.4.0 · direct dependency · php .');
    // FriendsOfPHP's only: no GHSA, no severity from Composer
    expect(byId('audit-74ca8dd8')).toMatchObject({ rule: 'CVE-2026-133764', severity: 'medium', area: 'dev-dependency' });
    expect(byId('audit-74ca8dd8')?.details).toMatch(/severity unknown/);
  });

  it("OSV rates what Composer doesn't, by the CVE; Composer's own rating comes first", () => {
    const cve: OsvInfo = { id: 'CVE-2026-133764', aliases: [], cvss3: 'CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H', fixed: [] };
    const ghsa: OsvInfo = { id: 'GHSA-v5mv-p594-2x33', aliases: [], label: 'LOW', fixed: [] };
    const rated = fromComposerAudit(
      report,
      locked,
      new Map([
        [cve.id, cve],
        [ghsa.id, ghsa],
      ]),
      'php .',
    );
    expect(rated.find((f) => f.id === 'audit-74ca8dd8')).toMatchObject({ severity: 'critical', score: 9.8 });
    expect(rated.find((f) => f.id === 'audit-74ca8dd8')?.details).not.toMatch(/severity unknown/);
    expect(rated.find((f) => f.id === 'audit-b067a158')?.severity).toBe('high');
  });

  it('a transitive package: upgrade it, or what holds it back', () => {
    const { 'guzzlehttp/psr7': _, ...require } = manifest.require!;
    const viaGuzzle = fromComposerAudit(report, lockedPackages(lock, { ...manifest, require }), new Map(), 'php .');
    const psr7 = viaGuzzle.find((f) => f.id === 'audit-870fb69f');
    expect(psr7).toMatchObject({ rule: 'GHSA-q7rv-6hp3-vh96', package: { fixedIn: '2.1.1', via: ['guzzlehttp/guzzle'] } });
    expect(psr7?.fix).toBe(
      'Upgrade guzzlehttp/psr7 to 2.1.1 or later: composer update guzzlehttp/psr7 --with-dependencies; if guzzlehttp/guzzle holds it back (composer why guzzlehttp/psr7 shows how), upgrade that one. Then run the tests.',
    );
    expect(psr7?.details).toMatch(/pulled in by guzzlehttp\/guzzle/);
  });

  it('abandoned packages: a note, the suggested replacement when there is one', () => {
    const swift = findings.find((f) => f.rule === 'abandoned' && f.package?.name === 'swiftmailer/swiftmailer');
    expect(swift).toMatchObject({
      id: 'audit-2ace8ac4',
      severity: 'note',
      area: 'prod-dependency',
      location: 'swiftmailer/swiftmailer@6.3.0',
      fixable: false,
    });
    expect(swift?.fix).toBe("Replace swiftmailer/swiftmailer with symfony/mailer, its maintainers' suggestion, then run the tests.");
    const faker = findings.find((f) => f.rule === 'abandoned' && f.package?.name === 'fzaninotto/faker');
    expect(faker).toMatchObject({ severity: 'note', area: 'dev-dependency' });
    expect(faker?.fix).toMatch(/no replacement was suggested/);
  });

  it('the same advisory listed twice (one with the GHSA, one with only its CVE) is one finding', () => {
    const [withGhsa] = composerAdvisories(report);
    const twice = {
      advisories: {
        [withGhsa.packageName]: [withGhsa, { ...withGhsa, advisoryId: 'PKSA-copy', sources: [], link: null, severity: null }],
      },
    } as ComposerAuditReport;
    expect(fromComposerAudit(twice, locked, new Map(), 'php .')).toHaveLength(1);
  });
});
