/**
 * scanboard.config.json (src/config.mts): defaults for a Next.js + pnpm + Docker project, every setting checked, an
 * unknown key reported (a typo must not silently fall back to a default), env files and image names derived safely.
 */
import { describe, expect, it } from 'vitest';
import { DEFAULTS, defaultImageName, envFilesOf, parseConfig } from '../src/config.mjs';

describe('scanboard.config.json', () => {
  it('nothing set: the defaults', () => {
    expect(parseConfig({})).toEqual(DEFAULTS);
    expect(DEFAULTS.checks).toEqual(['audit', 'scout', 'secrets', 'semgrep', 'codeql']);
  });

  it('a full config: each setting taken, checks kept in the standard order', () => {
    const c = parseConfig({
      $schema: './node_modules/@massimo.dipaolo/scanboard/config.schema.json',
      dataDir: '.data\\',
      checks: ['codeql', 'audit'],
      image: {
        name: 'web:local',
        context: 'apps/web',
        dockerfile: 'apps/web/Dockerfile',
        buildArgs: ['--secret', 'id=npm_token,env=NPM_TOKEN'],
      },
      areas: { app: ['src/'], tests: ['spec\\'] },
      envFiles: ['.env', '.env.docker'],
      gitleaks: { allowlists: [{ description: 'downloaded datasets', paths: ['^\\.data[\\\\/]datasets[\\\\/]'] }] },
      semgrep: { configs: ['p/javascript'] },
      codeql: { pathsIgnore: ['node_modules'], packCheckDays: 7 },
    });
    expect(c.dataDir).toBe('.data');
    expect(c.checks).toEqual(['audit', 'codeql']);
    expect(c.image).toEqual({
      name: 'web:local',
      context: 'apps/web',
      dockerfile: 'apps/web/Dockerfile',
      buildArgs: ['--secret', 'id=npm_token,env=NPM_TOKEN'],
    });
    expect(c.areas).toEqual({ app: ['src/'], scripts: DEFAULTS.areas.scripts, tests: ['spec/'] });
    expect(c.gitleaks.allowlists).toHaveLength(1);
    expect(c.semgrep.configs).toEqual(['p/javascript']);
    expect(c.codeql).toEqual({ pathsIgnore: ['node_modules'], packCheckDays: 7 });
  });

  it('every problem reported at once, typos included', () => {
    expect(() =>
      parseConfig({
        dataDirr: 'x',
        dataDir: '../outside',
        checks: ['audit', 'trivy'],
        image: { tag: 'x' },
        semgrep: { configs: ['--config=/etc/passwd'] },
        codeql: { packCheckDays: 0 },
        gitleaks: { allowlists: [{ description: 'bad', paths: ['('] }] },
      }),
    ).toThrow(
      /unknown setting "dataDirr".*"dataDir" must be a folder inside the project.*"checks" must list.*unknown setting "image.tag".*not a regular expression: \(.*"semgrep.configs" must list registry rulesets.*"codeql.packCheckDays"/,
    );
    expect(() => parseConfig([])).toThrow(/must be a JSON object/);
  });

  it('env files: every .env* in the root but examples, unless configured', () => {
    const names = [
      '.env',
      '.env.local',
      '.env.production.local',
      '.env.docker',
      '.env.example',
      '.env.sample',
      '.envrc',
      'env.ts',
      '.env.template',
    ];
    expect(envFilesOf(names)).toEqual(['.env', '.env.docker', '.env.local', '.env.production.local']);
    expect(envFilesOf(names, ['.env.custom'])).toEqual(['.env.custom']);
  });

  it('image name from the folder: lowercase, only what Docker accepts', () => {
    expect(defaultImageName('C:\\work\\My Shop_2026')).toBe('my-shop_2026:local');
    expect(defaultImageName('/home/me/ollama-bench')).toBe('ollama-bench:local');
    expect(defaultImageName('/x/.hidden')).toBe('hidden:local');
  });
});
