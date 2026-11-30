/**
 * Where a project's settings live: scanboard.config.json at its root (optional), merged over defaults for a Next.js +
 * pnpm + Docker project. Every scanner reads it, so a project changes behaviour here, never in the code.
 *
 * Kept free of side effects except reading the file, so the rules can be tested (test/config.test.ts).
 */
import { existsSync, readFileSync } from 'node:fs';
import { basename, dirname, join, resolve } from 'node:path';

export const CONFIG_FILE = 'scanboard.config.json';
export const SUPPRESSIONS_FILE = 'scanboard.suppressions.json';

export const ALL_CHECKS = ['audit', 'scout', 'secrets', 'semgrep', 'codeql'] as const;

export interface Allowlist {
  description: string;
  /** regular expressions on paths as gitleaks reports them (either slash) */
  paths: string[];
}

export interface ScanboardConfig {
  /** git-ignored folder for every scanner's output: <dataDir>/security, /codeql, /gitleaks, /semgrep */
  dataDir: string;
  /** the checks `scanboard` runs when none is named */
  checks: (typeof ALL_CHECKS)[number][];
  image: {
    /** default <folder>:local */
    name?: string;
    context: string;
    dockerfile?: string;
    /** extra `docker build` arguments, e.g. ["--secret", "id=npm_token,env=NPM_TOKEN"] */
    buildArgs: string[];
  };
  /** path prefixes (or, for tests, also file names) that decide a finding's area, hence its urgency */
  areas: { app: string[]; scripts: string[]; tests: string[] };
  /** env files whose secret values gitleaks also looks for elsewhere; default: every .env* but examples */
  envFiles?: string[];
  gitleaks: { allowlists: Allowlist[] };
  semgrep: { configs: string[] };
  codeql: { pathsIgnore: string[]; packCheckDays: number };
}

export const DEFAULTS: ScanboardConfig = {
  dataDir: '.scanboard',
  checks: [...ALL_CHECKS],
  image: { context: '.', buildArgs: [] },
  areas: {
    app: ['src/', 'app/', 'pages/', 'components/', 'lib/', 'middleware.ts', 'middleware.js', 'proxy.ts', 'proxy.js'],
    scripts: ['scripts/'],
    tests: ['test/', 'tests/', '__tests__/', 'e2e/'],
  },
  gitleaks: { allowlists: [] },
  semgrep: { configs: ['p/default', 'p/security-audit', 'p/owasp-top-ten', 'p/dockerfile'] },
  codeql: { pathsIgnore: ['node_modules', '.next'], packCheckDays: 14 },
};

type Json = Record<string, unknown>;
const isObject = (v: unknown): v is Json => typeof v === 'object' && v !== null && !Array.isArray(v);
const isStrings = (v: unknown): v is string[] => Array.isArray(v) && v.every((x) => typeof x === 'string');

/** The settings a file asks for, over the defaults. Throws with every problem found (an unknown key is a typo). */
export function parseConfig(raw: unknown): ScanboardConfig {
  if (!isObject(raw)) throw new Error(`${CONFIG_FILE} must be a JSON object`);
  const problems: string[] = [];
  const known = (o: Json, keys: string[], where: string) => {
    for (const k of Object.keys(o)) if (!keys.includes(k) && k !== '$schema') problems.push(`unknown setting "${where}${k}"`);
  };
  known(raw, ['dataDir', 'checks', 'image', 'areas', 'envFiles', 'gitleaks', 'semgrep', 'codeql'], '');
  const c: ScanboardConfig = structuredClone(DEFAULTS);

  if (raw.dataDir !== undefined) {
    if (typeof raw.dataDir !== 'string' || !raw.dataDir.trim() || raw.dataDir.startsWith('/') || raw.dataDir.includes('..'))
      problems.push('"dataDir" must be a folder inside the project, e.g. ".scanboard"');
    else c.dataDir = raw.dataDir.replace(/\\/g, '/').replace(/\/+$/, '');
  }
  if (raw.checks !== undefined) {
    if (!isStrings(raw.checks) || !raw.checks.length || raw.checks.some((x) => !(ALL_CHECKS as readonly string[]).includes(x)))
      problems.push(`"checks" must list some of ${ALL_CHECKS.join(', ')}`);
    else c.checks = ALL_CHECKS.filter((x) => (raw.checks as string[]).includes(x));
  }
  if (raw.image !== undefined) {
    if (!isObject(raw.image)) problems.push('"image" must be an object');
    else {
      known(raw.image, ['name', 'context', 'dockerfile', 'buildArgs'], 'image.');
      for (const k of ['name', 'context', 'dockerfile'] as const) {
        const v = raw.image[k];
        if (v === undefined) continue;
        if (typeof v !== 'string' || !v.trim()) problems.push(`"image.${k}" must be a non-empty string`);
        else c.image[k] = v;
      }
      if (raw.image.buildArgs !== undefined) {
        if (!isStrings(raw.image.buildArgs)) problems.push('"image.buildArgs" must be a list of strings');
        else c.image.buildArgs = raw.image.buildArgs;
      }
    }
  }
  if (raw.areas !== undefined) {
    if (!isObject(raw.areas)) problems.push('"areas" must be an object');
    else {
      known(raw.areas, ['app', 'scripts', 'tests'], 'areas.');
      for (const k of ['app', 'scripts', 'tests'] as const) {
        const v = raw.areas[k];
        if (v === undefined) continue;
        if (!isStrings(v)) problems.push(`"areas.${k}" must be a list of path prefixes`);
        else c.areas[k] = v.map((p) => p.replace(/\\/g, '/'));
      }
    }
  }
  if (raw.envFiles !== undefined) {
    if (!isStrings(raw.envFiles)) problems.push('"envFiles" must be a list of file names');
    else c.envFiles = raw.envFiles;
  }
  if (raw.gitleaks !== undefined) {
    if (!isObject(raw.gitleaks)) problems.push('"gitleaks" must be an object');
    else {
      known(raw.gitleaks, ['allowlists'], 'gitleaks.');
      const a = raw.gitleaks.allowlists;
      if (a !== undefined) {
        const ok =
          Array.isArray(a) && a.every((x) => isObject(x) && typeof x.description === 'string' && isStrings(x.paths) && x.paths.length > 0);
        if (!ok) problems.push('"gitleaks.allowlists" must be a list of { "description": "...", "paths": ["regex", ...] }');
        else {
          for (const x of a as Allowlist[])
            for (const p of x.paths)
              try {
                new RegExp(p);
              } catch {
                problems.push(`"gitleaks.allowlists": not a regular expression: ${p}`);
              }
          c.gitleaks.allowlists = (a as Allowlist[]).map((x) => ({ description: x.description, paths: x.paths }));
        }
      }
    }
  }
  if (raw.semgrep !== undefined) {
    if (!isObject(raw.semgrep)) problems.push('"semgrep" must be an object');
    else {
      known(raw.semgrep, ['configs'], 'semgrep.');
      const v = raw.semgrep.configs;
      if (v !== undefined) {
        if (!isStrings(v) || !v.length || v.some((x) => !/^p\/[\w.-]+$/.test(x)))
          problems.push('"semgrep.configs" must list registry rulesets, e.g. ["p/default"]');
        else c.semgrep.configs = v;
      }
    }
  }
  if (raw.codeql !== undefined) {
    if (!isObject(raw.codeql)) problems.push('"codeql" must be an object');
    else {
      known(raw.codeql, ['pathsIgnore', 'packCheckDays'], 'codeql.');
      if (raw.codeql.pathsIgnore !== undefined) {
        if (!isStrings(raw.codeql.pathsIgnore)) problems.push('"codeql.pathsIgnore" must be a list of paths');
        else c.codeql.pathsIgnore = raw.codeql.pathsIgnore;
      }
      const d = raw.codeql.packCheckDays;
      if (d !== undefined) {
        if (typeof d !== 'number' || !Number.isInteger(d) || d < 1)
          problems.push('"codeql.packCheckDays" must be a whole number of days, 1 or more');
        else c.codeql.packCheckDays = d;
      }
    }
  }
  if (problems.length) throw new Error(`${CONFIG_FILE}: ${problems.join('; ')}`);
  return c;
}

/** The project root: the nearest folder with a package.json, from the current directory up. */
export function findRoot(from = process.cwd()): string {
  let dir = resolve(from);
  for (;;) {
    if (existsSync(join(dir, 'package.json'))) return dir;
    const up = dirname(dir);
    if (up === dir) return resolve(from);
    dir = up;
  }
}

export interface Project {
  root: string;
  config: ScanboardConfig;
  /** absolute paths of each scanner's output folder */
  dirs: { data: string; security: string; codeql: string; gitleaks: string; semgrep: string };
  imageName: string;
  suppressionsFile: string;
}

/** A Docker image name from a folder name: lowercase, only the characters Docker accepts. */
export const defaultImageName = (root: string) =>
  `${
    basename(root)
      .toLowerCase()
      .replace(/[^a-z0-9._-]+/g, '-')
      .replace(/^[._-]+/, '') || 'app'
  }:local`;

export function loadProject(root = findRoot()): Project {
  let raw: unknown = {};
  const file = join(root, CONFIG_FILE);
  if (existsSync(file)) {
    try {
      raw = JSON.parse(readFileSync(file, 'utf8'));
    } catch (e) {
      throw new Error(`${CONFIG_FILE} is not valid JSON: ${(e as Error).message}`);
    }
  }
  const config = parseConfig(raw);
  const data = join(root, config.dataDir);
  return {
    root,
    config,
    dirs: {
      data,
      security: join(data, 'security'),
      codeql: join(data, 'codeql'),
      gitleaks: join(data, 'gitleaks'),
      semgrep: join(data, 'semgrep'),
    },
    imageName: config.image.name ?? defaultImageName(root),
    suppressionsFile: join(root, SUPPRESSIONS_FILE),
  };
}

/** loadProject, or exit 2 with the problem: a broken config must stop everything before any scan. */
export function loadProjectOrExit(): Project {
  try {
    return loadProject();
  } catch (e) {
    console.error((e as Error).message);
    process.exit(2);
  }
}

export const SCANNERS = ['gitleaks', 'semgrep', 'codeql'] as const;

/**
 * The node arguments that start one of this package's scanners: the compiled .mjs when installed, the .mts source
 * through tsx while developing scanboard itself.
 */
export function scannerArgs(name: string): string[] {
  const fromSource = import.meta.url.endsWith('.mts');
  const file = join(import.meta.dirname, `${name}.${fromSource ? 'mts' : 'mjs'}`);
  return fromSource ? ['--import', 'tsx', file] : [file];
}

/** The env files gitleaks reads own secrets from: the configured list, else every .env* in the root but examples. */
export function envFilesOf(names: string[], configured?: string[]): string[] {
  if (configured) return configured;
  return names.filter((n) => /^\.env(\.[\w.-]+)?$/.test(n) && !/\.(example|sample|template|dist|defaults)$/.test(n)).sort();
}
