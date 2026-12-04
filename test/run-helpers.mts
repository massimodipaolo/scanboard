/**
 * What test/run.test.ts and test/run-audit.test.ts share: `scanboard` (src/run.mts) started through the harness with
 * nothing real behind it (fetch stubbed: the endoflife.date catalogue and OSV answered from test/samples), the
 * recorded tool output, and the data folder's files.
 */
import { readdirSync, readFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, beforeEach, vi } from 'vitest';
import { runScript, tempDir, type Call } from './harness.mjs';

export const sample = (f: string) => readFileSync(join(import.meta.dirname, 'samples', f), 'utf8');
export const fixture = (...p: string[]) => readFileSync(join(import.meta.dirname, 'fixtures', ...p), 'utf8');
export const json = <T = any,>(path: string) => JSON.parse(readFileSync(path, 'utf8')) as T;

/** The data folder's security files of a repository (default data folder). */
export const security = (repo: string, ...p: string[]) => join(repo, '.scanboard', 'security', ...p);

/** scanboard <argv…> in `cwd`: no CodeQL, no Semgrep token, no --data-dir, no package manager that started it. */
export function scan(cwd: string, argv: string[] = [], env: Record<string, string | undefined> = {}) {
  const home = tempDir();
  return runScript('run', {
    cwd,
    argv,
    env: {
      CODEQL: undefined,
      LOCALAPPDATA: home,
      HOME: home,
      SEMGREP_APP_TOKEN: undefined,
      SCANBOARD_DATA_DIR: undefined,
      npm_execpath: undefined,
      ...env,
    },
  });
}

/** A config file's text. */
export const config = (o: object) => JSON.stringify({ $schema: './scanboard.schema.json', ...o });

/** The argument after `flag` in a call. */
export const argAfter = (c: Call, flag: string) => c.args[c.args.indexOf(flag) + 1];

/** endoflife.date's answer, rebuilt from the trimmed sample catalogue. */
export function rawCatalogue() {
  const trimmed = JSON.parse(sample('eol-catalogue.json')) as {
    products: { name: string; label: string; purls: string[]; releases: object[] }[];
  };
  return {
    result: trimmed.products.map((p) => ({
      name: p.name,
      label: p.label,
      identifiers: p.purls.map((id) => ({ type: 'purl', id })),
      releases: p.releases,
    })),
  };
}

/** The sample catalogue as eol.mts caches it, fetched `daysAgo` days ago. */
export const cachedCatalogue = (daysAgo = 0) =>
  JSON.stringify({ ...JSON.parse(sample('eol-catalogue.json')), fetchedAt: Date.now() - daysAgo * 86_400_000 });

const osvSamples = Object.fromEntries(
  readdirSync(join(import.meta.dirname, 'samples'))
    .filter((f) => /^osv-.*\.json$/.test(f))
    .map((f) => [f.slice(4, -5), sample(f)]),
);

export interface FetchStub {
  urls: string[];
  /** endoflife.date: the catalogue (default), an HTTP status, or no network */
  eol: 'ok' | 'offline' | number;
}

/** fetch, answered here: endoflife.date's catalogue, OSV's records from the samples (404 for the others). */
export function stubFetch(): FetchStub {
  const stub: FetchStub = { urls: [], eol: 'ok' };
  vi.stubGlobal('fetch', async (input: string | URL) => {
    const url = String(input);
    stub.urls.push(url);
    if (url.startsWith('https://endoflife.date/')) {
      if (stub.eol === 'offline') throw new Error('getaddrinfo ENOTFOUND endoflife.date');
      if (typeof stub.eol === 'number') return new Response('', { status: stub.eol });
      return new Response(JSON.stringify(rawCatalogue()), { status: 200 });
    }
    if (url.startsWith('https://api.osv.dev/v1/vulns/')) {
      const id = decodeURIComponent(url.slice('https://api.osv.dev/v1/vulns/'.length));
      return osvSamples[id] ? new Response(osvSamples[id], { status: 200 }) : new Response('{}', { status: 404 });
    }
    throw new Error(`no network in tests: ${url}`);
  });
  return stub;
}

/** Each test: fetch stubbed (`fetch()` gives the stub). run.mts's 'exit' and SIGINT listeners: runScript's onExit/onSigint. */
export function isolate(): { fetch: () => FetchStub } {
  let stub: FetchStub;
  beforeEach(() => {
    stub = stubFetch();
  });
  afterEach(() => {
    vi.unstubAllGlobals();
  });
  return { fetch: () => stub };
}

/** The log lines of the checks' results: `✔ audit: 3 finding(s) (…)`, without the time prefix. */
export const results = (out: string) =>
  out
    .split('\n')
    .map((l) => /^\[[^\]]+\] ([✔✖] .*)$/.exec(l)?.[1])
    .filter((l): l is string => !!l);
