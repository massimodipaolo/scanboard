/**
 * Bun projects (bun.lock), audited by `bun audit --json` (bun 1.2.15 or later), which asks the npm registry's bulk
 * endpoint as npm does: the same advisory and package get the same finding ID. Its report is that endpoint's answer,
 * package name → advisories (`{}` when clean), without installed versions: those, and who pulls each package in,
 * come from bun.lock. The production run is `bun audit --json --prod`.
 *
 * bun.lock is JSON with trailing commas: "packages" maps a path ("body-parser/qs" for a nested copy) to
 * [ "name@version", registry, { dependencies, optionalDependencies, peerDependencies }, integrity ]. The older binary
 * bun.lockb can't be read: the findings then go without versions. Pure, tested in test/bun.test.ts on output
 * recorded from bun 1.4.
 */
import { parseRange, satisfies, versionParts } from './eol.mjs';
import type { BulkAdvisory } from './findings.mjs';

interface BunAdvisory {
  id: number;
  url?: string;
  title: string;
  severity: string;
  vulnerable_versions?: string;
  cwe?: string[];
  cvss?: { score?: number };
}

export interface BunLock {
  workspaces?: Record<string, { name?: string } & Partial<Record<DependencyField, Record<string, string>>>>;
  packages?: Record<string, [string, ...unknown[]]>;
}
type DependencyField = 'dependencies' | 'devDependencies' | 'optionalDependencies' | 'peerDependencies';

/** The report, or why it isn't one: an error or another shape must never read as clean. */
export function checkBunReport(report: unknown): Record<string, BunAdvisory[]> | string {
  if (typeof report !== 'object' || report === null || Array.isArray(report)) return 'not a JSON object';
  for (const [name, list] of Object.entries(report)) if (!Array.isArray(list)) return `"${name}" is not a list of advisories`;
  return report as Record<string, BunAdvisory[]>;
}

/** bun.lock's text as an object: JSON once the trailing commas (outside strings) are gone. */
export function parseBunLock(text: string): BunLock {
  let out = '';
  let inString = false;
  for (let i = 0; i < text.length; i++) {
    const ch = text[i];
    if (inString) {
      out += ch;
      if (ch === '\\') out += text[++i] ?? '';
      else if (ch === '"') inString = false;
      continue;
    }
    if (ch === '"') inString = true;
    else if (ch === ',') {
      const next = /\S/.exec(text.slice(i + 1));
      if (next && (next[0] === '}' || next[0] === ']')) continue;
    }
    out += ch;
  }
  return JSON.parse(out) as BunLock;
}

/** "@scope/name@1.2.3" → [name, version] */
function resolution(id: string): [string, string] {
  const at = id.lastIndexOf('@');
  return at > 0 ? [id.slice(0, at), id.slice(at + 1)] : [id, ''];
}

/** What bun.lock says: each package's versions and parents, and the workspaces' own dependencies. */
export function bunLockGraph(lock: BunLock | undefined): {
  versions: Map<string, Set<string>>;
  parents: Map<string, Set<string>>;
  direct: Set<string>;
} {
  const versions = new Map<string, Set<string>>();
  const parents = new Map<string, Set<string>>();
  const direct = new Set<string>();
  const add = (m: Map<string, Set<string>>, k: string, v: string) => {
    if (!m.has(k)) m.set(k, new Set());
    m.get(k)!.add(v);
  };
  const fields: DependencyField[] = ['dependencies', 'devDependencies', 'optionalDependencies', 'peerDependencies'];
  for (const ws of Object.values(lock?.workspaces ?? {})) for (const f of fields) for (const d of Object.keys(ws[f] ?? {})) direct.add(d);
  for (const entry of Object.values(lock?.packages ?? {})) {
    if (!Array.isArray(entry) || typeof entry[0] !== 'string') continue;
    const [name, version] = resolution(entry[0]);
    if (version && !version.startsWith('workspace:')) add(versions, name, version);
    const meta = entry.find((x, i) => i > 0 && typeof x === 'object' && x !== null && !Array.isArray(x)) as
      Partial<Record<DependencyField, Record<string, string>>> | undefined;
    for (const f of fields) for (const d of Object.keys(meta?.[f] ?? {})) add(parents, d, name);
  }
  return { versions, parents, direct };
}

/** bun's report as advisories, with the installed versions the advisory's range takes in (all of them, unparsable). */
export function bunAdvisories(report: Record<string, BunAdvisory[]>, graph: ReturnType<typeof bunLockGraph>): BulkAdvisory[] {
  return Object.entries(report).flatMap(([name, list]) =>
    list.map((a): BulkAdvisory => {
      const installed = [...(graph.versions.get(name) ?? [])];
      const range = a.vulnerable_versions ? parseRange(a.vulnerable_versions, 'npm') : undefined;
      const affected = range
        ? installed.filter((v) => {
            const parts = versionParts(v);
            return !!parts && satisfies(parts, range);
          })
        : installed;
      return {
        name,
        id: a.id,
        url: a.url,
        title: a.title,
        severity: a.severity,
        range: a.vulnerable_versions,
        cvss: a.cvss?.score || undefined,
        cwe: a.cwe,
        versions: affected.length ? affected : installed,
        dependents: [...(graph.parents.get(name) ?? [])],
      };
    }),
  );
}
