/**
 * Yarn projects (yarn.lock), audited by the yarn the project uses (its packageManager field, or its yarnPath), which
 * asks the npm registry, as npm and pnpm do: the same advisory and package get the same finding ID.
 *
 * - Yarn 1: `yarn audit --json`, one line per advisory and dependency path (npm 6's advisory, the one pnpm's report
 *   has) plus a summary line, which a report must end with. Its `dev` flag is always false: the production run
 *   (`--groups dependencies optionalDependencies`) tells them apart.
 * - Yarn 2 and 3: `yarn npm audit --json`, npm 6's report as a whole, as pnpm's.
 * - Yarn 4: `yarn npm audit --json`, one line per package and advisory (the registry's bulk format), nothing at all
 *   when clean; the production run is `--environment production`. Who pulls a package in comes from yarn.lock.
 *
 * Both paths formats ("express>qs" from yarn, ". > express > qs" from pnpm) become pnpm's. Pure, tested in
 * test/yarn.test.ts on reports recorded from yarn 1.22, 3.8 and 4.19.
 */
import type { AuditAdvisory, AuditReport, BulkAdvisory } from './findings.mjs';

/** "express>body-parser" (yarn) → ". > express > body-parser" (pnpm); pnpm's own paths unchanged */
const pnpmPath = (path: string) => (path.startsWith('.') ? path : `. > ${path.split('>').join(' > ')}`);

function withPnpmPaths(a: AuditAdvisory): AuditAdvisory {
  return { ...a, findings: (a.findings ?? []).map((f) => ({ ...f, paths: f.paths.map(pnpmPath) })) };
}

/** Yarn 1's lines as pnpm's report, or why they aren't one: an error or a cut-off output never reads as clean. */
export function yarnClassicReport(output: string): AuditReport | string {
  const advisories: Record<string, AuditAdvisory> = {};
  let summary = false;
  const errors: string[] = [];
  for (const line of output.split(/\r?\n/)) {
    if (!line.trim().startsWith('{')) continue;
    let entry: { type?: string; data?: unknown };
    try {
      entry = JSON.parse(line) as { type?: string; data?: unknown };
    } catch {
      continue;
    }
    if (entry.type === 'auditSummary') summary = true;
    else if (entry.type === 'error') errors.push(String(entry.data));
    else if (entry.type === 'auditAdvisory') {
      const a = (entry.data as { advisory?: AuditAdvisory })?.advisory;
      // one line per path, each with the advisory's every finding: once is enough
      if (a && typeof a.id === 'number' && a.module_name) advisories[String(a.id)] ??= withPnpmPaths(a);
    }
  }
  if (errors.length) return errors.join(' / ');
  if (!summary) return 'no audit summary in the output';
  return { advisories };
}

/** Yarn 2 and 3's report: npm 6's, as pnpm's, with yarn's paths. */
export function yarnNpm6Report(report: unknown): AuditReport | string {
  if (typeof report !== 'object' || report === null || Array.isArray(report)) return 'not a JSON object';
  const r = report as AuditReport & { metadata?: unknown };
  if (!('advisories' in r) && !('metadata' in r)) return `no "advisories" (keys: ${Object.keys(r).join(', ') || 'none'})`;
  return { advisories: Object.fromEntries(Object.entries(r.advisories ?? {}).map(([k, a]) => [k, withPnpmPaths(a)])) };
}

export interface YarnBerryEntry {
  value: string;
  children: {
    ID: number | string;
    Issue: string;
    URL?: string;
    Severity: string;
    'Vulnerable Versions'?: string;
    'Tree Versions'?: string[];
    Dependents?: string[];
  };
}

/** Yarn 4's lines, or why they aren't a report. `status`: its exit code (0 clean, 1 vulnerabilities found). */
export function yarnBerryAdvisories(output: string, status: number | null): BulkAdvisory[] | string {
  const found: BulkAdvisory[] = [];
  for (const line of output.split(/\r?\n/)) {
    if (!line.trim().startsWith('{')) continue;
    let e: YarnBerryEntry;
    try {
      e = JSON.parse(line) as YarnBerryEntry;
    } catch {
      continue;
    }
    const c = e?.children;
    if (typeof e?.value !== 'string' || !c || c.ID === undefined) continue;
    found.push({
      name: e.value,
      id: c.ID,
      url: c.URL,
      title: c.Issue,
      severity: c.Severity,
      range: c['Vulnerable Versions'],
      versions: c['Tree Versions'] ?? [],
      dependents: (c.Dependents ?? []).map(descriptorName),
    });
  }
  // clean: no output and exit 0; vulnerabilities: lines and exit 1; anything else is a failure
  if (!found.length && status !== 0) return `no advisories and exit ${status}`;
  return found;
}

/** "@scope/name@npm:^1.2.0" or "shop-api@workspace:." → its package name */
export function descriptorName(descriptor: string): string {
  const at = descriptor.indexOf('@', 1);
  return at > 0 ? descriptor.slice(0, at) : descriptor;
}

/**
 * Yarn 2+'s yarn.lock (YAML, one entry per resolved package): package name → the names of the packages that depend
 * on it, and the workspaces' own dependencies (`shop-api@workspace:.` lists the project's). Yarn 1's lockfile isn't
 * read: its audit gives the whole paths.
 */
export function yarnBerryGraph(lock: string): { parents: Map<string, Set<string>>; direct: Set<string> } {
  const parents = new Map<string, Set<string>>();
  const workspaces = new Set<string>();
  let current: string | undefined;
  let inDeps = false;
  for (const line of lock.split(/\r?\n/)) {
    if (!line.trim() || line.trimStart().startsWith('#')) continue;
    const indent = line.length - line.trimStart().length;
    if (indent === 0) {
      // "express@npm:4.17.1":  or  "a@npm:^1.0.0, a@npm:^1.1.0":
      const key = line.replace(/:\s*$/, '').replace(/^"|"$/g, '');
      const first = key.split(',')[0].trim();
      current = key === '__metadata' ? undefined : descriptorName(first);
      if (current && first.slice(current.length).startsWith('@workspace:')) workspaces.add(current);
      inDeps = false;
    } else if (indent === 2) inDeps = /^\s{2}(dependencies|optionalDependencies|peerDependencies):\s*$/.test(line);
    else if (indent === 4 && inDeps && current) {
      const m = /^\s{4}"?((?:@[^/"\s]+\/)?[^:"\s]+)"?:/.exec(line);
      if (m) {
        if (!parents.has(m[1])) parents.set(m[1], new Set());
        parents.get(m[1])!.add(current);
      }
    }
  }
  const direct = new Set([...parents].filter(([, by]) => [...by].some((p) => workspaces.has(p))).map(([name]) => name));
  return { parents, direct };
}
