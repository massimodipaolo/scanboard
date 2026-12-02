/**
 * The findings as SARIF 2.1.0 (<dataDir>/security/findings.sarif), for GitHub code scanning, editors with a SARIF
 * viewer, or another tool: one run, tool "scanboard", the open findings and the suppressed ones (with their reason as
 * an external suppression). Pure, tested in test/sarif.test.ts.
 *
 * - The finding ID is the result's partial fingerprint (`scanboard/v1`), so a viewer follows a finding across runs as
 *   scanboard does.
 * - The rule is the tool's (js/xss, GHSA-…, a gitleaks rule), with GitHub's `security-severity` from the score, or
 *   from the severity when there's no score.
 * - A finding with a file has its location (relative to the repository root, `%SRCROOT%`). Dependency and image
 *   findings have none: SARIF allows that, but GitHub code scanning shows only results with a location.
 */
import { CHECK_LABEL, type SecurityFinding, type Severity, type SuppressionCheck } from './findings.mjs';

const LEVEL: Record<Severity, 'error' | 'warning' | 'note'> = {
  critical: 'error',
  high: 'error',
  medium: 'warning',
  low: 'note',
  note: 'note',
};
/** GitHub buckets security-severity: over 9 critical, 7–8.9 high, 4–6.9 medium, under 4 low */
const SCORE: Record<Severity, number> = { critical: 9.5, high: 8, medium: 5.5, low: 3, note: 0.1 };

export interface SarifLog {
  $schema: string;
  version: '2.1.0';
  runs: {
    tool: { driver: { name: string; version: string; informationUri: string; rules: SarifRule[] } };
    originalUriBaseIds: Record<string, { description: { text: string } }>;
    results: SarifResult[];
  }[];
}
interface SarifRule {
  id: string;
  shortDescription: { text: string };
  helpUri?: string;
  properties: { 'security-severity': string; tags: string[] };
}
interface SarifResult {
  ruleId: string;
  ruleIndex: number;
  level: 'error' | 'warning' | 'note';
  message: { text: string };
  locations?: { physicalLocation: { artifactLocation: { uri: string; uriBaseId: string }; region?: { startLine: number } } }[];
  partialFingerprints: { 'scanboard/v1': string };
  suppressions?: { kind: 'external'; status: 'accepted'; justification: string }[];
  properties: Record<string, unknown>;
}

const webUrl = (u: string | undefined) => (u && /^https?:\/\//i.test(u) ? u : undefined);

export function toSarif(s: SuppressionCheck, version: string): SarifLog {
  const all: { f: SecurityFinding; reason?: string }[] = [
    ...s.open.map((f) => ({ f })),
    ...s.suppressed.map((x) => ({ f: x.finding, reason: x.suppression.reason })),
  ];
  const rules: SarifRule[] = [];
  const index = new Map<string, number>();
  for (const { f } of all) {
    if (index.has(f.rule)) continue;
    index.set(f.rule, rules.length);
    rules.push({
      id: f.rule,
      shortDescription: { text: f.title },
      helpUri: webUrl(f.url),
      properties: { 'security-severity': (f.score ?? SCORE[f.severity]).toFixed(1), tags: ['security', f.check] },
    });
  }
  const results = all.map(({ f, reason }): SarifResult => ({
    ruleId: f.rule,
    ruleIndex: index.get(f.rule)!,
    level: LEVEL[f.severity],
    message: { text: `${f.title} (${f.location}). Fix: ${f.fix}` },
    locations: f.file
      ? [
          {
            physicalLocation: {
              artifactLocation: { uri: f.file.replace(/\\/g, '/'), uriBaseId: '%SRCROOT%' },
              region: f.line ? { startLine: f.line } : undefined,
            },
          },
        ]
      : undefined,
    partialFingerprints: { 'scanboard/v1': f.id },
    suppressions: reason !== undefined ? [{ kind: 'external', status: 'accepted', justification: reason }] : undefined,
    properties: {
      id: f.id,
      check: CHECK_LABEL[f.check],
      severity: f.severity,
      area: f.area,
      location: f.location,
      ...(f.package ? { package: f.package } : {}),
      ...(f.rotate ? { rotate: true } : {}),
    },
  }));
  return {
    $schema: 'https://json.schemastore.org/sarif-2.1.0.json',
    version: '2.1.0',
    runs: [
      {
        tool: { driver: { name: 'scanboard', version, informationUri: 'https://github.com/websolutespa/scanboard', rules } },
        originalUriBaseIds: { '%SRCROOT%': { description: { text: 'The repository root' } } },
        results,
      },
    ],
  };
}
