/**
 * The CodeQL report's code snippets (src/codeql-report.mts): read from the file on disk when the SARIF has none, but
 * only inside the repository, whatever path the SARIF file gives.
 */
import { mkdirSync, mkdtempSync, rmSync, writeFileSync } from 'node:fs';
import { tmpdir } from 'node:os';
import { join, resolve } from 'node:path';
import { afterAll, describe, expect, it } from 'vitest';
import { insideRoot, loadFindings } from '../src/codeql-report.mjs';

const base = mkdtempSync(join(tmpdir(), 'scanboard-codeql-report-'));
const root = join(base, 'repo');
afterAll(() => rmSync(base, { recursive: true, force: true }));

describe('insideRoot', () => {
  it('a path inside the root: resolved', () => {
    expect(insideRoot(root, 'src/app.ts')).toBe(resolve(root, 'src/app.ts'));
    expect(insideRoot(root, 'src/../app.ts')).toBe(resolve(root, 'app.ts'));
    expect(insideRoot(root, '..app.ts')).toBe(resolve(root, '..app.ts')); // a name starting with two dots
  });

  it('a path leaving the root, or the root itself: undefined', () => {
    expect(insideRoot(root, '../outside.txt')).toBeUndefined();
    expect(insideRoot(root, 'src/../../outside.txt')).toBeUndefined();
    expect(insideRoot(root, resolve(base, 'outside.txt'))).toBeUndefined();
    expect(insideRoot(root, '.')).toBeUndefined();
  });
});

describe('loadFindings: snippets from disk', () => {
  it('reads a file inside the repository, never one outside it', () => {
    mkdirSync(join(root, 'src'), { recursive: true });
    writeFileSync(join(root, 'src', 'app.ts'), 'const a = 1;\nconst b = req.query.x;\nconst c = 3;\n');
    writeFileSync(join(base, 'outside.txt'), 'SECRET=1\n');
    const result = (uri: string) => ({
      ruleId: 'js/test',
      message: { text: 'a finding' },
      locations: [{ physicalLocation: { artifactLocation: { uri }, region: { startLine: 1 } } }],
    });
    const sarifPath = join(base, 'results.sarif');
    writeFileSync(
      sarifPath,
      JSON.stringify({
        runs: [
          {
            tool: { driver: { rules: [{ id: 'js/test' }] } },
            results: [result('src/app.ts'), result('../outside.txt'), result(join(base, 'outside.txt'))],
          },
        ],
      }),
    );

    const { findings } = loadFindings(sarifPath, root)!;
    const byFile = new Map(findings.map((f) => [f.loc!.file, f]));
    expect(byFile.get('src/app.ts')!.snippet?.lines).toContain('const b = req.query.x;');
    expect(byFile.get('../outside.txt')!.snippet).toBeUndefined();
    expect(byFile.get(join(base, 'outside.txt'))!.snippet).toBeUndefined();
    expect(JSON.stringify(findings)).not.toContain('SECRET');
  });
});
