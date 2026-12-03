/**
 * Finding the CodeQL CLI (src/codeql-cli.mts): $CODEQL, then the PATH (where.exe on Windows, which elsewhere), then the
 * usual install folders; and the crowded install folder that makes every command slow. The commands are faked
 * (test/harness.mts); the platform is switched per test.
 */
import { mkdirSync, symlinkSync, writeFileSync } from 'node:fs';
import { join } from 'node:path';
import { afterEach, describe, expect, it, vi } from 'vitest';
import { CODEQL_NOT_FOUND, crowdedAdvice, crowdedInstall, locateCodeql } from '../src/codeql-cli.mjs';
import { calls, fakeTools, tempDir, tool } from './harness.mjs';

vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));

const realPlatform = process.platform;
const setPlatform = (p: NodeJS.Platform) => Object.defineProperty(process, 'platform', { value: p, configurable: true });
afterEach(() => {
  setPlatform(realPlatform);
  vi.unstubAllEnvs();
});

/** An empty file at dir/...parts, its folders made. */
const touch = (dir: string, ...parts: string[]) => {
  const path = join(dir, ...parts);
  mkdirSync(join(path, '..'), { recursive: true });
  writeFileSync(path, '');
  return path;
};

describe('locateCodeql', () => {
  it('$CODEQL first, nothing started', () => {
    vi.stubEnv('CODEQL', 'C:\\tools\\codeql\\codeql.exe');
    fakeTools();
    expect(locateCodeql()).toBe('C:\\tools\\codeql\\codeql.exe');
    expect(calls()).toEqual([]);
  });

  describe('on Windows', () => {
    it('the first codeql.exe where.exe finds on the PATH', () => {
      setPlatform('win32');
      vi.stubEnv('CODEQL', '');
      fakeTools(tool('where', { stdout: 'D:\\cq\\codeql\\codeql.exe\r\nE:\\other\\codeql.exe\r\n' }));
      expect(locateCodeql()).toBe('D:\\cq\\codeql\\codeql.exe');
      expect(calls().map((c) => [c.cmd, c.args])).toEqual([['where.exe', ['codeql.exe']]]);
    });

    it('none on the PATH: %LOCALAPPDATA%\\codeql-home\\codeql, then %LOCALAPPDATA%\\codeql', () => {
      setPlatform('win32');
      vi.stubEnv('CODEQL', '');
      const local = tempDir();
      vi.stubEnv('LOCALAPPDATA', local);
      fakeTools(tool('where', { status: 1, stderr: 'INFO: Could not find files' }));
      expect(locateCodeql()).toBeUndefined();

      const legacy = touch(local, 'codeql', 'codeql.exe');
      expect(locateCodeql()).toBe(legacy);
      const home = touch(local, 'codeql-home', 'codeql', 'codeql.exe');
      expect(locateCodeql()).toBe(home);
    });

    it('where.exe not there and no LOCALAPPDATA: none', () => {
      setPlatform('win32');
      vi.stubEnv('CODEQL', '');
      vi.stubEnv('LOCALAPPDATA', '');
      fakeTools();
      expect(locateCodeql()).toBeUndefined();
    });

    it('where.exe answering an empty line: the install folders', () => {
      setPlatform('win32');
      vi.stubEnv('CODEQL', '');
      const local = tempDir();
      vi.stubEnv('LOCALAPPDATA', local);
      const exe = touch(local, 'codeql', 'codeql.exe');
      fakeTools(tool('where', { stdout: '\r\n' }));
      expect(locateCodeql()).toBe(exe);
    });
  });

  describe('elsewhere', () => {
    it('which codeql, the symlink followed to the install folder', () => {
      setPlatform('linux');
      vi.stubEnv('CODEQL', '');
      const dir = tempDir();
      const real = touch(dir, 'codeql-home', 'codeql', 'codeql');
      const link = join(dir, 'bin-codeql');
      let linked = true;
      try {
        symlinkSync(real, link);
      } catch {
        linked = false; // Windows without the right to make symlinks
      }
      fakeTools(tool('which', { stdout: `${linked ? link : real}\n` }));
      expect(locateCodeql()).toBe(real);
      expect(calls().map((c) => [c.cmd, c.args])).toEqual([['which', ['codeql']]]);
    });

    it('which naming a path that cannot be resolved: that path as is', () => {
      setPlatform('linux');
      vi.stubEnv('CODEQL', '');
      const missing = join(tempDir(), 'gone', 'codeql');
      fakeTools(tool('which', { stdout: `${missing}\n` }));
      expect(locateCodeql()).toBe(missing);
    });

    it('none on the PATH: ~/.local/share/codeql-home, then ~/codeql-home, else none', () => {
      setPlatform('darwin');
      vi.stubEnv('CODEQL', '');
      const home = tempDir();
      vi.stubEnv('HOME', home);
      fakeTools(tool('which', { status: 1 }));
      expect(locateCodeql()).toBeUndefined();

      const old = touch(home, 'codeql-home', 'codeql', 'codeql');
      expect(locateCodeql()).toBe(old);
      const share = touch(home, '.local', 'share', 'codeql-home', 'codeql', 'codeql');
      expect(locateCodeql()).toBe(share);

      vi.stubEnv('HOME', '');
      expect(locateCodeql()).toBeUndefined();
    });
  });

  it('the message when none is found says where to install it and about CODEQL', () => {
    expect(CODEQL_NOT_FOUND).toMatch(/codeql-home\\codeql/);
    expect(CODEQL_NOT_FOUND).toMatch(/set CODEQL to the executable/);
  });
});

describe('crowdedInstall', () => {
  it('a bare name: its folder is unknown', () => {
    expect(crowdedInstall('codeql')).toBeUndefined();
  });

  it('more than 3 other entries next to the install folder: crowded, with the advice', () => {
    const parent = tempDir();
    for (const n of ['Temp', 'pnpm', 'npm-cache', 'Microsoft', 'codeql']) mkdirSync(join(parent, n));
    const cli = join(parent, 'codeql', 'codeql.exe');
    const c = crowdedInstall(cli);
    expect(c).toEqual({ dist: join(parent, 'codeql'), parent, others: 4 });
    expect(crowdedAdvice(c!)).toBe(
      `${parent} holds 4 other entries, and CodeQL searches all of them for packs on every command: ` +
        `move ${join(parent, 'codeql')} into a folder of its own (e.g. ${join(parent, 'codeql-home', 'codeql')}) and update the PATH, to save many minutes`,
    );
  });

  it('3 others or fewer: fine', () => {
    const parent = tempDir();
    for (const n of ['a', 'b', 'c', 'codeql']) mkdirSync(join(parent, n));
    expect(crowdedInstall(join(parent, 'codeql', 'codeql'))).toBeUndefined();
  });

  it('a parent folder that does not exist: not crowded', () => {
    expect(crowdedInstall(join(tempDir(), 'none', 'codeql', 'codeql'))).toBeUndefined();
  });
});
