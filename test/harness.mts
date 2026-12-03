/**
 * Runs scanboard's command scripts (run, doctor, init, gitleaks, semgrep, codeql, sbom-run, cli) inside the test
 * process, so their code counts in the coverage: each script works as soon as it's imported, reads process.argv and
 * ends with process.exit. Here:
 *
 * - the tools it starts are fakes: `fakeTools(handler…)` answers commands by name; any command no handler answers fails
 *   as not found (ENOENT), never the real tool, except git, which runs for real in the temporary repository;
 * - `runScript` imports the script afresh with the given arguments, folder and environment, captures what it prints,
 *   turns process.exit into a result, and puts everything back.
 *
 * Each test file that uses it mocks node:child_process with childProcessMock, before anything imports it:
 *
 *   vi.mock('node:child_process', async (real) => (await import('./harness.mjs')).childProcessMock(await real()));
 */
import type * as ChildProcessModule from 'node:child_process';
import { EventEmitter } from 'node:events';
import { mkdirSync, mkdtempSync, realpathSync, rmSync, writeFileSync } from 'node:fs';
import { createRequire } from 'node:module';
import { tmpdir } from 'node:os';
import { basename, dirname, join } from 'node:path';
import { PassThrough } from 'node:stream';
import { onTestFinished, vi } from 'vitest';

type ChildProcess = typeof ChildProcessModule;

/** A faked command's answer. */
export interface Reply {
  /** exit code (default 0); null with `error` for a command that couldn't start */
  status?: number | null;
  stdout?: string;
  stderr?: string;
  error?: Error;
  /** what the tool does besides answering, before it does: e.g. write the report file a scanner would */
  effect?: () => void;
}

export interface Call {
  cmd: string;
  args: string[];
  cwd?: string;
  env?: NodeJS.ProcessEnv;
}

/** Answers a command, or returns undefined to leave it to the next handler. */
export type Handler = (call: Call) => Reply | undefined;

// one state for every copy of this module: runScript's vi.resetModules makes the mock factory import it afresh, and
// that copy (node:child_process's fake) must answer with the handlers the test gave its own
const state: { handlers: Handler[]; calls: Call[] } = ((globalThis as { __scanboardHarness?: typeof state }).__scanboardHarness ??= {
  handlers: [],
  calls: [],
});

/** The commands the next scripts may run, and what they answer. Resets the recorded calls. */
export function fakeTools(...handlers: Handler[]): void {
  state.handlers = handlers;
  state.calls = [];
}

/** Every command started since fakeTools, git included, in order. */
export const calls = (): Call[] => state.calls;

/** A handler for one command name (basename, without .exe), its arguments matched by a test. */
export const tool =
  (name: string, answer: Reply | ((call: Call) => Reply | undefined), when: (args: string[]) => boolean = () => true): Handler =>
  (call) =>
    commandName(call.cmd) === name && when(call.args) ? (typeof answer === 'function' ? answer(call) : answer) : undefined;

const commandName = (cmd: string) =>
  basename(cmd)
    .replace(/\.(exe|cmd)$/i, '')
    .toLowerCase();

/** On Windows the package managers are started through cmd.exe /d /s /c <tool> …: the tool is the call. */
function unwrap(cmd: string, args: string[]): { cmd: string; args: string[] } {
  if (commandName(cmd) === 'cmd' && args[0] === '/d' && args[1] === '/s' && args[2] === '/c') return { cmd: args[3], args: args.slice(4) };
  return { cmd, args };
}

const NOT_FOUND = (cmd: string): Reply => ({
  status: null,
  error: Object.assign(new Error(`spawn ${cmd} ENOENT`), { code: 'ENOENT' }),
});

function answer(rawCmd: string, rawArgs: readonly string[], opts: { cwd?: string | URL; env?: NodeJS.ProcessEnv } = {}): Reply | 'real' {
  const { cmd, args } = unwrap(rawCmd, [...rawArgs]);
  const call: Call = { cmd, args, cwd: opts.cwd?.toString(), env: opts.env };
  state.calls.push(call);
  for (const h of state.handlers) {
    const r = h(call);
    if (r) return r;
  }
  return commandName(cmd) === 'git' ? 'real' : NOT_FOUND(cmd);
}

/** node:child_process with spawnSync and spawn answered by the fakes (git passed through to the real one). */
export function childProcessMock(real: ChildProcess): ChildProcess {
  const spawnSync = ((cmd: string, args: readonly string[] = [], opts: ChildProcessModule.SpawnSyncOptions = {}) => {
    const a = answer(cmd, args, opts);
    if (a === 'real') return real.spawnSync(cmd, args, opts);
    a.effect?.();
    const text = opts.encoding && opts.encoding !== 'buffer';
    const out = a.stdout ?? '';
    const err = a.stderr ?? '';
    return {
      pid: 0,
      status: a.status === undefined ? 0 : a.status,
      signal: null,
      error: a.error,
      output: [null, text ? out : Buffer.from(out), text ? err : Buffer.from(err)],
      stdout: text ? out : Buffer.from(out),
      stderr: text ? err : Buffer.from(err),
    };
  }) as unknown as ChildProcess['spawnSync'];

  const spawn = ((cmd: string, args: readonly string[] = [], opts: ChildProcessModule.SpawnOptions = {}) => {
    const a = answer(cmd, args, opts);
    if (a === 'real') return real.spawn(cmd, args, opts);
    const child = Object.assign(new EventEmitter(), {
      stdout: new PassThrough(),
      stderr: new PassThrough(),
      stdin: null,
      pid: 0,
      kill: () => true,
      unref: () => undefined,
    });
    setImmediate(() => {
      if (a.error) {
        child.emit('error', a.error);
        return;
      }
      a.effect?.();
      const status = a.status === undefined ? 0 : a.status;
      // end the streams, and close once they're read: as a real child, whose 'close' follows its output
      let open = 2;
      const closed = () => {
        if (--open === 0) {
          child.emit('exit', status, null);
          child.emit('close', status, null);
        }
      };
      child.stdout.on('end', closed);
      child.stderr.on('end', closed);
      child.stdout.end(a.stdout ?? '');
      child.stderr.end(a.stderr ?? '');
      // nobody reading a stream: it never ends on its own
      child.stdout.resume();
      child.stderr.resume();
    });
    return child;
  }) as unknown as ChildProcess['spawn'];

  return { ...real, spawnSync, spawn, default: { ...real, spawnSync, spawn } } as ChildProcess;
}

/** process.exit, turned into an error that runScript catches. */
export class Exit extends Error {
  constructor(readonly code: number) {
    super(`process.exit(${code})`);
  }
}

export interface Ran {
  /** process.exit's code; undefined when the script ended without calling it */
  code: number | undefined;
  /** console.log and process.stdout, joined */
  out: string;
  /** console.error, console.warn and process.stderr, joined */
  err: string;
  /** the process 'exit' listeners the script added: already run once, as the process ending would, then removed */
  onExit: Listener[];
  /** its SIGINT listeners: removed, not run */
  onSigint: Listener[];
}
type Listener = (...args: unknown[]) => void;

/**
 * Imports a script (src/<name>.mts) afresh, as `scanboard <argv…>` started in `cwd` would run it. process.argv is
 * [node, scanboard, ...argv]: init's and sbom's own arguments come after their command (`['init', '--skill']`), run's
 * straight away (`['audit', '--fail-on', 'high']`).
 */
export async function runScript(
  script: string,
  o: { cwd: string; argv?: string[]; env?: Record<string, string | undefined> },
): Promise<Ran> {
  const out: string[] = [];
  const err: string[] = [];
  const saved = { argv: process.argv, cwd: process.cwd(), env: { ...process.env } };
  const text = (args: unknown[]) => args.map((a) => (typeof a === 'string' ? a : String(a))).join(' ');
  const spies = [
    vi.spyOn(console, 'log').mockImplementation((...a: unknown[]) => void out.push(text(a))),
    vi.spyOn(console, 'info').mockImplementation((...a: unknown[]) => void out.push(text(a))),
    vi.spyOn(console, 'error').mockImplementation((...a: unknown[]) => void err.push(text(a))),
    vi.spyOn(console, 'warn').mockImplementation((...a: unknown[]) => void err.push(text(a))),
    vi.spyOn(process.stdout, 'write').mockImplementation((chunk: string | Uint8Array) => (out.push(chunk.toString()), true)),
    vi.spyOn(process.stderr, 'write').mockImplementation((chunk: string | Uint8Array) => (err.push(chunk.toString()), true)),
    vi.spyOn(process, 'exit').mockImplementation(((code?: number) => {
      throw new Exit(code ?? 0);
    }) as typeof process.exit),
  ];
  process.argv = [process.execPath, join(process.cwd(), 'dist', 'cli.mjs'), ...(o.argv ?? [])];
  for (const [k, v] of Object.entries(o.env ?? {})) {
    if (v === undefined) delete process.env[k];
    else process.env[k] = v;
  }
  process.chdir(o.cwd);
  const before = { exit: process.listeners('exit') as Listener[], SIGINT: process.listeners('SIGINT') as Listener[] };
  const added = (event: 'exit' | 'SIGINT') =>
    ((event === 'exit' ? process.listeners('exit') : process.listeners('SIGINT')) as Listener[]).filter((l) => !before[event].includes(l));
  vi.resetModules();
  let code: number | undefined;
  let onExit: Listener[] = [];
  let onSigint: Listener[] = [];
  try {
    await import(`../src/${script}.mts`);
  } catch (e) {
    if (e instanceof Exit) code = e.code;
    else throw e;
  } finally {
    // the process ending: what the script left for it runs (a lock removed…), still in its folder and captured
    onExit = added('exit');
    onSigint = added('SIGINT');
    for (const l of onExit) process.removeListener('exit', l);
    for (const l of onSigint) process.removeListener('SIGINT', l);
    for (const l of onExit) {
      try {
        l(code ?? 0);
      } catch (e) {
        if (!(e instanceof Exit)) throw e;
      }
    }
    process.chdir(saved.cwd);
    process.argv = saved.argv;
    for (const k of Object.keys(process.env)) if (!(k in saved.env)) delete process.env[k];
    Object.assign(process.env, saved.env);
    for (const s of spies) s.mockRestore();
  }
  return { code, out: out.join('\n'), err: err.join('\n'), onExit, onSigint };
}

/** A temporary folder with these files (a path → its text), deleted when the test ends (call it inside a test). Its real path: no 8.3 short names. */
export function tempDir(files: Record<string, string> = {}): string {
  const dir = realpathSync.native(mkdtempSync(join(tmpdir(), 'scanboard-test-')));
  onTestFinished(() => rmSync(dir, { recursive: true, force: true }));
  for (const [path, content] of Object.entries(files)) {
    mkdirSync(dirname(join(dir, path)), { recursive: true });
    writeFileSync(join(dir, path), content);
  }
  return dir;
}

/** tempDir, made a git repository with one commit of every file (git runs for real). */
export function tempRepo(files: Record<string, string> = {}): string {
  const dir = tempDir(files);
  const git = (...args: string[]) => {
    const r = spawnSyncReal('git', ['-c', 'user.name=t', '-c', 'user.email=t@example.invalid', ...args], dir);
    if (r !== 0) throw new Error(`git ${args.join(' ')} failed in ${dir}`);
  };
  git('init', '-q', '-b', 'main');
  git('add', '-A');
  git('commit', '-q', '--allow-empty', '-m', 'test');
  return dir;
}

// the real spawnSync, whatever the test file mocks (vi.mock replaces imports, not require): tempRepo's git isn't a call
const realChildProcess = createRequire(import.meta.url)('node:child_process') as ChildProcess;
const spawnSyncReal = (cmd: string, args: string[], cwd: string) => realChildProcess.spawnSync(cmd, args, { cwd, stdio: 'ignore' }).status;
