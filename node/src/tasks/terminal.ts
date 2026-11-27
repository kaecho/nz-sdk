import { spawn, type ChildProcess } from 'node:child_process';
import fs from 'node:fs';
import path from 'node:path';
import type * as grpc from '@grpc/grpc-js';
import type { NezhaServiceClient } from '../proto.js';
import type { Logger, ResolvedAgentConfig, TaskRequest } from '../types.js';
import { getFieldCI, IOStreamSession } from './iostream.js';

const PTY_CHUNK_SIZE = 32 * 1024;
const DEFAULT_COLS = 80;
const DEFAULT_ROWS = 24;

interface PtyProcess {
  write(data: Buffer): void;
  resize(cols: number, rows: number): void;
  kill(): void;
  onData(cb: (chunk: Buffer) => void): void;
  onExit(cb: (err?: Error) => void): void;
}

function findExecutableInPath(name: string): string | null {
  const pathEnv = process.env.PATH ?? '';
  const sep = process.platform === 'win32' ? ';' : ':';
  for (const dir of pathEnv.split(sep)) {
    if (!dir) continue;
    const candidate = path.join(dir, name);
    try {
      fs.accessSync(candidate, fs.constants.X_OK);
      return candidate;
    } catch {
      // keep looking
    }
  }
  return null;
}

function selectDefaultShell(): string {
  if (process.platform === 'win32') {
    return process.env.ComSpec || 'cmd.exe';
  }
  for (const candidate of ['zsh', 'fish', 'bash', 'sh']) {
    const resolved = findExecutableInPath(candidate);
    if (resolved) return resolved;
  }
  return '/bin/sh';
}

function buildTerminalEnv(): Record<string, string> {
  const env: Record<string, string> = {};
  for (const [k, v] of Object.entries(process.env)) {
    if (v !== undefined) env[k] = v;
  }
  env.TERM = 'xterm-256color';
  env.COLORTERM = 'truecolor';
  env.TERM_PROGRAM = 'Nezha';
  return env;
}

interface NodePtyModule {
  spawn(
    file: string,
    args: string[],
    options: {
      name?: string;
      cols?: number;
      rows?: number;
      cwd?: string;
      env?: Record<string, string>;
    }
  ): {
    write(data: string): void;
    resize(cols: number, rows: number): void;
    kill(): void;
    onData(cb: (data: string) => void): void;
    onExit(cb: (e: { exitCode: number; signal?: number }) => void): void;
  };
}

async function trySpawnNodePty(
  shell: string,
  env: Record<string, string>
): Promise<PtyProcess | null> {
  try {
    // Dynamic runtime import so node-pty is strictly optional and never required at build/install time
    const modName = 'node-pty';
    const mod = (await import(/* @vite-ignore */ modName)) as unknown as {
      spawn?: NodePtyModule['spawn'];
      default?: NodePtyModule;
    };
    const ptyApi: NodePtyModule | undefined =
      typeof mod.spawn === 'function' ? (mod as NodePtyModule) : mod.default;
    if (!ptyApi || typeof ptyApi.spawn !== 'function') {
      return null;
    }
    const term = ptyApi.spawn(shell, [], {
      name: 'xterm-256color',
      cols: DEFAULT_COLS,
      rows: DEFAULT_ROWS,
      cwd: process.env.HOME || process.cwd(),
      env,
    });
    return {
      write(data: Buffer) {
        term.write(data.toString('utf8'));
      },
      resize(cols: number, rows: number) {
        try {
          term.resize(cols, rows);
        } catch {
          // ignore invalid resize
        }
      },
      kill() {
        try {
          term.kill();
        } catch {
          // ignore
        }
      },
      onData(cb) {
        term.onData((str) => cb(Buffer.from(str, 'utf8')));
      },
      onExit(cb) {
        term.onExit(() => cb());
      },
    };
  } catch {
    return null;
  }
}

const PYTHON_PTY_BRIDGE = `
import fcntl, os, pty, select, signal, struct, sys, termios

shell = sys.argv[1]
cols = int(sys.argv[2])
rows = int(sys.argv[3])

pid, master_fd = pty.fork()
if pid == 0:
    os.execv(shell, [shell])
    os._exit(127)

def set_winsize(c, r):
    try:
        fcntl.ioctl(master_fd, termios.TIOCSWINSZ, struct.pack('HHHH', r, c, 0, 0))
        os.kill(pid, signal.SIGWINCH)
    except OSError:
        pass

set_winsize(cols, rows)

stdin_fd = 0
stdout_fd = 1
ctrl_fd = 3
ctrl_buf = b''
watch = [master_fd, stdin_fd, ctrl_fd]

try:
    while True:
        rlist, _, _ = select.select(watch, [], [], 0.25)
        if master_fd in rlist:
            try:
                data = os.read(master_fd, 32768)
            except OSError:
                break
            if not data:
                break
            os.write(stdout_fd, data)
        if stdin_fd in rlist:
            try:
                data = os.read(stdin_fd, 32768)
            except OSError:
                break
            if not data:
                break
            os.write(master_fd, data)
        if ctrl_fd in rlist:
            try:
                chunk = os.read(ctrl_fd, 1024)
            except OSError:
                watch.remove(ctrl_fd)
                chunk = b''
            if not chunk:
                if ctrl_fd in watch:
                    watch.remove(ctrl_fd)
            else:
                ctrl_buf += chunk
                while b'\\n' in ctrl_buf:
                    line, ctrl_buf = ctrl_buf.split(b'\\n', 1)
                    parts = line.decode('ascii', 'ignore').strip().split(',')
                    if len(parts) == 2:
                        try:
                            set_winsize(int(parts[0]), int(parts[1]))
                        except ValueError:
                            pass
        wpid, _ = os.waitpid(pid, os.WNOHANG)
        if wpid == pid:
            break
finally:
    try:
        os.close(master_fd)
    except OSError:
        pass
    try:
        os.kill(pid, signal.SIGHUP)
    except OSError:
        pass
    try:
        os.waitpid(pid, 0)
    except OSError:
        pass
`;

function trySpawnPythonPty(
  shell: string,
  env: Record<string, string>
): PtyProcess | null {
  if (process.platform === 'win32') return null;
  const pythonBin = findExecutableInPath('python3');
  if (!pythonBin) return null;

  const child = spawn(
    pythonBin,
    ['-u', '-c', PYTHON_PTY_BRIDGE, shell, String(DEFAULT_COLS), String(DEFAULT_ROWS)],
    {
      cwd: process.env.HOME || process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'ignore', 'pipe'],
    }
  );

  const ctrlStream = child.stdio[3] as NodeJS.WritableStream | null;
  ctrlStream?.on('error', () => {});
  child.stdin?.on('error', () => {});

  return {
    write(data: Buffer) {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(data);
      }
    },
    resize(cols: number, rows: number) {
      if (ctrlStream && 'writable' in ctrlStream && ctrlStream.writable) {
        ctrlStream.write(`${cols},${rows}\n`);
      }
    },
    kill() {
      try {
        child.kill('SIGHUP');
      } catch {
        // ignore
      }
      setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }, 500).unref();
    },
    onData(cb) {
      child.stdout?.on('data', (chunk: Buffer) => cb(chunk));
    },
    onExit(cb) {
      let called = false;
      const done = (err?: Error) => {
        if (called) return;
        called = true;
        cb(err);
      };
      child.on('error', (err) => done(err));
      child.on('close', () => done());
    },
  };
}

function spawnFallbackShell(shell: string, env: Record<string, string>): PtyProcess {
  let child: ChildProcess;
  const scriptBin = process.platform !== 'win32' ? findExecutableInPath('script') : null;

  if (scriptBin && process.platform === 'linux') {
    child = spawn(scriptBin, ['-qfc', shell, '/dev/null'], {
      cwd: process.env.HOME || process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } else if (scriptBin && process.platform === 'darwin') {
    child = spawn(scriptBin, ['-q', '/dev/null', shell], {
      cwd: process.env.HOME || process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  } else {
    child = spawn(shell, [], {
      cwd: process.env.HOME || process.cwd(),
      env,
      stdio: ['pipe', 'pipe', 'pipe'],
    });
  }

  child.stdin?.on('error', () => {});

  return {
    write(data: Buffer) {
      if (child.stdin && !child.stdin.destroyed) {
        child.stdin.write(data);
      }
    },
    resize() {
      // Pipe fallback does not support TIOCSWINSZ
    },
    kill() {
      try {
        child.kill('SIGTERM');
      } catch {
        // ignore
      }
      setTimeout(() => {
        try {
          child.kill('SIGKILL');
        } catch {
          // ignore
        }
      }, 500).unref();
    },
    onData(cb) {
      child.stdout?.on('data', (chunk: Buffer) => cb(chunk));
      child.stderr?.on('data', (chunk: Buffer) => cb(chunk));
    },
    onExit(cb) {
      let called = false;
      const done = (err?: Error) => {
        if (called) return;
        called = true;
        cb(err);
      };
      child.on('error', (err) => done(err));
      child.on('close', () => done());
    },
  };
}

async function createPtyProcess(): Promise<PtyProcess> {
  const shell = selectDefaultShell();
  const env = buildTerminalEnv();

  const nodePty = await trySpawnNodePty(shell, env);
  if (nodePty) return nodePty;

  const pyPty = trySpawnPythonPty(shell, env);
  if (pyPty) return pyPty;

  return spawnFallbackShell(shell, env);
}

export interface IOStreamTaskDeps {
  client: NezhaServiceClient;
  createMetadata: () => grpc.Metadata;
  signal: AbortSignal;
  logger?: Logger;
  keepaliveIntervalMs?: number;
}

export async function handleTerminalGRPC(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  deps: IOStreamTaskDeps
): Promise<void> {
  if (config.disable_command_execute) {
    return;
  }

  let streamId = '';
  try {
    const parsed = JSON.parse(task.data) as Record<string, unknown>;
    const rawId = getFieldCI(parsed, 'StreamID', 'stream_id', 'streamId');
    if (typeof rawId === 'string') streamId = rawId.trim();
  } catch {
    return;
  }
  if (!streamId) return;

  const grpcStream = deps.client.IOStream(deps.createMetadata());
  const session = new IOStreamSession(grpcStream, streamId, {
    keepaliveIntervalMs: deps.keepaliveIntervalMs,
  });

  let pty: PtyProcess | null = null;
  let localStopping = false;

  const onAbort = () => {
    localStopping = true;
    pty?.kill();
    session.abort();
  };
  if (deps.signal.aborted) {
    session.abort();
    return;
  }
  deps.signal.addEventListener('abort', onAbort, { once: true });

  try {
    await session.attach(true);
    pty = await createPtyProcess();

    const ptyClosed = new Promise<void>((resolve) => {
      pty!.onData((chunk) => {
        // Send raw PTY stdout in <= 32 KiB chunks with NO prefix byte
        for (let offset = 0; offset < chunk.length; offset += PTY_CHUNK_SIZE) {
          const slice = chunk.subarray(offset, offset + PTY_CHUNK_SIZE);
          void session.send(slice).catch(() => {});
        }
      });

      pty!.onExit((err) => {
        if (err && !localStopping) {
          void session.send(Buffer.from(err.message, 'utf8')).catch(() => {});
        }
        resolve();
      });
    });

    const remoteLoop = (async () => {
      while (true) {
        const frame = await session.readFrame();
        if (frame === null) break;
        const opcode = frame[0];
        const payload = frame.subarray(1);
        if (opcode === 0x00) {
          pty!.write(payload);
        } else if (opcode === 0x01) {
          try {
            const win = JSON.parse(payload.toString('utf8')) as Record<string, unknown>;
            const cols = Number(getFieldCI(win, 'Cols', 'cols'));
            const rows = Number(getFieldCI(win, 'Rows', 'rows'));
            if (
              Number.isInteger(cols) &&
              Number.isInteger(rows) &&
              cols >= 2 &&
              cols <= 1000 &&
              rows >= 2 &&
              rows <= 500
            ) {
              pty!.resize(cols, rows);
            }
          } catch {
            // Ignore malformed resize JSON
          }
        }
      }
    })();

    await Promise.race([ptyClosed, remoteLoop]);
    localStopping = true;
    pty.kill();
    await session.closeGracefully(2000);
  } catch (err) {
    deps.logger?.debug(
      `TerminalGRPC stream ${streamId} error:`,
      err instanceof Error ? err.message : String(err)
    );
    pty?.kill();
    await session.closeGracefully(500).catch(() => session.abort());
  } finally {
    deps.signal.removeEventListener('abort', onAbort);
  }
}
