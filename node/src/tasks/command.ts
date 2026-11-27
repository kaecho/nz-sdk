import { spawn } from 'node:child_process';
import {
  TaskType,
  type ResolvedAgentConfig,
  type TaskRequest,
  type TaskResponse,
} from '../types.js';

const DEFAULT_COMMAND_TIMEOUT_MS = 2 * 60 * 60 * 1000; // 2 hours
const MAX_CAPTURE_BYTES = 1024 * 1024; // 1 MiB safety cap in memory

export interface CommandTaskOptions {
  timeoutMs?: number;
}

function killProcessGroup(pid: number | undefined): void {
  if (!pid) return;
  try {
    if (process.platform !== 'win32') {
      process.kill(-pid, 'SIGKILL');
    } else {
      process.kill(pid, 'SIGKILL');
    }
  } catch {
    try {
      process.kill(pid, 'SIGKILL');
    } catch {
      // Already exited
    }
  }
}

export async function handleCommand(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  options: CommandTaskOptions = {}
): Promise<TaskResponse> {
  if (config.disable_command_execute) {
    return {
      id: task.id,
      type: TaskType.Command,
      delay: 0,
      data: '此 Agent 已禁止命令执行',
      successful: false,
    };
  }

  const timeoutMs = options.timeoutMs ?? DEFAULT_COMMAND_TIMEOUT_MS;
  const startNs = process.hrtime.bigint();

  return new Promise<TaskResponse>((resolve) => {
    const isWin = process.platform === 'win32';
    const shell = isWin ? 'cmd' : 'sh';
    const args = isWin ? ['/C', task.data] : ['-c', task.data];

    const child = spawn(shell, args, {
      env: process.env,
      detached: !isWin,
      stdio: ['ignore', 'pipe', 'pipe'],
    });

    const chunks: Buffer[] = [];
    let capturedBytes = 0;
    let timedOut = false;
    let settled = false;

    const append = (chunk: Buffer) => {
      if (capturedBytes >= MAX_CAPTURE_BYTES) return;
      const remain = MAX_CAPTURE_BYTES - capturedBytes;
      chunks.push(chunk.length > remain ? chunk.subarray(0, remain) : chunk);
      capturedBytes += Math.min(chunk.length, remain);
    };

    child.stdout?.on('data', append);
    child.stderr?.on('data', append);

    const timer = setTimeout(() => {
      timedOut = true;
      killProcessGroup(child.pid);
    }, timeoutMs);

    const finish = (code: number | null, signal: NodeJS.Signals | null, spawnErr?: Error) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);

      // IMPORTANT: Command TaskResult.delay is in SECONDS (unlike probes which use ms!)
      const elapsedSeconds = Number(process.hrtime.bigint() - startNs) / 1e9;
      const output = Buffer.concat(chunks).toString('utf8');

      if (timedOut) {
        resolve({
          id: task.id,
          type: TaskType.Command,
          delay: elapsedSeconds,
          data: `任务执行超时\n${output}\ncontext deadline exceeded`,
          successful: false,
        });
        return;
      }

      if (spawnErr) {
        resolve({
          id: task.id,
          type: TaskType.Command,
          delay: elapsedSeconds,
          data: output ? `${output}\n${spawnErr.message}` : spawnErr.message,
          successful: false,
        });
        return;
      }

      if (code === 0) {
        resolve({
          id: task.id,
          type: TaskType.Command,
          delay: elapsedSeconds,
          data: output,
          successful: true,
        });
        return;
      }

      const errText = signal ? `signal: ${signal}` : `exit status ${code ?? 1}`;
      resolve({
        id: task.id,
        type: TaskType.Command,
        delay: elapsedSeconds,
        data: `${output}\n${errText}`,
        successful: false,
      });
    };

    child.on('error', (err) => finish(null, null, err));
    child.on('close', (code, signal) => finish(code, signal));
  });
}
