import {
  TaskType,
  type ResolvedAgentConfig,
  type TaskHandler,
  type TaskRequest,
  type TaskResponse,
} from '../types.js';
import { handleCommand } from './command.js';
import type { ConfigReloadController } from './config-tasks.js';
import { handleFM } from './fm.js';
import { handleFsTransfer } from './fstransfer.js';
import {
  handleMcpExec,
  handleMcpFsDelete,
  handleMcpFsList,
  handleMcpFsRead,
  handleMcpFsWrite,
} from './mcp.js';
import { handleNAT } from './nat.js';
import { handleHTTPGet, handleICMPPing, handleTCPPing } from './probes.js';
import { handleTerminalGRPC, type IOStreamTaskDeps } from './terminal.js';

export function isInlineTask(taskType: number): boolean {
  return (
    taskType === TaskType.ApplyConfig || taskType === TaskType.ServerTransferApply
  );
}

export function isIOStreamTask(taskType: number): boolean {
  return (
    taskType === TaskType.TerminalGRPC ||
    taskType === TaskType.NAT ||
    taskType === TaskType.FM ||
    taskType === TaskType.FsTransfer
  );
}

export interface TaskDispatcherDeps {
  getConfig: () => ResolvedAgentConfig;
  reloadController: ConfigReloadController;
  customHandlers?: Partial<Record<TaskType, TaskHandler>>;
  onUpgrade?: (task: TaskRequest) => void;
}

export async function dispatchStandardTask(
  task: TaskRequest,
  deps: TaskDispatcherDeps
): Promise<TaskResponse | null> {
  const config = deps.getConfig();
  const custom = deps.customHandlers?.[task.type as TaskType];
  if (custom) {
    return await custom(task, config);
  }

  switch (task.type) {
    case TaskType.HTTPGet:
      return handleHTTPGet(task, config);
    case TaskType.ICMPPing:
      return handleICMPPing(task, config);
    case TaskType.TCPPing:
      return handleTCPPing(task, config);
    case TaskType.Command:
      return handleCommand(task, config);
    case TaskType.Terminal:
    case TaskType.ReportHostInfoDeprecated:
      return null;
    case TaskType.Upgrade: {
      if (config.disable_force_update) {
        return {
          id: task.id,
          type: TaskType.Upgrade,
          delay: 0,
          data: '',
          successful: false,
        };
      }
      deps.onUpgrade?.(task);
      return {
        id: task.id,
        type: TaskType.Upgrade,
        delay: 0,
        data: 'self-upgrade not supported in SDK mode',
        successful: false,
      };
    }
    case TaskType.Keepalive:
      return {
        id: task.id,
        type: TaskType.Keepalive,
        delay: 0,
        data: '',
        successful: false,
      };
    case TaskType.ReportConfig:
      return deps.reloadController.handleReportConfig(task);
    case TaskType.ApplyConfig:
      return deps.reloadController.handleApplyConfig(task);
    case TaskType.ServerTransferApply:
      return deps.reloadController.handleServerTransferApply(task);
    case TaskType.Exec:
      return handleMcpExec(task, config);
    case TaskType.FsList:
      return handleMcpFsList(task, config);
    case TaskType.FsRead:
      return handleMcpFsRead(task, config);
    case TaskType.FsWrite:
      return handleMcpFsWrite(task, config);
    case TaskType.FsDelete:
      return handleMcpFsDelete(task, config);
    default:
      return null;
  }
}

export async function dispatchIOStreamTask(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  deps: IOStreamTaskDeps
): Promise<void> {
  switch (task.type) {
    case TaskType.TerminalGRPC:
      return handleTerminalGRPC(task, config, deps);
    case TaskType.NAT:
      return handleNAT(task, config, deps);
    case TaskType.FM:
      return handleFM(task, config, deps);
    case TaskType.FsTransfer:
      return handleFsTransfer(task, config, deps);
    default:
      return;
  }
}

export * from './command.js';
export * from './config-tasks.js';
export * from './fm.js';
export * from './fstransfer.js';
export * from './iostream.js';
export * from './mcp.js';
export * from './nat.js';
export * from './probes.js';
export * from './terminal.js';
