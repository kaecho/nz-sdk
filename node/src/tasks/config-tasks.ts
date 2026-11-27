import {
  cloneConfig,
  isValidTransferSecret,
  mergePartialConfig,
  saveConfig,
  toUpstreamConfig,
} from '../config.js';
import {
  TaskType,
  type Logger,
  type ResolvedAgentConfig,
  type TaskRequest,
  type TaskResponse,
} from '../types.js';

const MAX_REPORT_CONFIG_BYTES = 65_536;

export interface ConfigReloadControllerOptions {
  initialConfig: ResolvedAgentConfig;
  onConfigSave?: (config: ResolvedAgentConfig) => Promise<void> | void;
  onReloadCommitted?: (config: ResolvedAgentConfig) => Promise<void> | void;
  logger?: Logger;
}

export class ConfigReloadController {
  private activeConfig: ResolvedAgentConfig;
  private pendingTimer: ReturnType<typeof setTimeout> | null = null;
  private pendingIsTransfer = false;
  private generation = 0;

  constructor(private readonly options: ConfigReloadControllerOptions) {
    this.activeConfig = cloneConfig(options.initialConfig);
  }

  getConfig(): ResolvedAgentConfig {
    return cloneConfig(this.activeConfig);
  }

  isReloadPending(): boolean {
    return this.pendingTimer !== null;
  }

  isTransferPending(): boolean {
    return this.pendingTimer !== null && this.pendingIsTransfer;
  }

  cancelPending(): void {
    if (this.pendingTimer !== null) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
      this.pendingIsTransfer = false;
    }
    this.generation += 1;
  }

  handleReportConfig(task: TaskRequest): TaskResponse {
    if (this.isReloadPending()) {
      return {
        id: task.id,
        type: TaskType.ReportConfig,
        delay: 0,
        data: 'another reload is in process',
        successful: false,
      };
    }

    if (this.activeConfig.disable_command_execute) {
      return {
        id: task.id,
        type: TaskType.ReportConfig,
        delay: 0,
        data: '此 Agent 已禁止命令执行',
        successful: false,
      };
    }

    const json = JSON.stringify(toUpstreamConfig(this.activeConfig));
    if (Buffer.byteLength(json, 'utf8') > MAX_REPORT_CONFIG_BYTES) {
      return {
        id: task.id,
        type: TaskType.ReportConfig,
        delay: 0,
        data: 'serialized config exceeds 64 KiB limit',
        successful: false,
      };
    }

    return {
      id: task.id,
      type: TaskType.ReportConfig,
      delay: 0,
      data: json,
      successful: true,
    };
  }

  handleApplyConfig(task: TaskRequest): TaskResponse {
    if (this.activeConfig.disable_command_execute) {
      return {
        id: task.id,
        type: TaskType.ApplyConfig,
        delay: 0,
        data: '此 Agent 已禁止命令执行 (DisableCommandExecute)',
        successful: false,
      };
    }

    if (this.isTransferPending()) {
      return {
        id: task.id,
        type: TaskType.ApplyConfig,
        delay: 0,
        data: 'ApplyConfig rejected: a server transfer reload is already pending',
        successful: false,
      };
    }

    let partial: Record<string, unknown>;
    try {
      const parsed = JSON.parse(task.data);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('config payload must be a JSON object');
      }
      partial = parsed as Record<string, unknown>;
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.ApplyConfig,
        delay: 0,
        data: `invalid config JSON: ${err instanceof Error ? err.message : String(err)}`,
        successful: false,
      };
    }

    let nextConfig: ResolvedAgentConfig;
    try {
      nextConfig = mergePartialConfig(this.activeConfig, partial);
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.ApplyConfig,
        delay: 0,
        data: err instanceof Error ? err.message : String(err),
        successful: false,
      };
    }

    if (nextConfig.client_secret !== this.activeConfig.client_secret) {
      return {
        id: task.id,
        type: TaskType.ApplyConfig,
        delay: 0,
        data: 'ApplyConfig rejected: client_secret rotation must use TaskTypeServerTransferApply',
        successful: false,
      };
    }

    this.scheduleReload(nextConfig, false);

    return {
      id: task.id,
      type: TaskType.ApplyConfig,
      delay: 0,
      data: '',
      successful: true,
    };
  }

  handleServerTransferApply(task: TaskRequest): TaskResponse {
    if (this.activeConfig.disable_command_execute) {
      return {
        id: task.id,
        type: TaskType.ServerTransferApply,
        delay: 0,
        data: '此 Agent 已禁止命令执行 (DisableCommandExecute)',
        successful: false,
      };
    }

    let partial: Record<string, unknown>;
    try {
      const parsed = JSON.parse(task.data);
      if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
        throw new Error('transfer config payload must be a JSON object');
      }
      partial = parsed as Record<string, unknown>;
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.ServerTransferApply,
        delay: 0,
        data: `invalid transfer config JSON: ${err instanceof Error ? err.message : String(err)}`,
        successful: false,
      };
    }

    let nextConfig: ResolvedAgentConfig;
    try {
      nextConfig = mergePartialConfig(this.activeConfig, partial);
    } catch (err) {
      return {
        id: task.id,
        type: TaskType.ServerTransferApply,
        delay: 0,
        data: err instanceof Error ? err.message : String(err),
        successful: false,
      };
    }

    if (!isValidTransferSecret(nextConfig.client_secret)) {
      return {
        id: task.id,
        type: TaskType.ServerTransferApply,
        delay: 0,
        data: 'ServerTransferApply rejected: client_secret must be exactly 32 base62 [0-9A-Za-z] characters',
        successful: false,
      };
    }

    if (!nextConfig.tls || nextConfig.insecure_tls) {
      return {
        id: task.id,
        type: TaskType.ServerTransferApply,
        delay: 0,
        data: 'ServerTransferApply rejected: tls must be true and insecure_tls must be false',
        successful: false,
      };
    }

    // Supersedes ANY pending timer (including an earlier transfer timer for cancel/revert flow)
    this.scheduleReload(nextConfig, true);

    return {
      id: task.id,
      type: TaskType.ServerTransferApply,
      delay: 0,
      data: '',
      successful: true,
    };
  }

  private scheduleReload(nextConfig: ResolvedAgentConfig, isTransfer: boolean): void {
    if (this.pendingTimer !== null) {
      clearTimeout(this.pendingTimer);
      this.pendingTimer = null;
    }

    this.generation += 1;
    const expectedGen = this.generation;
    this.pendingIsTransfer = isTransfer;

    const delayMs = this.activeConfig.reloadDelayMs;
    this.pendingTimer = setTimeout(() => {
      void this.commitReload(nextConfig, expectedGen);
    }, delayMs);
    if (typeof this.pendingTimer.unref === 'function') {
      this.pendingTimer.unref();
    }
  }

  private async commitReload(
    nextConfig: ResolvedAgentConfig,
    expectedGen: number
  ): Promise<void> {
    if (expectedGen !== this.generation) {
      return;
    }

    // Save-first-then-swap: persist before mutating activeConfig
    try {
      if (this.options.onConfigSave) {
        await this.options.onConfigSave(cloneConfig(nextConfig));
      } else if (nextConfig.configPath) {
        saveConfig(nextConfig, nextConfig.configPath);
      }
    } catch (err) {
      if (expectedGen === this.generation) {
        this.pendingTimer = null;
        this.pendingIsTransfer = false;
      }
      this.options.logger?.error(
        'Config reload aborted because persistence failed:',
        err instanceof Error ? err.message : String(err)
      );
      return;
    }

    if (expectedGen !== this.generation) {
      return;
    }

    this.pendingTimer = null;
    this.pendingIsTransfer = false;
    this.activeConfig = cloneConfig(nextConfig);

    if (this.options.onReloadCommitted) {
      await this.options.onReloadCommitted(cloneConfig(this.activeConfig));
    }
  }
}
