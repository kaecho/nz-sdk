import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  ConfigReloadController,
  TaskType,
  isValidTransferSecret,
  isValidUuid,
  loadConfig,
  saveConfig,
  validateConfig,
} from '../src/index.js';

const tmpDirs: string[] = [];

function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-cfg-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('Config validation, YAML persistence, and NZ_* env overlay', () => {
  it('validates required fields and defaults', () => {
    expect(() => validateConfig({ server: '', client_secret: 'abc' })).toThrow(/server/i);
    expect(() => validateConfig({ server: '127.0.0.1:8008', client_secret: '' })).toThrow(
      /client_secret/i
    );
    expect(() =>
      validateConfig({ server: '127.0.0.1:8008', client_secret: 'sec', uuid: 'not-a-uuid' })
    ).toThrow(/uuid/i);

    const cfg = validateConfig({
      server: '127.0.0.1:8008',
      client_secret: 'secret123',
      report_delay: 0,
      ip_report_period: 10,
    });
    expect(isValidUuid(cfg.uuid)).toBe(true);
    expect(cfg.report_delay).toBe(3); // 0 coerced to 3
    expect(cfg.ip_report_period).toBe(30); // 10 clamped to 30
    expect(cfg.agentVersion).toBe('v2.4.0');

    expect(() =>
      validateConfig({ server: '127.0.0.1:8008', client_secret: 'sec', report_delay: 5 })
    ).toThrow(/report_delay/i);
    expect(() =>
      validateConfig({
        server: '127.0.0.1:8008',
        client_secret: 'sec',
        custom_ip_api: ['ftp://example.com'],
      })
    ).toThrow(/http or https/i);
  });

  it('auto-generates UUIDv4, enforces 0600 permissions even on pre-existing 0644 file, and overlays NZ_* env vars', () => {
    const dir = makeTmpDir();
    const nestedDir = path.join(dir, 'sub');
    const cfgPath = path.join(nestedDir, 'config.yml');

    // Pre-create file with loose 0644 permissions
    fs.mkdirSync(nestedDir, { recursive: true });
    fs.writeFileSync(
      cfgPath,
      'server: 127.0.0.1:8008\nclient_secret: yaml-secret\ndebug: false\n',
      { mode: 0o644 }
    );
    fs.chmodSync(cfgPath, 0o644);

    const loaded = loadConfig(cfgPath, {
      autoSave: true,
      env: {
        NZ_DEBUG: 'true',
        NZ_TLS: '1',
        NZ_REPORT_DELAY: '4',
        NZ_IP_REPORT_PERIOD: '0',
        NZ_CUSTOM_IP_API: 'https://ip.example.com/trace',
        NZ_HARD_DRIVE_PARTITION_ALLOWLIST: '/,/data',
        NZ_NIC_ALLOWLIST: 'eth0:true,docker0:false',
        NZ_GPU: 'true',
        NZ_TEMPERATURE: 'true',
      },
    });

    expect(isValidUuid(loaded.uuid)).toBe(true);
    expect(loaded.debug).toBe(true);
    expect(loaded.tls).toBe(true);
    expect(loaded.report_delay).toBe(4);
    expect(loaded.ip_report_period).toBe(1800);
    expect(loaded.custom_ip_api).toEqual(['https://ip.example.com/trace']);
    expect(loaded.hard_drive_partition_allowlist).toEqual(['/', '/data']);
    expect(loaded.nic_allowlist).toEqual({ eth0: true, docker0: false });

    // File must have been tightened to 0600 on save
    if (process.platform !== 'win32') {
      const st = fs.statSync(cfgPath);
      expect(st.mode & 0o777).toBe(0o600);
    }

    // Reloading from disk preserves persisted UUID
    const reloaded = loadConfig(cfgPath, { autoSave: false, env: {} });
    expect(reloaded.uuid).toBe(loaded.uuid);
  });

  it('creates parent directory with 0750 mode when saving new config', () => {
    const dir = makeTmpDir();
    const cfgPath = path.join(dir, 'newdir', 'config.yml');
    const cfg = validateConfig({ server: 'example.com:443', client_secret: 'sec' });
    saveConfig(cfg, cfgPath);

    if (process.platform !== 'win32') {
      expect(fs.statSync(cfgPath).mode & 0o777).toBe(0o600);
      expect(fs.statSync(path.dirname(cfgPath)).mode & 0o777).toBe(0o750);
    }
  });
});

describe('ConfigReloadController (ReportConfig, ApplyConfig, ServerTransferApply)', () => {
  const baseCfg = () =>
    validateConfig({
      server: '127.0.0.1:8008',
      client_secret: 'initial-secret',
      tls: true,
      insecure_tls: false,
      reloadDelayMs: 60,
    });

  it('validates 32-char base62 transfer secrets', () => {
    expect(isValidTransferSecret('AbCdEf0123456789AbCdEf0123456789')).toBe(true);
    expect(isValidTransferSecret('short')).toBe(false);
    expect(isValidTransferSecret('AbCdEf0123456789AbCdEf012345678-')).toBe(false);
  });

  it('handles ReportConfig and rejects while reload pending or disabled', () => {
    const ctrl = new ConfigReloadController({ initialConfig: baseCfg() });
    const rep = ctrl.handleReportConfig({ id: 1n, type: TaskType.ReportConfig, data: '' });
    expect(rep.successful).toBe(true);
    const parsed = JSON.parse(rep.data);
    expect(parsed.server).toBe('127.0.0.1:8008');
    expect(parsed.client_secret).toBe('initial-secret');
    // SDK internal fields are NOT leaked in ReportConfig
    expect(parsed.agentVersion).toBeUndefined();

    // Schedule reload and check ReportConfig rejection
    const applyRes = ctrl.handleApplyConfig({
      id: 2n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(applyRes.successful).toBe(true);

    const duringReload = ctrl.handleReportConfig({
      id: 3n,
      type: TaskType.ReportConfig,
      data: '',
    });
    expect(duringReload.successful).toBe(false);
    expect(duringReload.data).toBe('another reload is in process');
    ctrl.cancelPending();

    // Disabled command execute
    const disabledCtrl = new ConfigReloadController({
      initialConfig: validateConfig({
        server: '127.0.0.1:8008',
        client_secret: 's',
        disable_command_execute: true,
      }),
    });
    const rDisabled = disabledCtrl.handleReportConfig({
      id: 4n,
      type: TaskType.ReportConfig,
      data: '',
    });
    expect(rDisabled.successful).toBe(false);
    expect(rDisabled.data).toContain('禁止命令执行');
  });

  it('ApplyConfig rejects secret rotation, saves-first-then-swaps, and aborts swap if persistence fails', async () => {
    let shouldFailSave = true;
    let committedCount = 0;

    const ctrl = new ConfigReloadController({
      initialConfig: baseCfg(),
      onConfigSave: async () => {
        if (shouldFailSave) throw new Error('disk full');
      },
      onReloadCommitted: () => {
        committedCount += 1;
      },
    });

    // Reject client_secret mutation
    const rot = ctrl.handleApplyConfig({
      id: 10n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ client_secret: 'new-secret' }),
    });
    expect(rot.successful).toBe(false);
    expect(rot.data).toContain('TaskTypeServerTransferApply');

    // Failing save must NOT swap activeConfig
    const ok1 = ctrl.handleApplyConfig({
      id: 11n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(ok1.successful).toBe(true);
    await new Promise((r) => setTimeout(r, 110));
    expect(ctrl.getConfig().debug).toBe(false);
    expect(committedCount).toBe(0);
    expect(ctrl.isReloadPending()).toBe(false);

    // Retry with working save succeeds
    shouldFailSave = false;
    const ok2 = ctrl.handleApplyConfig({
      id: 12n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(ok2.successful).toBe(true);
    await new Promise((r) => setTimeout(r, 110));
    expect(ctrl.getConfig().debug).toBe(true);
    expect(committedCount).toBe(1);
  });

  it('ServerTransferApply enforces 32-char base62 secret + strict TLS and supersedes earlier timers', async () => {
    const committedSecrets: string[] = [];
    const ctrl = new ConfigReloadController({
      initialConfig: baseCfg(),
      onReloadCommitted: (cfg) => {
        committedSecrets.push(cfg.client_secret);
      },
    });

    // Bad secret length
    const badLen = ctrl.handleServerTransferApply({
      id: 20n,
      type: TaskType.ServerTransferApply,
      data: JSON.stringify({ client_secret: 'too-short', tls: true, insecure_tls: false }),
    });
    expect(badLen.successful).toBe(false);

    // Bad TLS (plaintext)
    const badTls = ctrl.handleServerTransferApply({
      id: 21n,
      type: TaskType.ServerTransferApply,
      data: JSON.stringify({
        client_secret: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        tls: false,
        insecure_tls: false,
      }),
    });
    expect(badTls.successful).toBe(false);

    // Bad insecure_tls
    const badInsecure = ctrl.handleServerTransferApply({
      id: 22n,
      type: TaskType.ServerTransferApply,
      data: JSON.stringify({
        client_secret: 'AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA',
        tls: true,
        insecure_tls: true,
      }),
    });
    expect(badInsecure.successful).toBe(false);

    // First valid transfer
    const secretA = '11111111111111111111111111111111';
    const secretB = '22222222222222222222222222222222';
    const t1 = ctrl.handleServerTransferApply({
      id: 23n,
      type: TaskType.ServerTransferApply,
      data: JSON.stringify({ client_secret: secretA, tls: true, insecure_tls: false }),
    });
    expect(t1.successful).toBe(true);

    // ApplyConfig MUST be rejected while transfer is pending
    const blockedApply = ctrl.handleApplyConfig({
      id: 24n,
      type: TaskType.ApplyConfig,
      data: JSON.stringify({ debug: true }),
    });
    expect(blockedApply.successful).toBe(false);

    // Second transfer supersedes first timer (cancel/revert semantics)
    const t2 = ctrl.handleServerTransferApply({
      id: 25n,
      type: TaskType.ServerTransferApply,
      data: JSON.stringify({ client_secret: secretB, tls: true, insecure_tls: false }),
    });
    expect(t2.successful).toBe(true);

    await new Promise((r) => setTimeout(r, 120));
    expect(committedSecrets).toEqual([secretB]);
    expect(ctrl.getConfig().client_secret).toBe(secretB);
  });
});
