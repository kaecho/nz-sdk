import crypto from 'node:crypto';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { afterEach, describe, expect, it } from 'vitest';
import {
  TaskType,
  handleMcpExec,
  handleMcpFsDelete,
  handleMcpFsList,
  handleMcpFsRead,
  handleMcpFsWrite,
  hasWindowsAds,
  isFilesystemRoot,
  validateConfig,
} from '../src/index.js';

const tmpDirs: string[] = [];

function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-mcp-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('MCP RPC tasks (15-19)', () => {
  const cfg = validateConfig({ server: '127.0.0.1:8008', client_secret: 'sec' });

  it('Exec runs directly without shell expansion, enforces env allowlist, timeout, and output truncation', async () => {
    // Malformed JSON -> TaskResult.successful = false
    const badJson = await handleMcpExec(
      { id: 1n, type: TaskType.Exec, data: '{not-json' },
      cfg
    );
    expect(badJson.successful).toBe(false);
    expect(badJson.data).toContain('invalid request');

    // No shell expansion: "$HOME" must remain literal
    process.env.NZ_SUPER_SECRET_LEAK = 'should_not_inherit';
    try {
      const noShell = await handleMcpExec(
        {
          id: 2n,
          type: TaskType.Exec,
          data: JSON.stringify({
            cmd: process.execPath,
            args: [
              '-e',
              'console.log(JSON.stringify({arg: process.argv[1], leaked: process.env.NZ_SUPER_SECRET_LEAK || null, custom: process.env.CUSTOM_VAR || null}))',
              '$HOME',
            ],
            env: { CUSTOM_VAR: 'allowed_value' },
          }),
        },
        cfg
      );
      expect(noShell.successful).toBe(true);
      const body = JSON.parse(noShell.data);
      expect(body.exit_code).toBe(0);
      const out = JSON.parse(body.stdout.trim());
      expect(out.arg).toBe('$HOME');
      expect(out.leaked).toBeNull();
      expect(out.custom).toBe('allowed_value');
    } finally {
      delete process.env.NZ_SUPER_SECRET_LEAK;
    }

    // Truncation at max_output_bytes
    const trunc = await handleMcpExec(
      {
        id: 3n,
        type: TaskType.Exec,
        data: JSON.stringify({
          cmd: process.execPath,
          args: ['-e', 'process.stdout.write("A".repeat(200)); process.stderr.write("B".repeat(200));'],
          max_output_bytes: 50,
        }),
      },
      cfg
    );
    expect(trunc.successful).toBe(true);
    const truncBody = JSON.parse(trunc.data);
    expect(truncBody.stdout.length).toBe(50);
    expect(truncBody.stderr.length).toBe(50);
    expect(truncBody.stdout_truncated).toBe(true);
    expect(truncBody.stderr_truncated).toBe(true);

    // Timeout
    const toRes = await handleMcpExec(
      {
        id: 4n,
        type: TaskType.Exec,
        data: JSON.stringify({
          cmd: process.execPath,
          args: ['-e', 'setTimeout(() => {}, 10000)'],
          timeout_seconds: 1,
        }),
      },
      cfg
    );
    expect(toRes.successful).toBe(true);
    const toBody = JSON.parse(toRes.data);
    expect(toBody.timed_out).toBe(true);
  });

  it('FsList hides dotfiles by default, shows hidden when requested, returns octal mode, rejects non-dir', async () => {
    const dir = makeTmpDir();
    const fileA = path.join(dir, 'hello.txt');
    const hidden = path.join(dir, '.secret');
    fs.writeFileSync(fileA, 'abc', { mode: 0o644 });
    fs.chmodSync(fileA, 0o644);
    fs.writeFileSync(hidden, 'shh');

    const res1 = await handleMcpFsList(
      { id: 10n, type: TaskType.FsList, data: JSON.stringify({ path: dir }) },
      cfg
    );
    expect(res1.successful).toBe(true);
    const body1 = JSON.parse(res1.data);
    expect(body1.entries.map((e: { name: string }) => e.name)).toEqual(['hello.txt']);
    expect(body1.entries[0].type).toBe('file');
    expect(body1.entries[0].mode).toBe('0644');

    const res2 = await handleMcpFsList(
      {
        id: 11n,
        type: TaskType.FsList,
        data: JSON.stringify({ path: dir, show_hidden: true }),
      },
      cfg
    );
    const body2 = JSON.parse(res2.data);
    expect(body2.entries.map((e: { name: string }) => e.name).sort()).toEqual([
      '.secret',
      'hello.txt',
    ]);

    const nonDir = await handleMcpFsList(
      { id: 12n, type: TaskType.FsList, data: JSON.stringify({ path: fileA }) },
      cfg
    );
    expect(nonDir.successful).toBe(true);
    expect(JSON.parse(nonDir.data).error).toBe('path is not a directory');
  });

  it('FsRead supports offset, length, utf8 & base64, accurate sha256 & truncated flag', async () => {
    const dir = makeTmpDir();
    const f = path.join(dir, 'data.bin');
    fs.writeFileSync(f, '0123456789');

    const r1 = await handleMcpFsRead(
      {
        id: 20n,
        type: TaskType.FsRead,
        data: JSON.stringify({ path: f, offset: 2, length: 4, encoding: 'utf8' }),
      },
      cfg
    );
    expect(r1.successful).toBe(true);
    const b1 = JSON.parse(r1.data);
    expect(b1.content).toBe('2345');
    expect(b1.size).toBe(10);
    expect(b1.truncated).toBe(true);
    expect(b1.sha256).toBe(crypto.createHash('sha256').update('2345').digest('hex'));

    const r2 = await handleMcpFsRead(
      {
        id: 21n,
        type: TaskType.FsRead,
        data: JSON.stringify({ path: f, encoding: 'base64' }),
      },
      cfg
    );
    const b2 = JSON.parse(r2.data);
    expect(Buffer.from(b2.content, 'base64').toString('utf8')).toBe('0123456789');
    expect(b2.truncated).toBeUndefined();
  });

  it('FsWrite supports atomic replace, if_match_sha256 optimistic lock, mode preservation, root & ADS guards', async () => {
    expect(isFilesystemRoot('/')).toBe(true);
    expect(isFilesystemRoot('C:\\')).toBe(true);
    expect(isFilesystemRoot('\\\\host\\share')).toBe(true);
    expect(hasWindowsAds('C:\\file.txt:stream')).toBe(true);
    expect(hasWindowsAds('\\\\srv\\share\\file.txt:stream')).toBe(true);

    const dir = makeTmpDir();
    const target = path.join(dir, 'nested', 'item.txt');

    // Root guard
    const rootRes = await handleMcpFsWrite(
      { id: 30n, type: TaskType.FsWrite, data: JSON.stringify({ path: '/', content: 'x' }) },
      cfg
    );
    expect(rootRes.successful).toBe(true);
    expect(JSON.parse(rootRes.data).error).toContain('root');

    // ADS guard
    const adsRes = await handleMcpFsWrite(
      {
        id: 31n,
        type: TaskType.FsWrite,
        data: JSON.stringify({ path: 'C:\\temp\\a.txt:hidden', content: 'x' }),
      },
      cfg
    );
    expect(JSON.parse(adsRes.data).error).toContain('alternate data streams');

    // Create with create_dirs and mode 0640
    const w1 = await handleMcpFsWrite(
      {
        id: 32n,
        type: TaskType.FsWrite,
        data: JSON.stringify({
          path: target,
          content: 'v1',
          mode: '0640',
          create_dirs: true,
        }),
      },
      cfg
    );
    const b1 = JSON.parse(w1.data);
    expect(b1.error).toBeUndefined();
    expect(b1.size).toBe(2);
    const v1Hash = b1.sha256;
    if (process.platform !== 'win32') {
      expect(fs.statSync(target).mode & 0o777).toBe(0o640);
    }

    // Wrong if_match_sha256 rejected
    const badMatch = await handleMcpFsWrite(
      {
        id: 33n,
        type: TaskType.FsWrite,
        data: JSON.stringify({
          path: target,
          content: 'v2',
          if_match_sha256: '0'.repeat(64),
        }),
      },
      cfg
    );
    expect(JSON.parse(badMatch.data).error).toContain('if_match precondition failed');
    expect(fs.readFileSync(target, 'utf8')).toBe('v1');

    // Correct if_match_sha256 succeeds and preserves mode 0640
    const goodMatch = await handleMcpFsWrite(
      {
        id: 34n,
        type: TaskType.FsWrite,
        data: JSON.stringify({
          path: target,
          content: 'v2-updated',
          if_match_sha256: v1Hash,
        }),
      },
      cfg
    );
    expect(JSON.parse(goodMatch.data).error).toBeUndefined();
    expect(fs.readFileSync(target, 'utf8')).toBe('v2-updated');
    if (process.platform !== 'win32') {
      expect(fs.statSync(target).mode & 0o777).toBe(0o640);
    }
  });

  it('FsDelete refuses root, rejects non-recursive directory, and counts recursive deletion', async () => {
    const dir = makeTmpDir();
    const sub = path.join(dir, 'folder');
    fs.mkdirSync(sub);
    fs.writeFileSync(path.join(sub, 'a.txt'), '1');
    fs.writeFileSync(path.join(sub, 'b.txt'), '2');

    // Refuse root
    const delRoot = await handleMcpFsDelete(
      { id: 40n, type: TaskType.FsDelete, data: JSON.stringify({ path: '/' }) },
      cfg
    );
    expect(JSON.parse(delRoot.data).error).toBe('refusing to delete root');

    // Reject non-recursive dir
    const nonRec = await handleMcpFsDelete(
      { id: 41n, type: TaskType.FsDelete, data: JSON.stringify({ path: sub }) },
      cfg
    );
    expect(JSON.parse(nonRec.data).error).toBe(
      'is a directory; pass recursive=true to remove'
    );

    // Recursive delete counts folder + 2 files = 3
    const rec = await handleMcpFsDelete(
      {
        id: 42n,
        type: TaskType.FsDelete,
        data: JSON.stringify({ path: sub, recursive: true }),
      },
      cfg
    );
    const recBody = JSON.parse(rec.data);
    expect(recBody.error).toBeUndefined();
    expect(recBody.deleted_count).toBe(3);
    expect(fs.existsSync(sub)).toBe(false);
  });
});
