import crypto from 'node:crypto';
import fs from 'node:fs';
import net from 'node:net';
import os from 'node:os';
import path from 'node:path';
import { afterAll, afterEach, beforeAll, describe, expect, it } from 'vitest';
import {
  TaskType,
  createAuthMetadata,
  createNezhaClient,
  encodeAttachFrame,
  encodeNztc,
  encodeNztd,
  encodeNzte,
  encodeNzto,
  encodeNztu,
  handleFM,
  handleFsTransfer,
  handleNAT,
  handleTerminalGRPC,
  validateConfig,
} from '../src/index.js';
import { MockNezhaServer } from './mock-server.js';

const tmpDirs: string[] = [];

function makeTmpDir(): string {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'nz-sdk-io-'));
  tmpDirs.push(dir);
  return dir;
}

afterEach(() => {
  while (tmpDirs.length > 0) {
    fs.rmSync(tmpDirs.pop()!, { recursive: true, force: true });
  }
});

describe('IOStream golden wire framing and sub-protocols (8, 9, 11, 20)', () => {
  const secret = 'iostream-secret';
  const uuid = '11111111-2222-4333-8444-555555555555';
  let mockServer: MockNezhaServer;
  let serverAddr = '';

  beforeAll(async () => {
    mockServer = new MockNezhaServer({ expectedSecret: secret, expectedUuid: uuid });
    serverAddr = await mockServer.start();
  });

  afterAll(async () => {
    await mockServer.stop();
  });

  function makeDeps(cfgOverrides: Record<string, unknown> = {}) {
    const cfg = validateConfig({
      server: serverAddr,
      client_secret: secret,
      uuid,
      ...cfgOverrides,
    });
    const client = createNezhaClient(cfg);
    const ac = new AbortController();
    return {
      cfg,
      client,
      ac,
      deps: {
        client,
        createMetadata: () => createAuthMetadata(cfg.client_secret, cfg.uuid),
        signal: ac.signal,
        keepaliveIntervalMs: 0,
      },
    };
  }

  it('matches exact upstream golden hex vectors for attach and MCP FsTransfer frames', () => {
    expect(encodeAttachFrame('stream-7').toString('hex')).toBe(
      'ff05ff0573747265616d2d37'
    );
    expect(encodeNztu(0x0102030405060708n).toString('hex')).toBe(
      '4e5a54550102030405060708'
    );
    expect(encodeNztu(104857600n).toString('hex')).toBe(
      '4e5a54550000000006400000'
    );
    expect(encodeNztd(3n).toString('hex')).toBe(
      '4e5a54440000000000000003' + '00'.repeat(32)
    );
    expect(encodeNztd(3n).length).toBe(44);
    expect(encodeNztc(Buffer.from([0xaa, 0xbb, 0xcc])).toString('hex')).toBe(
      '4e5a54430000000000000003aabbcc'
    );
    const digest = crypto.createHash('sha256').update(Buffer.from([0xaa, 0xbb, 0xcc])).digest();
    const nzto = encodeNzto(3n, digest);
    expect(nzto.length).toBe(44);
    expect(nzto.toString('hex')).toBe(
      '4e5a544f0000000000000003' + digest.toString('hex')
    );
    expect(encodeNzte('bad').toString('hex')).toBe('4e5a5445626164');
  });

  it('NAT (9) relays bidirectional TCP traffic and handles keepalive & half-close cleanly', async () => {
    const echoServer = net.createServer((sock) => {
      sock.on('data', (chunk) => {
        sock.write(Buffer.concat([Buffer.from('ECHO:'), chunk]));
      });
    });
    await new Promise<void>((r) => echoServer.listen(0, '127.0.0.1', () => r()));
    const echoPort = (echoServer.address() as net.AddressInfo).port;

    const { cfg, client, deps } = makeDeps();
    const streamId = 'nat-stream-1';
    const handlePromise = mockServer.waitForIOStream(streamId);

    const runPromise = handleNAT(
      {
        id: 100n,
        type: TaskType.NAT,
        data: JSON.stringify({ StreamID: streamId, Host: `127.0.0.1:${echoPort}` }),
      },
      cfg,
      deps
    );

    const handle = await handlePromise;
    expect(handle.firstFrame.equals(encodeAttachFrame(streamId))).toBe(true);

    // Send empty keepalive (must be ignored) followed by payload
    handle.send(Buffer.alloc(0));
    handle.send(Buffer.from('hello-nat'));

    const reply = await handle.readNext(5000);
    expect(reply?.toString('utf8')).toBe('ECHO:hello-nat');

    handle.end();
    await runPromise;
    client.close();
    await new Promise<void>((r) => echoServer.close(() => r()));
  });

  it('FM (11) supports v1 list, v2 hello/list/0-byte download, upload, and upload error drain', async () => {
    const dir = makeTmpDir();
    const subDir = path.join(dir, 'subdir');
    fs.mkdirSync(subDir);
    const sampleFile = path.join(dir, 'sample.txt');
    fs.writeFileSync(sampleFile, 'hello-fm-download');
    const emptyFile = path.join(dir, 'empty.txt');
    fs.writeFileSync(emptyFile, '');

    const { cfg, client, deps } = makeDeps();
    const streamId = 'fm-stream-1';
    const handlePromise = mockServer.waitForIOStream(streamId);

    const runPromise = handleFM(
      {
        id: 101n,
        type: TaskType.FM,
        data: JSON.stringify({ StreamID: streamId }),
      },
      cfg,
      deps
    );

    const handle = await handlePromise;
    expect(handle.firstFrame.equals(encodeAttachFrame(streamId))).toBe(true);

    // Empty keepalive ignored
    handle.send(Buffer.alloc(0));

    // 1. Legacy v1 list (0x00 || dir)
    handle.send(Buffer.concat([Buffer.from([0x00]), Buffer.from(dir, 'utf8')]));
    const v1List = await handle.readNext();
    expect(v1List).not.toBeNull();
    expect(v1List!.subarray(0, 4).toString('ascii')).toBe('NZFN');
    const dirLen = v1List!.readUInt32BE(4);
    expect(v1List!.subarray(8, 8 + dirLen).toString('utf8')).toBe(dir);

    // 2. Legacy v1 0-byte download rejected with NERR
    handle.send(Buffer.concat([Buffer.from([0x01]), Buffer.from(emptyFile, 'utf8')]));
    const v1EmptyErr = await handle.readNext();
    expect(v1EmptyErr!.subarray(0, 4).toString('ascii')).toBe('NERR');
    expect(v1EmptyErr!.subarray(4).toString('utf8')).toBe('requested file is empty');

    // 3. Negotiate v2 (0x03 0x02 -> NZHI 0x02)
    handle.send(Buffer.from([0x03, 0x02]));
    const hi = await handle.readNext();
    expect(hi!.equals(Buffer.from([0x4e, 0x5a, 0x48, 0x49, 0x02]))).toBe(true);

    // 4. v2 list -> NZL2 with flags=0x01
    handle.send(Buffer.concat([Buffer.from([0x00]), Buffer.from(dir, 'utf8')]));
    const v2List = await handle.readNext();
    expect(v2List!.subarray(0, 4).toString('ascii')).toBe('NZL2');
    expect(v2List![4]).toBe(0x01);

    // 5. v2 download of non-empty file -> NZTD + NZDC + NZDE
    handle.send(Buffer.concat([Buffer.from([0x01]), Buffer.from(sampleFile, 'utf8')]));
    const dlStart = await handle.readNext();
    expect(dlStart!.subarray(0, 4).toString('ascii')).toBe('NZTD');
    expect(dlStart!.readBigUInt64BE(4)).toBe(17n);
    const dlChunk = await handle.readNext();
    expect(dlChunk!.subarray(0, 4).toString('ascii')).toBe('NZDC');
    expect(dlChunk!.subarray(4).toString('utf8')).toBe('hello-fm-download');
    const dlEnd = await handle.readNext();
    expect(dlEnd!.subarray(0, 4).toString('ascii')).toBe('NZDE');
    expect(dlEnd!.readBigUInt64BE(4)).toBe(17n);

    // 6. v2 download of 0-byte file -> NZTD(0) + NZDE(0)
    handle.send(Buffer.concat([Buffer.from([0x01]), Buffer.from(emptyFile, 'utf8')]));
    const zStart = await handle.readNext();
    expect(zStart!.subarray(0, 4).toString('ascii')).toBe('NZTD');
    expect(zStart!.readBigUInt64BE(4)).toBe(0n);
    const zEnd = await handle.readNext();
    expect(zEnd!.subarray(0, 4).toString('ascii')).toBe('NZDE');
    expect(zEnd!.readBigUInt64BE(4)).toBe(0n);

    // 7. Upload success (0x02 || uint64_be(size) || path, then body chunks -> NZUP)
    const uploadPath = path.join(dir, 'uploaded.txt');
    const uploadHdr = Buffer.alloc(9 + Buffer.byteLength(uploadPath));
    uploadHdr[0] = 0x02;
    uploadHdr.writeBigUInt64BE(10n, 1);
    uploadHdr.write(uploadPath, 9, 'utf8');
    handle.send(uploadHdr);
    handle.send(Buffer.from('01234'));
    handle.send(Buffer.alloc(0)); // keepalive mid-upload ignored!
    handle.send(Buffer.from('56789'));
    const upAck = await handle.readNext();
    expect(upAck!.toString('ascii')).toBe('NZUP');
    expect(fs.readFileSync(uploadPath, 'utf8')).toBe('0123456789');

    // 8. Upload error DRAIN test: unwritable path (directory) MUST drain all upload body bytes BEFORE sending NERR!
    const badPath = subDir; // opening a directory for write fails with EISDIR
    const badHdr = Buffer.alloc(9 + Buffer.byteLength(badPath));
    badHdr[0] = 0x02;
    badHdr.writeBigUInt64BE(12n, 1);
    badHdr.write(badPath, 9, 'utf8');
    handle.send(badHdr);
    // Send two body chunks that look like FM opcodes (0x03, 0x00) to prove they are drained and NOT misparsed!
    handle.send(Buffer.from([0x03, 0x01, 0x61, 0x62, 0x63, 0x64]));
    handle.send(Buffer.from([0x00, 0x2f, 0x65, 0x66, 0x67, 0x68]));
    const errFrame = await handle.readNext();
    expect(errFrame!.subarray(0, 4).toString('ascii')).toBe('NERR');

    // Follow-up valid command proves framing was NOT corrupted!
    handle.send(Buffer.from([0x03, 0x02]));
    const hiAgain = await handle.readNext();
    expect(hiAgain!.equals(Buffer.from([0x4e, 0x5a, 0x48, 0x49, 0x02]))).toBe(true);

    handle.end();
    await runPromise;
    client.close();
  });

  it('TerminalGRPC (8) accepts 0x00 stdin and 0x01 resize (PascalCase & lowercase) and streams raw stdout', async () => {
    const { cfg, client, deps } = makeDeps();
    const streamId = 'term-stream-1';
    const handlePromise = mockServer.waitForIOStream(streamId);

    const runPromise = handleTerminalGRPC(
      {
        id: 102n,
        type: TaskType.TerminalGRPC,
        data: JSON.stringify({ StreamID: streamId }),
      },
      cfg,
      deps
    );

    const handle = await handlePromise;
    expect(handle.firstFrame.equals(encodeAttachFrame(streamId))).toBe(true);

    // Send resize frames (both PascalCase and lowercase) + keepalive + stdin echo command
    handle.send(Buffer.alloc(0));
    handle.send(
      Buffer.concat([Buffer.from([0x01]), Buffer.from(JSON.stringify({ Cols: 100, Rows: 30 }))])
    );
    handle.send(
      Buffer.concat([Buffer.from([0x01]), Buffer.from(JSON.stringify({ cols: 120, rows: 40 }))])
    );
    handle.send(
      Buffer.concat([Buffer.from([0x00]), Buffer.from('echo NZ_TERM_OK_42\nexit\n')])
    );

    let combined = '';
    for (let i = 0; i < 40; i++) {
      const f = await handle.readNext(3000);
      if (f === null) break;
      combined += f.toString('utf8');
      if (combined.includes('NZ_TERM_OK_42')) break;
    }
    expect(combined).toContain('NZ_TERM_OK_42');

    handle.end();
    await runPromise;
    client.close();
  });

  it('FsTransfer (20) executes upload/download with exact golden frames, cap+1 rejection, and early-error fast-fail', async () => {
    const dir = makeTmpDir();
    const upTarget = path.join(dir, 'xfer.bin');
    const payload = Buffer.from([0xaa, 0xbb, 0xcc]);
    const digest = crypto.createHash('sha256').update(payload).digest();

    // 1. Upload roundtrip
    {
      const { cfg, client, deps } = makeDeps();
      const streamId = 'xfer-up-1';
      const handlePromise = mockServer.waitForIOStream(streamId);

      const runPromise = handleFsTransfer(
        {
          id: 200n,
          type: TaskType.FsTransfer,
          data: JSON.stringify({
            stream_id: streamId,
            op: 'upload',
            path: upTarget,
            size: 3,
            mode: '0640',
            expected_sha256: digest.toString('hex'),
          }),
        },
        cfg,
        deps
      );

      const handle = await handlePromise;
      expect(handle.firstFrame.equals(encodeAttachFrame(streamId))).toBe(true);
      const nztu = await handle.readNext();
      expect(nztu!.toString('hex')).toBe('4e5a54550000000000000003');

      handle.send(Buffer.alloc(0)); // keepalive ignored
      handle.send(payload);

      const nzto = await handle.readNext();
      expect(nzto!.length).toBe(44);
      expect(nzto!.toString('hex')).toBe(
        '4e5a544f0000000000000003' + digest.toString('hex')
      );

      handle.end();
      await runPromise;
      client.close();
      expect(fs.readFileSync(upTarget).equals(payload)).toBe(true);
    }

    // 2. Download roundtrip
    {
      const { cfg, client, deps } = makeDeps();
      const streamId = 'xfer-dl-1';
      const handlePromise = mockServer.waitForIOStream(streamId);

      const runPromise = handleFsTransfer(
        {
          id: 201n,
          type: TaskType.FsTransfer,
          data: JSON.stringify({
            stream_id: streamId,
            op: 'download',
            path: upTarget,
          }),
        },
        cfg,
        deps
      );

      const handle = await handlePromise;
      const nztd = await handle.readNext();
      expect(nztd!.length).toBe(44);
      expect(nztd!.toString('hex')).toBe(
        '4e5a54440000000000000003' + '00'.repeat(32)
      );

      const nztc = await handle.readNext();
      expect(nztc!.toString('hex')).toBe('4e5a54430000000000000003aabbcc');

      const nzto = await handle.readNext();
      expect(nzto!.length).toBe(44);
      expect(nzto!.toString('hex')).toBe(
        '4e5a544f0000000000000003' + digest.toString('hex')
      );

      handle.end();
      await runPromise;
      client.close();
    }

    // 3. Size cap + 1 (104857601) -> NZTE "size out of range: must be 0..100MiB"
    {
      const { cfg, client, deps } = makeDeps();
      const streamId = 'xfer-cap-err';
      const handlePromise = mockServer.waitForIOStream(streamId);

      const runPromise = handleFsTransfer(
        {
          id: 202n,
          type: TaskType.FsTransfer,
          data: JSON.stringify({
            stream_id: streamId,
            op: 'upload',
            path: path.join(dir, 'too-big.bin'),
            size: 104857601,
          }),
        },
        cfg,
        deps
      );

      const handle = await handlePromise;
      const nzte = await handle.readNext();
      expect(nzte!.subarray(0, 4).toString('ascii')).toBe('NZTE');
      expect(nzte!.subarray(4).toString('utf8')).toBe(
        'size out of range: must be 0..100MiB'
      );
      handle.end();
      await runPromise;
      client.close();
    }

    // 4. Early-error fast-fail with disable_command_execute=true still attaches + emits NZTE
    {
      const { cfg, client, deps } = makeDeps({ disable_command_execute: true });
      const streamId = 'xfer-disabled';
      const handlePromise = mockServer.waitForIOStream(streamId);

      const runPromise = handleFsTransfer(
        {
          id: 203n,
          type: TaskType.FsTransfer,
          data: JSON.stringify({
            stream_id: streamId,
            op: 'download',
            path: upTarget,
          }),
        },
        cfg,
        deps
      );

      const handle = await handlePromise;
      expect(handle.firstFrame.equals(encodeAttachFrame(streamId))).toBe(true);
      const nzte = await handle.readNext();
      expect(nzte!.subarray(0, 4).toString('ascii')).toBe('NZTE');
      handle.end();
      await runPromise;
      client.close();
    }
  });
});
