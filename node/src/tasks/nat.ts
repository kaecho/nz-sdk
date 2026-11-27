import net from 'node:net';
import type { ResolvedAgentConfig, TaskRequest } from '../types.js';
import { getFieldCI, IOStreamSession } from './iostream.js';
import { splitHostPort } from './probes.js';
import type { IOStreamTaskDeps } from './terminal.js';

const NAT_CHUNK_SIZE = 10_240;
const NAT_HALF_CLOSE_DRAIN_MS = 30_000;

export async function handleNAT(
  task: TaskRequest,
  config: ResolvedAgentConfig,
  deps: IOStreamTaskDeps
): Promise<void> {
  if (config.disable_nat) {
    return;
  }

  let streamId = '';
  let hostPort = '';
  try {
    const parsed = JSON.parse(task.data) as Record<string, unknown>;
    const rawId = getFieldCI(parsed, 'StreamID', 'stream_id', 'streamId');
    const rawHost = getFieldCI(parsed, 'Host', 'host');
    if (typeof rawId === 'string') streamId = rawId.trim();
    if (typeof rawHost === 'string') hostPort = rawHost.trim();
  } catch {
    return;
  }
  if (!streamId || !hostPort) return;

  let host: string;
  let port: number;
  try {
    ({ host, port } = splitHostPort(hostPort));
  } catch {
    return;
  }

  const grpcStream = deps.client.IOStream(deps.createMetadata());
  const session = new IOStreamSession(grpcStream, streamId, {
    keepaliveIntervalMs: deps.keepaliveIntervalMs,
  });

  let tcpSocket: net.Socket | null = null;
  const onAbort = () => {
    tcpSocket?.destroy();
    session.abort();
  };
  if (deps.signal.aborted) {
    session.abort();
    return;
  }
  deps.signal.addEventListener('abort', onAbort, { once: true });

  try {
    // 1. Send mandatory attach frame first
    await session.attach(false);

    // 2. TCP dial Host; if dial fails, shut down IOStream immediately
    tcpSocket = await new Promise<net.Socket>((resolve, reject) => {
      const sock = net.createConnection({ host, port });
      const onErr = (err: Error) => {
        sock.destroy();
        reject(err);
      };
      sock.once('error', onErr);
      sock.once('connect', () => {
        sock.off('error', onErr);
        resolve(sock);
      });
    });

    // 3. Start 30s keepalive & bidirectional raw relay
    session.startKeepalive();

    const sock = tcpSocket;
    let tcpReadEnded = false;

    // Server -> Agent -> TCP
    const remoteToTcp = (async () => {
      while (true) {
        const frame = await session.readFrame();
        if (frame === null) break;
        if (sock.destroyed || !sock.writable) break;
        await new Promise<void>((resolve) => {
          const ok = sock.write(frame, () => resolve());
          if (!ok) {
            sock.once('drain', () => resolve());
          }
        }).catch(() => {});
      }
      if (!sock.destroyed && sock.writable) {
        sock.end();
      }
    })();

    // TCP -> Agent -> Server (in 10,240-byte chunks)
    const tcpToRemote = new Promise<void>((resolve) => {
      let sendQueue: Promise<void> = Promise.resolve();
      let tcpErr: Error | null = null;

      sock.on('data', (chunk: Buffer) => {
        for (let offset = 0; offset < chunk.length; offset += NAT_CHUNK_SIZE) {
          const slice = chunk.subarray(offset, offset + NAT_CHUNK_SIZE);
          sendQueue = sendQueue.then(() => session.send(slice)).catch(() => {});
        }
      });

      const finishRead = (err?: Error) => {
        if (tcpReadEnded) return;
        tcpReadEnded = true;
        if (err) tcpErr = err;
        void sendQueue
          .then(async () => {
            session.stopKeepalive();
            // Match upstream nezhahq/agent nat_half_close.go quirk: send "EOF" (or read error text) before CloseSend()
            await session
              .send(Buffer.from(tcpErr ? tcpErr.message : 'EOF', 'utf8'))
              .catch(() => {});
            await session.closeSend(2000);
          })
          .finally(() => resolve());
      };

      sock.on('end', () => finishRead());
      sock.on('error', (err) => finishRead(err));
      sock.on('close', () => finishRead());
    });

    // Wait for TCP -> Remote to finish, then allow up to 30s half-close drain for Remote -> TCP
    await tcpToRemote;
    await Promise.race([
      remoteToTcp,
      new Promise<void>((r) => setTimeout(r, NAT_HALF_CLOSE_DRAIN_MS)),
    ]);

    sock.destroy();
    await session.closeGracefully(500);
  } catch (err) {
    deps.logger?.debug(
      `NAT stream ${streamId} error:`,
      err instanceof Error ? err.message : String(err)
    );
    tcpSocket?.destroy();
    await session.closeGracefully(500).catch(() => session.abort());
  } finally {
    deps.signal.removeEventListener('abort', onAbort);
  }
}
