import net from 'node:net';
import type { Duplex } from 'node:stream';
import tls from 'node:tls';
import type { Logger } from '../types.js';
import { shouldBypassDoH } from './doh.js';
import { pickEchConfig } from './ech-config.js';
import {
  EchRejectionError,
  Tls13CertificateTrustError,
  Tls13HostnameMismatchError,
  connectTls13Ech,
  type Tls13EchSocket,
} from './tls13-ech.js';

const DEFAULT_HANDSHAKE_TIMEOUT_MS = 10_000;

const CA_TRUST_ERROR_CODES = new Set([
  'UNABLE_TO_VERIFY_LEAF_SIGNATURE',
  'SELF_SIGNED_CERT_IN_CHAIN',
  'DEPTH_ZERO_SELF_SIGNED_CERT',
  'CERT_HAS_EXPIRED',
  'CERT_NOT_YET_VALID',
  'UNABLE_TO_GET_ISSUER_CERT',
  'UNABLE_TO_GET_ISSUER_CERT_LOCALLY',
  'CERT_UNTRUSTED',
  'CERT_REVOKED',
  'CERT_REJECTED',
  'UNABLE_TO_DECODE_ISSUER_PUBLIC_KEY',
  'CERT_SIGNATURE_FAILURE',
  'ERR_TLS_CERT_ALTNAME_FORMAT',
]);

const TCP_CONNECT_ERROR_CODES = new Set([
  'ECONNREFUSED',
  'ETIMEDOUT',
  'EHOSTUNREACH',
  'ENETUNREACH',
  'EADDRNOTAVAIL',
]);

export function isCaTrustError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: string; message?: string };
  if (e.code && CA_TRUST_ERROR_CODES.has(e.code)) return true;
  const msg = (e.message ?? '').toLowerCase();
  return (
    msg.includes('self-signed certificate') ||
    msg.includes('self signed certificate') ||
    msg.includes('unable to verify the first certificate') ||
    msg.includes('unable to get local issuer certificate') ||
    msg.includes('certificate has expired') ||
    msg.includes('certificate is not yet valid') ||
    msg.includes('certificate untrusted')
  );
}

export function isHostnameMismatchError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: string; message?: string };
  if (e.code === 'ERR_TLS_CERT_ALTNAME_INVALID') return true;
  const msg = (e.message ?? '').toLowerCase();
  return (
    msg.includes("does not match certificate's altnames") ||
    msg.includes('hostname/ip does not match')
  );
}

export function isTcpConnectError(err: unknown): boolean {
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: string };
  return Boolean(e.code && TCP_CONNECT_ERROR_CODES.has(e.code));
}

export function isSniFallbackEligibleError(err: unknown): boolean {
  // Never fall back on CA trust failures (self-signed, expired, untrusted CA) or plain TCP connect errors
  if (isCaTrustError(err) || isTcpConnectError(err)) {
    return false;
  }
  if (isHostnameMismatchError(err)) {
    return true;
  }
  if (!err || typeof err !== 'object') return false;
  const e = err as { code?: string; message?: string };
  const code = e.code ?? '';
  const msg = (e.message ?? '').toLowerCase();
  return (
    code === 'ECONNRESET' ||
    code.startsWith('ERR_SSL_') ||
    msg.includes('unrecognized name') ||
    msg.includes('handshake failure') ||
    msg.includes('internal error') ||
    msg.includes('alert') ||
    msg.includes('disconnected before secure tls connection') ||
    msg.includes('socket hang up') ||
    msg.includes('eof') ||
    msg.includes('closed before tls handshake')
  );
}

export interface LoopbackTlsBridgeOptions {
  realHost: string;
  remotePort: number;
  resolveIps: () => Promise<string[]>;
  onAllIpsFailed?: () => void;
  /** Enable automatic TLS 1.3 ECH via DoH HTTPS (TYPE 65) records (default true). */
  ech?: boolean;
  /** Explicit raw ECHConfigList bytes (priority 1 override). */
  echConfig?: Buffer | null;
  /** Resolves ECHConfigList bytes from DoH HTTPS (TYPE 65) records when ech=true. */
  resolveEchConfig?: () => Promise<Buffer | null>;
  /** Called when authenticated ECH retry_configs are received so DoH cache can be refreshed. */
  onEchRetryConfigs?: (retryConfigs: Buffer) => void;
  hideSni: boolean;
  sni: string;
  sniFallback: boolean;
  insecureTls: boolean;
  rootCertificates?: Buffer | string | ReadonlyArray<Buffer | string>;
  handshakeTimeoutMs?: number;
  logger?: Logger;
}

/**
 * In-process loopback TLS bridge (127.0.0.1:0 -> outbound TLS >= 1.2 / TLS 1.3 ECH + ALPN h2).
 *
 * Smart Stealth Priority Chain (ECH_SPEC §3.2):
 *   1. Explicit echConfig -> TLS 1.3 ECH
 *   2. Explicit decoy sni -> Stdlib TLS with servername=sni
 *   3. Default ech=true + DoH HTTPS (TYPE 65) supported ECHConfigList -> TLS 1.3 ECH
 *   4. Default hideSni=true -> Stdlib TLS with servername omitted (0x0000 absent)
 *   5. hideSni=false -> Stdlib TLS with servername=realHost (omitted if IP)
 */
export class LoopbackTlsBridge {
  private server: net.Server | null = null;
  private boundPort = 0;
  private closed = false;
  private readonly activeSockets = new Set<Duplex>();
  private runtimeEchConfig: Buffer | null;
  public lastError: Error | null = null;

  constructor(private readonly options: LoopbackTlsBridgeOptions) {
    this.runtimeEchConfig = options.echConfig ? Buffer.from(options.echConfig) : null;
  }

  get port(): number {
    return this.boundPort;
  }

  get address(): string {
    return `127.0.0.1:${this.boundPort}`;
  }

  private computePrimaryWireSni(): string | undefined {
    const customSni = this.options.sni.trim();
    if (customSni) {
      return customSni;
    }
    if (net.isIP(this.options.realHost) !== 0) {
      // RFC 6066 forbids IP literals in SNI
      return undefined;
    }
    if (this.options.hideSni) {
      return undefined;
    }
    return this.options.realHost;
  }

  private canAttemptSniFallback(): boolean {
    return (
      this.options.hideSni &&
      this.options.sni.trim().length === 0 &&
      net.isIP(this.options.realHost) === 0
    );
  }

  async start(): Promise<number> {
    if (this.server) {
      return this.boundPort;
    }
    this.closed = false;

    const srv = net.createServer((localSock) => {
      void this.handleLocalConnection(localSock);
    });
    this.server = srv;

    await new Promise<void>((resolve, reject) => {
      const onErr = (err: Error) => {
        reject(err);
      };
      srv.once('error', onErr);
      srv.listen({ host: '127.0.0.1', port: 0 }, () => {
        srv.off('error', onErr);
        const addr = srv.address();
        if (!addr || typeof addr === 'string') {
          reject(new Error('Failed to obtain loopback bridge port'));
          return;
        }
        this.boundPort = addr.port;
        resolve();
      });
    });

    // Do not keep process alive solely because of an idle server if user exits
    srv.unref();
    return this.boundPort;
  }

  async close(): Promise<void> {
    if (this.closed) return;
    this.closed = true;

    for (const sock of Array.from(this.activeSockets)) {
      try {
        sock.destroy();
      } catch {
        // ignore
      }
    }
    this.activeSockets.clear();

    const srv = this.server;
    this.server = null;
    this.boundPort = 0;

    if (srv) {
      await new Promise<void>((resolve) => {
        srv.close(() => resolve());
      });
    }
  }

  private dialOutboundTls(ip: string, wireSni: string | undefined): Promise<tls.TLSSocket> {
    const timeoutMs = this.options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    const { realHost, remotePort, insecureTls, rootCertificates } = this.options;

    return new Promise<tls.TLSSocket>((resolve, reject) => {
      let settled = false;
      const done = (err: Error | null, sock?: tls.TLSSocket) => {
        if (settled) return;
        settled = true;
        clearTimeout(timer);
        if (err) {
          reject(err);
        } else {
          resolve(sock!);
        }
      };

      const tlsOpts: tls.ConnectionOptions = {
        host: ip,
        port: remotePort,
        ALPNProtocols: ['h2'],
        minVersion: 'TLSv1.2',
        rejectUnauthorized: !insecureTls,
        checkServerIdentity: insecureTls
          ? () => undefined
          : (_hostname, cert) => tls.checkServerIdentity(realHost, cert),
      };

      // Omit servername completely when hidden/IP so TLS ClientHello extension 0x0000 is absent!
      if (wireSni) {
        tlsOpts.servername = wireSni;
      }
      // Only set ca when custom rootCertificates is supplied so system CAs + NODE_EXTRA_CA_CERTS remain active!
      if (rootCertificates !== undefined) {
        tlsOpts.ca = rootCertificates as Buffer | string | Array<Buffer | string>;
      }

      const remote = tls.connect(tlsOpts);

      const timer = setTimeout(() => {
        remote.destroy(new Error(`TLS handshake timed out after ${timeoutMs}ms`));
      }, timeoutMs);
      if (typeof timer.unref === 'function') {
        timer.unref();
      }

      remote.once('secureConnect', () => {
        if (!insecureTls && !remote.authorized) {
          const authErr =
            remote.authorizationError instanceof Error
              ? remote.authorizationError
              : new Error(String(remote.authorizationError || 'TLS peer certificate not authorized'));
          remote.destroy();
          done(authErr);
          return;
        }
        remote.off('error', onError);
        remote.off('close', onPrematureClose);
        done(null, remote);
      });

      const onError = (err: Error) => {
        remote.destroy();
        done(err);
      };
      const onPrematureClose = () => {
        done(new Error('Remote socket closed before TLS handshake completed'));
      };

      remote.once('error', onError);
      remote.once('close', onPrematureClose);
    });
  }

  private async resolveActiveEchConfig(): Promise<Buffer | null> {
    // Priority 1: explicit ech_config override
    if (this.runtimeEchConfig && this.runtimeEchConfig.length > 0) {
      return this.runtimeEchConfig;
    }
    // Priority 2: explicit decoy sni overrides automatic DoH ECH
    if (this.options.sni.trim().length > 0) {
      return null;
    }
    // Priority 3: default ech=true + non-IP/non-localhost + DoH HTTPS (TYPE 65) ECHConfigList
    const echEnabled = this.options.ech ?? true;
    if (!echEnabled || shouldBypassDoH(this.options.realHost) || !this.options.resolveEchConfig) {
      return null;
    }
    try {
      const fetched = await this.options.resolveEchConfig();
      if (fetched && pickEchConfig(fetched)) {
        return fetched;
      }
    } catch {
      // No usable HTTPS/ECH record -> gracefully fall through to Priority 4 (hide_sni)
    }
    return null;
  }

  private async dialOutboundEch(
    ip: string,
    echConfigList: Buffer
  ): Promise<Tls13EchSocket | tls.TLSSocket> {
    const timeoutMs = this.options.handshakeTimeoutMs ?? DEFAULT_HANDSHAKE_TIMEOUT_MS;
    const dialOnce = (cfgBytes: Buffer) =>
      connectTls13Ech({
        host: ip,
        port: this.options.remotePort,
        realHost: this.options.realHost,
        echConfigList: cfgBytes,
        alpn: ['h2'],
        insecureTls: this.options.insecureTls,
        rootCertificates: this.options.rootCertificates,
        timeoutMs,
      });

    try {
      return await dialOnce(echConfigList);
    } catch (err) {
      if (err instanceof EchRejectionError && err.retryConfigs && pickEchConfig(err.retryConfigs)) {
        // Authenticated retry_configs received (outer server cert already verified against public_name!)
        this.options.logger?.info(
          `ECH rejected for ${this.options.realHost}; retrying once with authenticated retry_configs`
        );
        if (this.runtimeEchConfig) {
          this.runtimeEchConfig = Buffer.from(err.retryConfigs);
        }
        this.options.onEchRetryConfigs?.(err.retryConfigs);
        try {
          return await dialOnce(err.retryConfigs);
        } catch (retryErr) {
          return this.handleEchFailure(ip, retryErr);
        }
      }
      return this.handleEchFailure(ip, err);
    }
  }

  private async handleEchFailure(ip: string, err: unknown): Promise<tls.TLSSocket> {
    const error = err instanceof Error ? err : new Error(String(err));

    // Never fall back on TCP connect errors (try next IP) or CA/inner-hostname verification errors!
    if (
      isTcpConnectError(error) ||
      error instanceof Tls13CertificateTrustError ||
      error instanceof Tls13HostnameMismatchError ||
      isCaTrustError(error) ||
      isHostnameMismatchError(error)
    ) {
      throw error;
    }

    const canFallback =
      this.options.sniFallback && net.isIP(this.options.realHost) === 0;
    if (canFallback) {
      this.options.logger?.warn(
        `TLS 1.3 ECH handshake failed for ${this.options.realHost}; retrying with real SNI because sni_fallback=true (${error.message})`
      );
      return this.dialOutboundTls(ip, this.options.realHost);
    }

    this.options.logger?.error(
      `TLS 1.3 ECH handshake failed for ${this.options.realHost} (fail-closed, sni_fallback=false). ` +
        `Options: (1) check server ECH config / DoH HTTPS record, (2) disable ECH with --no-ech / ech: false, ` +
        `or (3) enable --sni-fallback / sni_fallback: true to retry with real SNI. Underlying error: ${error.message}`
    );
    throw error;
  }

  private async connectWithFailover(): Promise<Duplex & { setNoDelay(noDelay?: boolean): void }> {
    const ips = await this.options.resolveIps();
    if (ips.length === 0) {
      throw new Error(`No IP addresses resolved for ${this.options.realHost}`);
    }

    const activeEchConfig = await this.resolveActiveEchConfig();
    const primarySni = this.computePrimaryWireSni();
    const sniHiddenMode = this.canAttemptSniFallback();
    let lastErr: Error = new Error('TLS connection failed');
    let allTcpFailed = true;

    for (const ip of ips) {
      if (this.closed) {
        throw new Error('Loopback TLS bridge closed');
      }

      if (activeEchConfig) {
        try {
          return await this.dialOutboundEch(ip, activeEchConfig);
        } catch (err) {
          const error = err instanceof Error ? err : new Error(String(err));
          lastErr = error;
          if (isTcpConnectError(error)) {
            continue;
          }
          allTcpFailed = false;
          throw error;
        }
      }

      try {
        return await this.dialOutboundTls(ip, primarySni);
      } catch (err) {
        const error = err instanceof Error ? err : new Error(String(err));
        lastErr = error;

        if (isTcpConnectError(error)) {
          // Try next resolved IP
          continue;
        }
        allTcpFailed = false;

        if (sniHiddenMode && isSniFallbackEligibleError(error)) {
          if (this.options.sniFallback) {
            this.options.logger?.warn(
              `SNI-hidden TLS handshake failed for ${this.options.realHost}; retrying with real SNI because sni_fallback=true (${error.message})`
            );
            try {
              return await this.dialOutboundTls(ip, this.options.realHost);
            } catch (retryErr) {
              const rErr = retryErr instanceof Error ? retryErr : new Error(String(retryErr));
              lastErr = rErr;
              throw rErr;
            }
          } else {
            this.options.logger?.error(
              `TLS handshake or certificate hostname check failed for ${this.options.realHost} with hide_sni=true ` +
                `(the server or CDN proxy likely requires SNI, e.g. Cloudflare / multi-vhost Nginx). ` +
                `Options: (1) configure a default TLS cert on the server, (2) set a fronting decoy --sni <domain>, ` +
                `(3) opt out with --no-hide-sni / hide_sni: false, or (4) enable --sni-fallback / sni_fallback: true ` +
                `to retry with real SNI on handshake failure. Underlying error: ${error.message}`
            );
            throw error;
          }
        }

        // CA verification error or non-TCP TLS error: fail closed immediately
        throw error;
      }
    }

    if (allTcpFailed) {
      this.options.onAllIpsFailed?.();
    }
    throw lastErr;
  }

  private async handleLocalConnection(localSock: net.Socket): Promise<void> {
    // Reject non-loopback peers
    const peer = localSock.remoteAddress ?? '';
    if (peer !== '127.0.0.1' && peer !== '::ffff:127.0.0.1' && peer !== '::1') {
      localSock.destroy();
      return;
    }

    // Pause local socket immediately so zero HTTP/2 bytes are read before TLS verification succeeds
    localSock.pause();
    localSock.setNoDelay(true);
    this.activeSockets.add(localSock);

    let localClosed = false;
    const onLocalEarlyClose = () => {
      localClosed = true;
      this.activeSockets.delete(localSock);
    };
    localSock.once('close', onLocalEarlyClose);
    localSock.on('error', () => {
      // Prevent unhandled socket error crashes
    });

    let remote: Duplex & { setNoDelay(noDelay?: boolean): void };
    try {
      remote = await this.connectWithFailover();
    } catch (err) {
      const error = err instanceof Error ? err : new Error(String(err));
      this.lastError = error;
      this.options.logger?.debug(
        `Loopback TLS bridge dial failed for ${this.options.realHost}:${this.options.remotePort}: ${error.message}`
      );
      localSock.destroy();
      this.activeSockets.delete(localSock);
      return;
    }

    if (this.closed || localClosed || localSock.destroyed) {
      remote.destroy();
      localSock.destroy();
      this.activeSockets.delete(localSock);
      return;
    }

    localSock.off('close', onLocalEarlyClose);
    remote.setNoDelay(true);
    this.activeSockets.add(remote);

    const teardown = () => {
      this.activeSockets.delete(localSock);
      this.activeSockets.delete(remote);
      if (!localSock.destroyed) localSock.destroy();
      if (!remote.destroyed) remote.destroy();
    };

    localSock.once('error', teardown);
    localSock.once('close', teardown);
    remote.once('error', teardown);
    remote.once('close', teardown);

    // Verification succeeded: now start bidirectional TCP <-> TLS forwarding
    localSock.pipe(remote);
    remote.pipe(localSock);
    localSock.resume();
  }
}
