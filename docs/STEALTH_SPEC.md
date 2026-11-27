# nz-sdk Stealth Transport Specification (DoH & Hidden SNI)

> Specification for default-on **DNS over HTTPS (RFC 8484 DoH)** and **Hidden SNI** (omitted TLS `server_name` extension / optional decoy SNI) across both the Python (`python/`) and Node.js/TypeScript (`node/`) SDKs.

---

## 1. Goals & Threat Model

When connecting a Nezha agent to a dashboard over TLS (`tls: true`), two metadata fields leak the dashboard's domain name in cleartext to passive network observers (ISP, corporate/host firewalls, DPI):

1. **Plaintext DNS (UDP/53)**: Resolving `panel.example.com` reveals the queried domain before TCP connect.
2. **TLS ClientHello SNI (RFC 6066 extension `0x0000`)**: The TLS handshake transmits `server_name = panel.example.com` in cleartext.

`nz-sdk` mitigates both leaks **by default** (`doh: true`, `hide_sni: true`) while preserving:
- **Exact HTTP/2 `:authority` routing** (`real_host:port`) so gRPC servers and reverse proxies route requests normally.
- **Full X.509 cryptographic authentication** (CA chain validation + RFC 6125 hostname/SAN matching against the **real** server hostname) whenever `insecure_tls: false`. There is **no** silent downgrade to unverified TLS.
- **100% upstream Nezha protocol wire compatibility** (`proto/nezha.proto`, `ReportConfig`, `ApplyConfig`, `ServerTransferApply`).

### TLS ECH (Encrypted Client Hello, RFC 9849)

Empirical runtime inspection confirmed:
- **Python 3.10–3.14** (`ssl` linked against OpenSSL 3.5.x): `ssl` / `ssl.SSLContext` expose **no** ECH APIs.
- **Node.js 18–26** (`node:tls` linked against OpenSSL 3.x–4.1): `node:tls` / `SecureContext` expose **no** ECH APIs.

Because neither stdlib exposes ECH, `nz-sdk` implements a self-contained **TLS 1.3 (RFC 8446) + HPKE (RFC 9180) + ECH (RFC 9849)** client directly inside `LoopbackTLSBridge` (enabled by default via `ech: true`, discovering `ECHConfigList` from DoH `HTTPS` TYPE 65 records). See **[`docs/ECH_SPEC.md`](ECH_SPEC.md)** for the full ECH protocol, cryptography, priority chain (`ECH -> omitted SNI`), and Go 1.27 interop contract. When a target domain publishes no ECH config (e.g., direct VPS), the bridge automatically falls through to the omitted-SNI (`hide_sni: true`) path specified below.

---

## 2. Empirical Findings & Chosen Transport Architecture

### 2.1 Why Direct gRPC Channel Options Cannot Hide SNI

We empirically captured raw TLS ClientHello bytes from both `grpcio` (`1.85.4` / BoringSSL C-core) and `@grpc/grpc-js` (`1.14.7` / `node:tls`):

| Runtime | Direct gRPC Approach Tested | Observed TLS ClientHello SNI | Why Insufficient |
|---|---|---|---|
| Python `grpcio` | `secure_channel("127.0.0.1:port")` + `grpc.default_authority="real.example.com"` | **LEAKED**: `sni="real.example.com"` (`0x0000` present) | BoringSSL copies `grpc.default_authority` into SNI when `ssl_target_name_override` is unset. |
| Python `grpcio` | `secure_channel("127.0.0.1:port")` (no authority override) | Omitted (`0x0000` absent) | Breaks HTTP/2 `:authority` (`127.0.0.1:port`) AND verifies cert against `127.0.0.1` instead of `real.example.com`. |
| Python `grpcio` | `ssl_target_name_override="decoy.example"` + `default_authority="real.example.com"` | `sni="decoy.example"` | BoringSSL verifies peer cert against `"decoy.example"`, failing real-host verification. |
| Node `@grpc/grpc-js` | `new Client("127.0.0.1:port", createSsl(), { "grpc.default_authority": "real.example.com" })` | Fails / hangs on Node 20+ | `channel-credentials.js:153-163` hardcodes `connectionOptions.servername = options['grpc.ssl_target_name_override'] \|\| remoteHost`; passing `""` is falsy and falls back to `remoteHost` (IP literal throws on Node 20+, domain leaks SNI). |

### 2.2 Chosen Unified Architecture: In-Process Loopback TLS Bridge

Both Python and Node SDKs use the same lightweight **in-process loopback TLS bridge** whenever `tls: true` and any stealth/DoH/custom-TLS feature is active (i.e., `hide_sni: true`, `sni != ""`, `doh: true`, or `insecure_tls: true`):

```
┌────────────────────────────────────────────────────────────────────────────┐
│                         nz-sdk Process (Python / Node)                     │
│                                                                            │
│  ┌──────────────────────────┐        ┌───────────────────────────────────┐ │
│  │ gRPC Client Channel      │ h2c    │ Loopback TLS Bridge               │ │
│  │ target: 127.0.0.1:<ephm> ├───────►│ binds 127.0.0.1:0 (loopback only) │ │
│  │ :authority = real:port   │ local  │                                   │ │
│  └──────────────────────────┘        │ 1. Resolve real host via DoH      │ │
│                                      │    (RFC 8484 over IP-based HTTPS) │ │
│                                      │ 2. Open outbound TLS >= 1.2       │ │
│                                      │    ALPN=["h2"], SNI=omitted|decoy │ │
│                                      │ 3. Verify CA chain + RFC 6125     │ │
│                                      │    SAN/CN against REAL host       │ │
│                                      │ 4. Bidirectional TCP<->TLS pipe   │ │
│                                      └─────────────────┬─────────────────┘ │
└────────────────────────────────────────────────────────┼───────────────────┘
                                                         │ TLS 1.2/1.3 (ALPN h2)
                                                         │ ClientHello: NO SNI (0x0000 absent)
                                                         │   or decoy SNI
                                                         ▼
                                            ┌─────────────────────────┐
                                            │ DoH-Resolved Server IP  │
                                            │ Sees :authority = real  │
                                            └─────────────────────────┘
```

**Empirically verified properties (both Python 3.13 + `grpcio 1.85` and Node 26 + `@grpc/grpc-js 1.14`)**:
1. Raw TLS ClientHello has extension `0x0000` (`server_name`) **100% absent** when `hide_sni: true` and `sni == ""`.
2. Raw TLS ClientHello has `server_name = "<decoy>"` when `sni = "<decoy>"`.
3. Remote gRPC server observes exact HTTP/2 `:authority = <real_host>:<port>` (`call.getHost()` / `:authority` metadata).
4. Untrusted CA certificates and certificates whose SAN/CN does not match `<real_host>` are **rejected before a single HTTP/2 byte is forwarded** when `insecure_tls: false`.
5. **Bonus improvements**:
   - Eliminates Python's previous 2-connection `insecure_tls` pre-probe hack (`_fetch_insecure_peer_tls_info`).
   - Eliminates Node's previous IP-literal workaround (`grpc.ssl_target_name_override = 'localhost'`) which leaked `"localhost"` in SNI for IP servers.
   - Guarantees gRPC's internal c-ares/OS DNS resolver **never** emits a plaintext UDP/53 query for the server hostname.

### 2.3 Connection Mode Decision Matrix

| `tls` | Stealth / DoH State | Transport Path |
|---|---|---|
| `false` | `doh: false` (or IP / `localhost`) | Direct `insecure_channel(server)` |
| `false` | `doh: true` + domain host | Resolve domain via DoH → `insecure_channel("<resolved_ip>:<port>")` with `grpc.default_authority = "<real_host>:<port>"` (no bridge needed) |
| `true` | `doh: false`, `hide_sni: false`, `sni == ""`, `insecure_tls: false`, non-IP host | Direct `secure_channel(server)` (or bridge — both are valid; direct avoids loopback hop when user opted out of all stealth features) |
| `true` | **Any** of: `hide_sni: true`, `sni != ""`, `doh: true`, `insecure_tls: true`, IP-literal server | **Loopback TLS Bridge** (`127.0.0.1:0`) + `insecure_channel("127.0.0.1:<bridge_port>")` with `grpc.default_authority = "<real_host>:<port>"` |

---

## 3. DoH (DNS over HTTPS) Specification

### 3.1 Defaults & IP-Based Resolvers

`doh` defaults to **`true`**.

Default resolver list (`DEFAULT_DOH_SERVERS`), intentionally **IP-based** so bootstrapping DoH itself requires **zero** plaintext DNS lookups AND sends **zero** SNI (RFC 6066 forbids IP literals in SNI):

```text
https://1.1.1.1/dns-query      (Cloudflare, global anycast, valid IP SAN cert)
https://8.8.8.8/dns-query      (Google Public DNS, global anycast, valid IP SAN cert)
https://223.5.5.5/dns-query    (AliDNS, mainland China / APAC, valid IP SAN cert)
https://1.12.12.12/dns-query   (DNSPod / Tencent, mainland China / APAC, valid IP SAN cert)
```

> **Why include both global and CN/APAC IP resolvers?** Empirical testing confirmed that `1.1.1.1` and `8.8.8.8` time out in mainland China while `223.5.5.5` and `1.12.12.12` answer RFC 8484 `POST /dns-query` HTTP 200 in `< 50 ms` with valid CA-signed IP SAN certificates (and `9.9.9.9` rejects HTTP/1.1 with `505 HTTP Version Not Supported`, so it is excluded from defaults).

### 3.2 Resolution Strategy: Sticky-Winner + Parallel Race

To avoid multi-second sequential timeouts when some default resolvers are unreachable in a given region:

1. **Cold start (no sticky winner yet) or multiple resolvers**:
   - Launch RFC 8484 queries across the configured resolvers concurrently (or race sticky winner first, hedging to the remaining resolvers after `250 ms` if the sticky winner has not answered).
   - The **first** resolver returning HTTP `200` with a valid RFC 8484 DNS wire response (`QR=1`, `RCODE=0`, at least one matching answer record) wins, cancels in-flight loser requests, and is cached as `sticky_resolver`.
   - If a resolver returns `RCODE=3` (`NXDOMAIN`), wait for remaining in-flight resolvers before treating as `NXDOMAIN` (handles split-horizon / poisoned resolvers cleanly); if all reachable resolvers agree on `NXDOMAIN` or zero records, return empty.
2. **Per-request HTTP timeout**: `5.0 seconds`.
3. **Custom `doh_servers`**:
   - Every URL MUST use `https://` scheme (validated in `AgentConfig.validate()`).
   - If a custom URL uses a hostname rather than an IP literal, log at `DEBUG` level that resolving the custom DoH server hostname itself uses system DNS.

### 3.3 RFC 8484 Binary Wire Protocol

- **HTTP Method**: `POST` (avoids query-string logging in HTTP proxies/middleboxes).
- **Required Headers**:
  - `Content-Type: application/dns-message`
  - `Accept: application/dns-message`
- **DNS Query Packet (RFC 1035 + RFC 8484 §4.1)**:
  - Header (12 bytes, big-endian):
    - `ID = 0x0000` (RFC 8484 §4.1 recommends `0` for HTTP caching)
    - `Flags = 0x0100` (`RD = 1`, standard query)
    - `QDCOUNT = 1`, `ANCOUNT = 0`, `NSCOUNT = 0`, `ARCOUNT = 0`
  - Question section:
    - `QNAME`: IDNA/punycode-encoded ASCII labels, each prefixed by 1-byte length (`1..63`), terminated by `0x00` (max wire length `255`).
    - `QTYPE`: `1` (`A`), `28` (`AAAA`), and optional helper for `65` (`HTTPS`).
    - `QCLASS`: `1` (`IN`).
- **DNS Response Parser Requirements**:
  - Reject responses shorter than 12 bytes or with `QR == 0` (`(flags & 0x8000) == 0`).
  - Check `RCODE = flags & 0x000F` (`0 = NOERROR`, `3 = NXDOMAIN`).
  - Implement RFC 1035 label compression (`(byte & 0xC0) == 0xC0`) with strict bounds checking and maximum pointer-hop limit (e.g., `<= 16` hops) to prevent infinite loops or OOB reads on malformed packets.
  - Extract `A` (`rtype == 1, rdlen == 4`) and `AAAA` (`rtype == 28, rdlen == 16`) records, skipping CNAME/other intermediate records safely.
  - Extract `HTTPS` (`rtype == 65`) via dedicated helper `resolve_https_record(host)` parsing SvcPriority + TargetName + SvcParams (including key `1` `alpn` and key `5` `ech` raw bytes) as a forward-compatible ECH extension point.
- **Dual-Stack Querying**:
  - Query `A` (TYPE 1) and `AAAA` (TYPE 28) concurrently for each domain resolution.
  - Return ordered list of resolved IP strings with IPv4 addresses first followed by IPv6 addresses (unless only one family exists), so the bridge/dialer can fall back across multiple IPs if the first IP refuses/times out.

### 3.4 Automatic Bypass & Caching

1. **Mandatory Bypass (never call DoH)**:
   - IPv4 literals (e.g., `127.0.0.1`, `10.0.0.5`)
   - IPv6 literals (e.g., `::1`, `2001:db8::1`)
   - `localhost`, `localhost.`, `*.localhost`, `*.local`
2. **TTL-Based In-Memory Cache**:
   - Keyed by lowercase normalized hostname (without trailing dot).
   - Store `(ips: list[str], expires_at: monotonic_seconds)`.
   - Effective TTL = `clamp(min_answer_ttl, 30, 3600)` seconds (default `60s` if no TTL present).
   - Bound cache to `256` entries (evict oldest/expired on insert).
   - Invalidate cached entry for a hostname when all cached IPs fail TCP connection so DNS failovers/rotations recover immediately on the next reconnect cycle.

### 3.5 Fallback Policy (`doh_fallback_system_dns`)

- **Default**: `doh_fallback_system_dns: true`.
  - When **any** DoH server succeeds (returns `>= 1` IP), system DNS is **never** called (zero UDP/53 queries).
  - ONLY when all DoH resolvers fail (network timeout, TLS error, HTTP non-200, or all return empty/`NXDOMAIN` on a private split-horizon intranet domain):
    - If `doh_fallback_system_dns: true`: log a `WARNING` (`"DoH resolution failed for <host>; falling back to system DNS"`), then resolve via OS `getaddrinfo` / `dns.promises.lookup`.
    - If `doh_fallback_system_dns: false` (**strict no-leak mode**): raise a `DoHResolutionError` without touching system DNS.

### 3.6 Scope Boundary: Transport vs Probes & GeoIP

- **Agent gRPC transport (`config.server`)**: **USES DoH** when `doh: true`.
- **Service monitor probes (`TaskTypeHTTPGet`, `TaskTypeTCPPing`, `TaskTypeICMPPing`)**: **SEPARATE (do NOT use stealth DoH)**. Service monitors measure real host DNS/network reachability and follow upstream `config.dns` semantics.
- **GeoIP public IP discovery (`ReportGeoIP`)**: **SEPARATE (do NOT use stealth DoH)**. GeoIP intentionally performs forced single-stack IPv4 vs IPv6 HTTP probes against `cfList` / `custom_ip_api` and already supports `config.dns`.

---

## 4. Hidden SNI Specification

### 4.1 Behavior Modes

Let `real_host` be the parsed hostname from `config.server` (stripped of brackets for IPv6 and port).

| Config Combination | Wire TLS SNI (`0x0000` extension) | X.509 Cert Verification (`insecure_tls: false`) | HTTP/2 `:authority` |
|---|---|---|---|
| `hide_sni: true`, `sni: ""` *(default)* | **OMITTED** (`0x0000` absent) | Full CA chain + RFC 6125 SAN/CN match against **`real_host`** | `<real_host>:<port>` |
| `sni: "decoy.example"` *(non-empty)* | Sent as **`"decoy.example"`** (overrides `hide_sni`) | Full CA chain + RFC 6125 SAN/CN match against **`real_host`** | `<real_host>:<port>` |
| `hide_sni: false`, `sni: ""`, domain host | Sent as **`real_host`** | Full CA chain + RFC 6125 SAN/CN match against **`real_host`** | `<real_host>:<port>` |
| Any IP literal (`1.2.3.4` / `[::1]`), `sni: ""` | **OMITTED** (RFC 6066 forbids IP in SNI) | Full CA chain + IP SAN match against **`real_host`** | `<real_host>:<port>` |
| Any of above + `insecure_tls: true` | Same SNI rule as above | Disabled (loud security warning logged) | `<real_host>:<port>` |

> **Why verify certificate against `real_host` even when decoy `sni` is set?**
> Verifying against `real_host` ensures cryptographic authentication of the actual Nezha dashboard endpoint (prevents a MITM holding a cert for `decoy.example` from impersonating the panel). It works seamlessly with single-origin servers, reverse proxies configured with a default certificate covering `real_host`, and multi-SAN certs.

### 4.2 Critical Compatibility Design: Strict-SNI Proxies & `sni_fallback`

Multi-tenant CDNs (Cloudflare) and SNI-routed reverse proxies (Nginx/Caddy without a matching default `server` certificate) may react to an omitted SNI in two ways:
1. Abort the TLS handshake with a fatal TLS alert (`unrecognized_name` alert 112, `handshake_failure` alert 40, `internal_error` alert 80, or immediate EOF before ServerHello).
2. Complete TLS using an unrelated default/fallback certificate whose SANs do **not** match `real_host` (triggering our strict hostname verification failure).

#### Default Policy: Fail-Closed (`sni_fallback: false`)

- **`sni_fallback` MUST default to `false`**.
- **Security rationale**: If `sni_fallback` defaulted to `true`, any on-path DPI/MITM could inject a single TLS alert or TCP RST on the SNI-less ClientHello to force an automatic **SNI downgrade attack**, silently leaking `real_host` in cleartext while the user believes `hide_sni: true` is protecting them.
- **Actionable diagnostics on failure**: Whenever `hide_sni: true` (with `sni == ""`) encounters a TLS handshake alert/EOF or certificate hostname mismatch and `sni_fallback: false`, the SDK MUST log a clear, actionable `ERROR`/`WARNING` explaining:
  > TLS handshake or certificate hostname check failed for `<real_host>` with `hide_sni=true` (the server or CDN proxy likely requires SNI, e.g. Cloudflare / multi-vhost Nginx). Options: (1) configure a default TLS cert on the server, (2) set a fronting decoy `--sni <domain>`, (3) opt out with `--no-hide-sni` / `hide_sni: false`, or (4) enable `--sni-fallback` / `sni_fallback: true` to retry with real SNI on handshake failure.

#### Explicit Opt-In: `sni_fallback: true`

When the user explicitly sets `sni_fallback: true` (and `hide_sni: true`, `sni == ""`, and `real_host` is not an IP literal):
- **Trigger conditions** (ONLY these two):
  1. TLS handshake failure (TLS alert / EOF during handshake), OR
  2. Post-handshake certificate **hostname mismatch** (proxy served a valid CA-signed default cert for a different host).
- **Never triggers fallback on**:
  - Untrusted/expired/self-signed CA chain error (unless `insecure_tls: true`) — falling back would not fix an untrusted CA and must not mask MITM!
  - Explicit decoy `sni != ""` — user explicitly asked for a specific SNI.
- **Action**: Log a loud `WARNING` (`"SNI-hidden TLS handshake failed for <real_host>; retrying with real SNI because sni_fallback=true"`), then retry that outbound TLS dial with `wire_sni = real_host` and full CA + `real_host` verification.

### 4.3 Runtime-Specific Implementation Details (CRITICAL GOTCHAS)

#### Python (`asyncio` + `ssl` + `_x509.py`)
1. **MANDATORY `server_hostname=""` (NEVER `None`!)**:
   - In CPython `asyncio.BaseEventLoop.create_connection`:
     ```python
     if server_hostname is None and ssl:
         server_hostname = host  # <-- WOULD LEAK SNI IF host IS A DOMAIN!
     ```
   - Always pass `server_hostname=""` (empty string) to omit the SNI extension (`0x0000`). Empirically verified: `server_hostname=""` yields `has_sni_ext = False` in OpenSSL 3.x / Python 3.10–3.14.
2. **SSLContext setup**:
   ```python
   ctx = ssl.create_default_context(cadata=root_certificates.decode("ascii") if root_certificates else None)
   ctx.minimum_version = ssl.TLSVersion.TLSv1_2
   ctx.set_alpn_protocols(["h2"])
   ctx.check_hostname = False  # We verify against real_host manually post-handshake
   ctx.verify_mode = ssl.CERT_NONE if insecure_tls else ssl.CERT_REQUIRED
   ```
3. **Post-handshake RFC 6125 verification (when `insecure_tls=False`)**:
   - Since `ssl.match_hostname` was removed in Python 3.12, implement `verify_cert_hostname(cert_dict, der_bytes, expected_host)` in `nz_sdk/_x509.py`:
     - If `expected_host` is an IP literal (`ipaddress.ip_address`): match canonical IP against SAN `IP Address` entries ONLY (never CN).
     - If `expected_host` is a DNS name: lowercase, strip trailing `.`, IDNA ASCII encode.
       - If any `DNS` SANs exist, match ONLY against `DNS` SANs (no CN fallback when SANs are present, per RFC 6125).
       - Otherwise fall back to Subject `commonName`.
       - Wildcard rule: `*.domain.tld` (at least 3 labels; `*` must be the entire leftmost label; matches exactly one non-empty leftmost label).
     - On mismatch: immediately close TLS stream before forwarding any bytes and raise `CertificateHostnameMismatchError`.
4. **Loopback bridge socket hygiene**:
   - Bind `asyncio.start_server(..., host="127.0.0.1", port=0)`.
   - Verify accepted peer address is `127.0.0.1`.
   - Set `TCP_NODELAY = 1` on both local and remote sockets.
   - Apply `10.0s` timeout to outbound `asyncio.open_connection(...)`.
   - Track all active client tasks & sockets; on `bridge.close()`, close listener, cancel/close active pipes cleanly, and `await server.wait_closed()`.
   - Configure `grpc.aio.insecure_channel(f"127.0.0.1:{bridge.port}", options=[..., ("grpc.default_authority", real_authority)])`.

#### Node.js (`node:net` + `node:tls` + `@grpc/grpc-js`)
1. **Omitting SNI in `node:tls`**:
   - Simply **omit** the `servername` property from `tls.ConnectionOptions` (or pass `undefined`) when omitting SNI! Empirically verified: `hasSniExt = false`.
   - When sending a decoy SNI (`sni != ""`) or real SNI (`hide_sni: false` for domain host), set `tlsOpts.servername = wireSni`.
2. **TLS options & verification**:
   ```ts
   const tlsOpts: tls.ConnectionOptions = {
     host: resolvedIp,
     port: remotePort,
     ALPNProtocols: ['h2'],
     minVersion: 'TLSv1.2',
     rejectUnauthorized: !insecureTls,
     checkServerIdentity: insecureTls
       ? () => undefined
       : (_hostname, cert) => tls.checkServerIdentity(realHost, cert),
   };
   if (wireSni) {
     tlsOpts.servername = wireSni;
   }
   if (rootCertificates) {
     tlsOpts.ca = rootCertificates; // Omit when null/undefined to preserve system CAs + NODE_EXTRA_CA_CERTS!
   }
   ```
   - **Important**: Distinguish CA errors (e.g., `UNABLE_TO_VERIFY_LEAF_SIGNATURE`, `SELF_SIGNED_CERT_IN_CHAIN`, `CERT_HAS_EXPIRED`) from hostname mismatch (`ERR_TLS_CERT_ALTNAME_INVALID`) so `sni_fallback: true` ONLY triggers on TLS handshake alert/EOF or `ERR_TLS_CERT_ALTNAME_INVALID`.
3. **Loopback bridge socket hygiene**:
   - `net.createServer((localSock) => { localSock.pause(); ... })` bound strictly to `host: '127.0.0.1', port: 0`.
   - Reject non-`127.0.0.1` `localSock.remoteAddress`.
   - Set `localSock.setNoDelay(true)` and `remote.setNoDelay(true)`.
   - Apply `10_000 ms` handshake timeout on outbound `tls.connect(...)`.
   - Resume `localSock` and `localSock.pipe(remote); remote.pipe(localSock)` ONLY inside the `secureConnect` callback (after TLS + `checkServerIdentity` succeed!).
   - Track all active sockets in a `Set<net.Socket>`; on `bridge.close()`, destroy all tracked sockets and await `server.close()`.
   - Configure `new NezhaService(\`127.0.0.1:${bridge.port}\`, grpc.credentials.createInsecure(), { ..., 'grpc.default_authority': realAuthority })`.

---

## 5. Configuration, Environment Variables & CLI Contract

Identical across Python (`nz_sdk`) and Node.js (`nz-sdk`):

| Config Field | Env Var (`NZ_*`) | CLI Flags | Type | Default | Validation |
|---|---|---|---|---|---|
| `doh` | `NZ_DOH` | `--doh` / `--no-doh` | `bool` | `true` | Boolean |
| `doh_servers` | `NZ_DOH_SERVERS` | `--doh-server <url>` (repeatable) | `string[]` | `["https://1.1.1.1/dns-query", "https://8.8.8.8/dns-query", "https://223.5.5.5/dns-query", "https://1.12.12.12/dns-query"]` | Each entry must be valid `https://` URL |
| `doh_fallback_system_dns` | `NZ_DOH_FALLBACK_SYSTEM_DNS` | `--doh-fallback` / `--no-doh-fallback` | `bool` | `true` | Boolean |
| `hide_sni` | `NZ_HIDE_SNI` | `--hide-sni` / `--no-hide-sni` | `bool` | `true` | Boolean |
| `sni` | `NZ_SNI` | `--sni <host>` | `string` | `""` | Empty or valid DNS hostname (no scheme/port/whitespace/IP literal) |
| `sni_fallback` | `NZ_SNI_FALLBACK` | `--sni-fallback` / `--no-sni-fallback` | `bool` | `false` | Boolean |

### Precedence Order
1. Built-in defaults (`doh=true`, `hide_sni=true`, `doh_fallback_system_dns=true`, `sni=""`, `sni_fallback=false`)
2. Local `config.yml` (loads both upstream keys AND the 6 stealth keys if present)
3. `NZ_*` environment variables (`NZ_DOH`, `NZ_DOH_SERVERS` as comma-separated or JSON array, `NZ_DOH_FALLBACK_SYSTEM_DNS`, `NZ_HIDE_SNI`, `NZ_SNI`, `NZ_SNI_FALLBACK`)
4. Explicit CLI flags / programmatic `overrides`

### Upstream Wire Compatibility Rules
- **`to_upstream_dict()` (Python) / `toUpstreamConfig()` (Node)** MUST continue returning **only** the 25 upstream keys from `SPEC.md §3.1`. `TaskTypeReportConfig` (12) MUST NEVER leak SDK-only stealth fields to `nezhahq/nezha`.
- **`TaskTypeApplyConfig` (13) and `TaskTypeServerTransferApply` (14)** MUST preserve all 6 active stealth fields when merging incoming partial upstream configs.
- **Local `save_config()`**:
  - When all 6 stealth fields equal their defaults, serialize only the 25 upstream keys (preserving byte-clean upstream `config.yml` output).
  - When any stealth field was customized (non-default), preserve those non-default stealth keys in the saved local YAML so an `ApplyConfig` reload does not erase local stealth settings.

---

## 6. Verification Contract

Both SDK test suites (`python/tests/` and `node/tests/`) AND the Go interop harness (`tests/interop/`) MUST verify all of the following:

### 6.1 Unit & Local Integration Tests (Python & Node)
1. **RFC 8484 DoH Wire Codec & Resolver**:
   - DNS query encoder builds valid RFC 1035/8484 binary packets for `A` (1), `AAAA` (28), `HTTPS` (65) with `ID=0, RD=1`.
   - DNS response parser handles `A`, `AAAA`, CNAME chains, RFC 1035 compression pointers, and rejects cyclic/truncated pointers safely.
   - Local mock HTTPS RFC 8484 DoH server verifies:
     - Domain resolution succeeds over `POST /dns-query` (`Content-Type: application/dns-message`) with **zero** calls to system DNS.
     - TTL cache returns cached IPs without re-querying until expiry, and clears on `invalidate()`.
     - IP literals (`127.0.0.1`, `::1`) and `localhost` bypass DoH completely (mock DoH hit count = 0).
     - Racing multiple resolvers succeeds quickly even when the first resolver hangs/500s.
     - When all DoH resolvers fail: `doh_fallback_system_dns=false` raises error without calling system DNS; `doh_fallback_system_dns=true` logs warning and falls back.
2. **Raw TLS ClientHello Inspection & Loopback Bridge**:
   - Transparent TCP sniffer parses raw TLS ClientHello bytes before forwarding to a local TLS gRPC server:
     - `hide_sni=true, sni=""` → **`0x0000` SNI extension is ABSENT** (`has_sni_ext == False`), RPC succeeds, server observes exact `:authority = real.panel.test:<port>`.
     - `sni="decoy.example"` → **`0x0000` SNI extension equals `"decoy.example"`**, RPC succeeds, server observes exact `:authority = real.panel.test:<port>`.
     - `hide_sni=false, sni=""` → **`0x0000` SNI extension equals `"real.panel.test"`**, RPC succeeds.
3. **Strict X.509 Verification Under Hidden SNI**:
   - Note: Test CA/server certs MUST include `subjectKeyIdentifier=hash` and `authorityKeyIdentifier=keyid:always` (required by Python 3.13+ OpenSSL 3.5 `VERIFY_X509_STRICT`).
   - `hide_sni=true, insecure_tls=false` against untrusted CA → **FAILS** (no RPC reaches server).
   - `hide_sni=true, insecure_tls=false` against trusted CA with wrong SAN (`other.panel.test`) → **FAILS** (no RPC reaches server).
   - Wildcard SAN (`*.panel.test`) matches `api.panel.test` and rejects `a.b.panel.test` and `panel.test`.
   - `hide_sni=true, insecure_tls=true` against self-signed/mismatched cert → **SUCCEEDS** with `has_sni_ext == False`.
4. **SNI Fallback Semantics**:
   - Mock TLS server that sends fatal `unrecognized_name` alert when ClientHello has no SNI, and accepts when `SNI == "real.panel.test"`:
     - With `hide_sni=true, sni_fallback=false` (default) → **FAILS** (never leaks real SNI!).
     - With `hide_sni=true, sni_fallback=true` → retries with `SNI == "real.panel.test"` and **SUCCEEDS**.
5. **Config & Upstream Isolation**:
   - Verify defaults (`doh=True`, `hide_sni=True`, `doh_fallback_system_dns=True`, `sni=""`, `sni_fallback=False`).
   - Verify `NZ_*` env vars and CLI flags (`--doh`/`--no-doh`, `--doh-server`, `--doh-fallback`/`--no-doh-fallback`, `--hide-sni`/`--no-hide-sni`, `--sni`, `--sni-fallback`/`--no-sni-fallback`).
   - Verify `to_upstream_dict()` / `ReportConfig` contains **zero** stealth keys, and `ApplyConfig` preserves active stealth fields.

### 6.2 Go Wire-Interop Harness (`tests/interop/`)
Add dedicated stealth interop checks run against BOTH Python and Node agents:
1. **Stealth TLS + DoH Check**:
   - Start a local Go mock RFC 8484 DoH HTTPS server (answering `A 127.0.0.1` for `stealth.panel.test`, tracking hit count) and a Go TLS gRPC `NezhaService` behind a raw-byte ClientHello inspector (capturing SNI extension presence/value AND checking incoming gRPC `:authority` metadata).
   - Run Python & Node agents with `server: "stealth.panel.test:<port>"`, `tls: true`, `doh: true`, `doh_servers: ["https://127.0.0.1:<doh_port>/dns-query"]`, `hide_sni: true` (using the test CA via `SSL_CERT_FILE` / `NODE_EXTRA_CA_CERTS`).
   - Assert:
     - Mock DoH server received `>= 1` RFC 8484 `POST /dns-query` for `stealth.panel.test`.
     - Raw TLS ClientHello had **NO** `0x0000` SNI extension (`hasSNI == false`).
     - Server received `:authority == "stealth.panel.test:<port>"`.
     - `ReportSystemInfo2` + `ReportSystemState` succeeded end-to-end with verified TLS!
2. **Decoy SNI Check**:
   - Re-run with `--sni decoy.example`; assert ClientHello `sni == "decoy.example"`, `:authority == "stealth.panel.test:<port>"`, and RPC succeeds against the `stealth.panel.test` cert.
3. **Cert Verification Failure Check**:
   - Connect to a server presenting a trusted-CA cert for `wrong.panel.test` with `hide_sni=true, insecure_tls=false`; assert agent fails to register (`ReportSystemInfo2` never received).
