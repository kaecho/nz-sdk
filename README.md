# nz-sdk

[![CI](https://github.com/kaecho/nz-sdk/actions/workflows/ci.yml/badge.svg)](https://github.com/kaecho/nz-sdk/actions/workflows/ci.yml)
[![PyPI](https://img.shields.io/pypi/v/nz-sdk)](https://pypi.org/project/nz-sdk/)
[![npm](https://img.shields.io/npm/v/nz-sdk)](https://www.npmjs.com/package/nz-sdk)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](./LICENSE)

Wire-compatible native **Python** and **Node.js / TypeScript** SDK reimplementations of [`nezhahq/agent`](https://github.com/nezhahq/agent) (Nezha Monitoring v1/v2).

Embed a full-featured Nezha agent directly inside your Python or Node.js application — with programmatic lifecycle control, custom metric collectors, task hooks, and zero Go binary dependencies — or run it standalone via the included `nz-agent` CLI.

---

## Packages

| Ecosystem | Package | Import | CLI | Runtime |
|---|---|---|---|---|
| **Python** | [`nz-sdk`](https://pypi.org/project/nz-sdk/) | `import nz_sdk` | `nz-agent` / `python -m nz_sdk` | Python `>= 3.10` |
| **Node.js / TypeScript** | [`nz-sdk`](https://www.npmjs.com/package/nz-sdk) | `import { NezhaAgent } from "nz-sdk"` (ESM & CJS) | `nz-agent` | Node.js `>= 18` |

---

## Quickstart

### Python SDK

```bash
pip install nz-sdk
```

#### Async Programmatic Usage

```python
import asyncio
from nz_sdk import AgentConfig, NezhaAgent

async def main() -> None:
    config = AgentConfig(
        server="data.example.com:443",
        client_secret="your-agent-secret",
        tls=True,
        report_delay=3,
        # Optional: disable remote execution when embedding for telemetry only
        disable_command_execute=True,
    )

    async with NezhaAgent(
        config,
        on_connected=lambda boot_time: print(f"Connected (dashboard boot={boot_time})"),
        on_state_reported=lambda state: print(f"CPU={state.cpu:.1f}% Mem={state.mem_used}"),
    ) as agent:
        await agent.run_forever()

asyncio.run(main())
```

#### Synchronous Wrapper

```python
from nz_sdk import AgentConfig, SyncNezhaAgent

config = AgentConfig.from_yaml("config.yml")  # also overlays NZ_* environment variables
with SyncNezhaAgent(config) as agent:
    agent.run_forever()
```

#### Python CLI

```bash
nz-agent -c config.yml
# or via environment variables:
NZ_SERVER="data.example.com:443" NZ_CLIENT_SECRET="your-agent-secret" NZ_TLS=true nz-agent
# or as a module:
python -m nz_sdk -c config.yml
```

---

### Node.js / TypeScript SDK

```bash
npm install nz-sdk
```

#### ESM / TypeScript Usage

```ts
import { NezhaAgent } from "nz-sdk";

const agent = new NezhaAgent({
  server: "data.example.com:443",
  client_secret: "your-agent-secret",
  tls: true,
  report_delay: 3,
  // Optional: disable remote execution when embedding for telemetry only
  disable_command_execute: true,
});

agent.on("connected", ({ server, dashboardBootTime }) => {
  console.log(`Connected to ${server} (dashboard boot=${dashboardBootTime})`);
});

agent.on("stateReported", (state) => {
  console.log(`CPU=${state.cpu.toFixed(1)}% Mem=${state.mem_used}`);
});

agent.on("error", (err) => {
  console.error("Agent error:", err);
});

await agent.start();

process.on("SIGINT", async () => {
  await agent.stop();
  process.exit(0);
});
```

#### CommonJS Usage

```js
const { NezhaAgent } = require("nz-sdk");

const agent = new NezhaAgent({
  server: "data.example.com:443",
  client_secret: "your-agent-secret",
  tls: true,
});

agent.start();
```

#### Node.js CLI

```bash
npx nz-agent -c config.yml
# or after global install:
nz-agent --server data.example.com:443 --secret your-agent-secret --tls
```

---

## Configuration

Both SDKs support:
1. **In-memory programmatic config** — no `config.yml` file required on disk.
2. **YAML file** (`config.yml`) with automatic RFC 4122 UUIDv4 generation and `0600` file permissions.
3. **Environment variable overlay** using `NZ_*` (e.g., `NZ_SERVER`, `NZ_CLIENT_SECRET`, `NZ_UUID`, `NZ_TLS`, `NZ_INSECURE_TLS`, `NZ_REPORT_DELAY`, `NZ_DISABLE_COMMAND_EXECUTE`).

See [`docs/SPEC.md`](./docs/SPEC.md#3-configuration-schema--persistence) for all 25 upstream configuration keys and validation rules.

---

## Stealth Transport (Default-On TLS 1.3 ECH, DoH & Hidden SNI)

To minimize cleartext domain leakage to passive network observers, both Python and Node.js SDKs enable **RFC 8484 DNS over HTTPS (DoH)**, **TLS 1.3 Encrypted Client Hello (ECH, RFC 9849)**, and **Hidden SNI** **by default** (`doh: true`, `ech: true`, `hide_sni: true`):

- **Native TLS 1.3 ECH (RFC 9849) + HPKE (RFC 9180)**: Automatically queries DoH `HTTPS` (TYPE 65) records for `ECHConfigList` (`0xfe0d`) and completes a real TLS 1.3 ECH handshake inside an in-process loopback bridge. Cloudflare-proxied Nezha dashboards work **out of the box** with `sni=encrypted` (outer SNI = `cloudflare-ech.com`, inner real SNI encrypted, full `retry_configs` recovery, and strict X.509 CA + real-host SAN/CN verification).
- **Zero plaintext DNS**: Resolves `server` domains (`A`/`AAAA`/`HTTPS`) over IP-based RFC 8484 DoH (`POST /dns-query`, `application/dns-message`) racing global + APAC IP resolvers (`1.1.1.1`, `8.8.8.8`, `223.5.5.5`, `1.12.12.12`), bypassing IP literals and `localhost` automatically.
- **Smart Stealth Priority Chain** (when `tls: true`):
  1. Explicit `ech_config` (base64 `ECHConfigList`) → **TLS 1.3 ECH**
  2. Explicit decoy `sni` → TLS with decoy SNI + real-host cert verification
  3. `ech: true` + DoH `HTTPS` (TYPE 65) ECH record → **TLS 1.3 ECH** (Cloudflare / ECH-enabled origins)
  4. `hide_sni: true` (default when domain publishes no ECH record) → **Omitted TLS SNI** (`0x0000` absent) for direct VPS origins
  5. `hide_sni: false` (or explicit `sni_fallback: true` on strict-SNI errors) → Standard real SNI
- **Zero-bloat & Colab-safe dependencies**:
  - **Node.js**: **Zero extra npm dependencies** (pure built-in `node:crypto` + `node:tls`).
  - **Python**: Uses Colab-compatible bounds (`cryptography>=41.0.0`, `protobuf>=4.25.0`, `grpcio>=1.60.0`) so `pip install nz-sdk` causes **zero** dependency upgrades or kernel restarts in Google Colab.
- **Upstream isolation**: Stealth options never leak into `ReportConfig` (`TaskTypeReportConfig`) and are preserved across remote `ApplyConfig` / `ServerTransferApply` reloads.

| Config Key | Env Var (`NZ_*`) | CLI Flag | Default | Description |
|---|---|---|---|---|
| `ech` | `NZ_ECH` | `--ech` / `--no-ech` | `true` | Auto-discover ECH via DoH `HTTPS` (TYPE 65) and connect using TLS 1.3 ECH |
| `ech_config` | `NZ_ECH_CONFIG` | `--ech-config <base64>` | `""` | Explicit base64 RFC 9849 `ECHConfigList` override |
| `doh` | `NZ_DOH` | `--doh` / `--no-doh` | `true` | Resolve `server` hostname (`A`/`AAAA`/`HTTPS`) via RFC 8484 DoH |
| `doh_servers` | `NZ_DOH_SERVERS` | `--doh-server <url>` (repeatable) | `1.1.1.1`, `8.8.8.8`, `223.5.5.5`, `1.12.12.12` | `https://` RFC 8484 DoH endpoints |
| `doh_fallback_system_dns` | `NZ_DOH_FALLBACK_SYSTEM_DNS` | `--doh-fallback` / `--no-doh-fallback` | `true` | Fall back to system DNS if all DoH resolvers fail (`false` = strict no-leak) |
| `hide_sni` | `NZ_HIDE_SNI` | `--hide-sni` / `--no-hide-sni` | `true` | Omit TLS ClientHello SNI extension when no ECH record / decoy `sni` is active |
| `sni` | `NZ_SNI` | `--sni <host>` | `""` | Explicit decoy/fronting TLS SNI (cert still verified against real `server` host) |
| `sni_fallback` | `NZ_SNI_FALLBACK` | `--sni-fallback` / `--no-sni-fallback` | `false` | Retry with real SNI on ECH/SNI-less TLS rejection (fail-closed by default) |

> [!TIP]
> **SNI-gated proxies without ECH**: Cloudflare-proxied panels automatically use TLS 1.3 ECH (`sni=encrypted`) out of the box. For non-ECH multi-vhost proxies (e.g., Nginx/Caddy without a default cert) that reject SNI-less handshakes, `sni_fallback` defaults to `false` to prevent SNI downgrade attacks — set a fronting decoy (`--sni`), opt into `--sni-fallback`, or disable with `--no-hide-sni`.

See [`docs/ECH_SPEC.md`](./docs/ECH_SPEC.md) (TLS 1.3 ECH & HPKE specification) and [`docs/STEALTH_SPEC.md`](./docs/STEALTH_SPEC.md) (DoH & Hidden SNI transport architecture) for complete wire details.

---

## Feature Parity with `nezhahq/agent`

Aligned against upstream `nezhahq/agent` commit `9393642` (post-`v2.4.0`) and `nezhahq/nezha` commit `22f2184` (post-`v2.7.0`):

| Feature | `nezhahq/agent` (Go) | Python `nz-sdk` | Node.js `nz-sdk` | Notes |
|---|---|---|---|---|
| `ReportSystemInfo2` + 10m refresh + `dashboard_boot_time` | Yes | Yes | Yes | Identical `/proto.NezhaService/*` wire format |
| `ReportSystemState` bidi stream + `Receipt` ack | Yes | Yes | Yes | Lockstep send/ack every `report_delay` (1–4s) |
| `ReportGeoIP` + dual-stack IPv4/IPv6 + peer fallback | Yes | Yes | Yes | Cloudflare trace defaults + `custom_ip_api` |
| `RequestTask` bidi stream + serialized replies | Yes | Yes | Yes | Inline config apply, concurrent task execution |
| Dual auth metadata headers (hyphen + underscore) | Yes | Yes | Yes | `client-secret`/`client-uuid` + `client_secret`/`client_uuid` |
| TLS >= 1.2 & `insecure_tls` | Yes | Yes | Yes | Strict verification by default |
| Full 25-key `config.yml` + `NZ_*` env + `0600` persistence | Yes | Yes | Yes | Plus zero-file in-memory SDK mode |
| Host & State telemetry (CPU, Mem, Swap, Disk, NIC, Load, Uptime, Conns, Procs) | Yes | Yes | Yes | Identical partition/NIC allowlists & Linux `df` fallback |
| Temperatures & GPU (`gpu` + `gpus` MiB) | Yes | Yes | Yes | Async sensors, `nvidia-smi` / `rocm-smi` |
| Probes: `HTTPGet` (1), `ICMPPing` (2), `TCPPing` (3) | Yes | Yes | Yes | No redirects, exact Go UTC cert expiry layout, ms delay |
| `Command` (4) & `Keepalive` (7) | Yes | Yes | Yes | Process-group isolation, 2h timeout, delay in seconds |
| `Upgrade` (6) | Self-replace binary | Hook / event | Hook / event | Programmatic hook instead of binary replacement |
| Remote config: `ReportConfig` (12), `ApplyConfig` (13), `ServerTransferApply` (14) | Yes | Yes | Yes | 10s delayed save-first-then-swap, 32-char base62 + strict TLS |
| `TerminalGRPC` (8) over `IOStream` | Yes | Yes (`pty`) | Yes (optional `node-pty` / fallback) | Zero mandatory native C++ deps on `npm install` |
| `NAT` TCP tunnel (9) over `IOStream` | Yes | Yes | Yes | Bidirectional raw relay + 30s half-close drain |
| File Manager `FM` (11) v1 & v2 over `IOStream` | Yes | Yes | Yes | `NZFN`/`NZL2`/`NZTD`/`NZDC`/`NZDE`/`NZUP` + error drain |
| MCP RPCs: `Exec` (15), `FsList` (16), `FsRead` (17), `FsWrite` (18), `FsDelete` (19) | Yes | Yes | Yes | Atomic writes, root/ADS guards, sanitized errors |
| MCP `FsTransfer` (20) over `IOStream` | Yes | Yes | Yes | 100 MiB cap, `NZTU`/`NZTD`/`NZTC`/`NZTO`/`NZTE` |
| Custom collectors & lifecycle hooks | No | Yes | Yes | Core programmatic SDK extensibility |
| Default-on TLS 1.3 ECH (RFC 9849) + DoH + Hidden SNI | No | Yes | Yes | Auto DoH TYPE 65 ECH (`sni=encrypted` on Cloudflare), omitted/decoy SNI fallback, full real-host X.509 verification |

---

## Architecture & Repository Layout

```text
nz-sdk/
├── proto/
│   └── nezha.proto           # Canonical upstream proto3 schema (package proto; service NezhaService)
├── python/                   # PyPI package `nz-sdk` (import `nz_sdk`, CLI `nz-agent`)
│   ├── pyproject.toml
│   ├── src/nz_sdk/
│   └── tests/
├── node/                     # npm package `nz-sdk` (ESM + CJS + .d.ts, CLI `nz-agent`)
│   ├── package.json
│   ├── src/
│   └── tests/
├── tests/
│   └── interop/              # Real Go gRPC wire-compatibility server & E2E verification suite
├── docs/
│   ├── SPEC.md               # Complete protocol, binary framing, and SDK specification
│   ├── STEALTH_SPEC.md       # Default-on RFC 8484 DoH & Hidden SNI transport specification
│   └── ECH_SPEC.md           # Native TLS 1.3 ECH (RFC 9849) + HPKE (RFC 9180) specification
└── .github/
    └── workflows/            # CI, PyPI publishing, and npm publishing workflows
```

All RPCs target `/proto.NezhaService/<Method>` using the exact upstream `proto/nezha.proto`:
- `ReportSystemInfo2` — host registration & 10-minute refresh
- `ReportSystemState` — bidirectional lockstep telemetry stream
- `ReportGeoIP` — public IP & country code sync
- `RequestTask` — bidirectional task dispatch & result channel (20 task types)
- `IOStream` — multiplexed binary stream (`0xFF 0x05 0xFF 0x05 || stream_id` handshake + 30s empty keepalives) powering Terminal, NAT, File Manager v1/v2, and MCP FsTransfer

---

## Local Development & Verification

### Python SDK

```bash
cd python
python -m venv .venv && source .venv/bin/activate
pip install -e ".[dev]" build twine
ruff check .
mypy src tests
pytest -v
python -m build && twine check dist/*
```

### Node.js / TypeScript SDK

```bash
cd node
npm ci
npm run typecheck
npm run build
npm test
```

### Go Wire-Compatibility Interop Suite

Validates both SDKs end-to-end against a real Go `proto.NezhaService` gRPC server matching `nezhahq/nezha`:

```bash
(cd tests/interop && go vet ./... && go test -count=1 ./...)
./tests/interop/run_interop.sh --target python
./tests/interop/run_interop.sh --target node
```

---

## CI/CD & Publishing Setup

This repository includes three GitHub Actions workflows under [`.github/workflows/`](./.github/workflows/):

- **`ci.yml`** — Runs Python matrix (`3.10`–`3.13`, plus experimental `3.14`), Node.js matrix (`20`, `22`), package build + clean-install smoke tests, and the Go wire-compatibility interop suite on every push to `main` and pull request.
- **`publish-pypi.yml`** — Publishes `python/` to PyPI on tags `v*` or `py-v*`, or manually to TestPyPI/PyPI via `workflow_dispatch`.
- **`publish-npm.yml`** — Publishes `node/` to npm on tags `v*` or `node-v*`, or manually (with optional `dry_run` and `stage` for `npm stage publish`) via `workflow_dispatch`.

### 1. Configure PyPI Publishing (Recommended: Trusted Publishing / OIDC)

No long-lived API tokens required:
1. On PyPI (`https://pypi.org/manage/account/publishing/`), add a **Pending Publisher** (or publisher on existing project `nz-sdk`):
   - **Owner**: `kaecho`
   - **Repository**: `nz-sdk`
   - **Workflow name**: `publish-pypi.yml`
   - **Environment name**: `pypi`
2. *(Optional)* Repeat on TestPyPI (`https://test.pypi.org/manage/account/publishing/`) with environment name `testpypi`.
3. In GitHub repository **Settings → Environments**, create environments named `pypi` (and optionally `testpypi`).
4. **API Token Fallback**: If you prefer API tokens instead of OIDC, set repository/environment secret `PYPI_API_TOKEN` (and `TEST_PYPI_API_TOKEN` for TestPyPI). The workflow automatically switches to token auth when present.

### 2. Configure npm Publishing

Create a GitHub environment named `npm`, then choose either method:

- **Option A — `NPM_TOKEN` Secret (with Provenance)**:
  1. Generate a granular npm Access Token with publish permissions for `nz-sdk`.
  2. Add it as secret `NPM_TOKEN` in GitHub **Settings → Environments → `npm`** (or repository secrets).
- **Option B — npm Trusted Publishing (OIDC, no secret)**:
  1. On npm (`https://www.npmjs.com/package/nz-sdk/access`), add a Trusted Publisher for `kaecho/nz-sdk`, workflow `publish-npm.yml`, environment `npm`.
  2. Leave `NPM_TOKEN` unset; the workflow upgrades `npm` to latest and publishes with `--provenance` via OIDC.

### 3. Cutting a Release

Update versions in `python/pyproject.toml` and/or `node/package.json`, then push a matching git tag:
- `git tag v0.1.0 && git push origin v0.1.0` — publishes **both** PyPI and npm.
- `git tag py-v0.1.0 && git push origin py-v0.1.0` — publishes **Python SDK only**.
- `git tag node-v0.1.0 && git push origin node-v0.1.0` — publishes **Node.js SDK only**.

---

## License & Attribution

Licensed under the [MIT License](./LICENSE).

Wire protocol and `proto/nezha.proto` are derived from [`nezhahq/agent`](https://github.com/nezhahq/agent) and [`nezhahq/nezha`](https://github.com/nezhahq/nezha) (WTFPL v2). See [`NOTICE`](./NOTICE) for full upstream and third-party attributions.
