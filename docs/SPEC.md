# nz-sdk Technical Specification

> Wire-compatible native Python and Node.js/TypeScript SDK reimplementations of [`nezhahq/agent`](https://github.com/nezhahq/agent), enabling programmatic embedding alongside a drop-in CLI.

---

## 1. Upstream Provenance & Licensing

| Artifact | Repository | Commit / Tag | Commit Date (UTC) | License |
|---|---|---|---|---|
| Reference Agent | `https://github.com/nezhahq/agent` | `93936422dc010aaaf82428c775139b4953b4c9aa` (post-`v2.4.0`, tag `2c33791c`) | `2026-11-21 14:54:33 +0000` | **WTFPL v2** (`Copyright (C) 2020 naiba`) |
| Reference Server | `https://github.com/nezhahq/nezha` | `22f2184ea7dc9cc7f748827e0d33d6894880f4ad` (post-`v2.7.0`, tag `58bf6184`) | `2026-11-21 14:50:07 +0000` | **WTFPL v2** (`Copyright (C) 2020 naiba`) |
| Protobuf Schema | `proto/nezha.proto` | Byte-for-byte identical in both repos above | `2026-11-21` | **WTFPL v2** |

Notes:
- Modern `nezhahq/agent` (v1/v2 architecture, Go 1.26.0) no longer imports `github.com/nezhahq/nezha` in `go.mod`; `proto/nezha.proto` is vendored directly in both repositories and verified byte-for-byte identical.
- Vendored upstream GPU helper logic in `nezhahq/agent` (`nvidia_smi.go`, `amd_rocm_smi.go`) originally derives from InfluxData Telegraf under MIT license.
- Package naming across ecosystems (verified available):
  - GitHub repository: `kaecho/nz-sdk`
  - PyPI distribution: `nz-sdk` (Python import package: `nz_sdk`)
  - npm package: `nz-sdk`

---

## 2. gRPC Protocol Specification

### 2.1 Service Definition (`proto/nezha.proto`)

The canonical schema is copied verbatim at [`proto/nezha.proto`](../proto/nezha.proto).

**CRITICAL**: `package proto;` **MUST NOT** be altered. All gRPC HTTP/2 `:path` headers are derived from `<package>.<service>/<method>`:

| Method | Full gRPC Path | Streaming Mode | Used by Modern Agent? |
|---|---|---|---|
| `ReportSystemInfo2` | `/proto.NezhaService/ReportSystemInfo2` | Unary (`Host -> Uint64Receipt`) | **Yes** (primary registration + 10-min refresh) |
| `ReportSystemInfo` | `/proto.NezhaService/ReportSystemInfo` | Unary (`Host -> Receipt`) | Legacy only (not called by modern agent; keep in stub for compat) |
| `ReportSystemState` | `/proto.NezhaService/ReportSystemState` | Bidi stream (`stream State -> stream Receipt`) | **Yes** (primary telemetry loop) |
| `RequestTask` | `/proto.NezhaService/RequestTask` | Bidi stream (`stream TaskResult -> stream Task`) | **Yes** (task control channel) |
| `IOStream` | `/proto.NezhaService/IOStream` | Bidi stream (`stream IOStreamData -> stream IOStreamData`) | **Yes** (Terminal, NAT, FM, MCP FsTransfer) |
| `ReportGeoIP` | `/proto.NezhaService/ReportGeoIP` | Unary (`GeoIP -> GeoIP`) | **Yes** (IP & country code sync) |

### 2.2 Protobuf Tooling & Loader Guidelines

1. **Python (`grpcio` + `grpcio-tools`)**:
   - **Always generate stubs via `python -m grpc_tools.protoc`**, NOT system `/usr/bin/protoc`. System `libprotoc` (e.g. `36.1`) can emit gencode newer than the installed `google.protobuf` runtime (`7.35.x`), triggering `google.protobuf.runtime_version.VersionError` at import time.
   - `grpc_tools.protoc` generates an absolute `import nezha_pb2 as nezha__pb2` inside `nezha_pb2_grpc.py`. When placing generated files inside `nz_sdk/_proto/`, rewrite that line to `from . import nezha_pb2 as nezha__pb2` (or run a post-gen fixup script) so package imports work cleanly.
   - Generate `.pyi` type stubs (`--pyi_out`) for mypy/IDE support.
   - On Python 3.14+, verify wheel availability for `grpcio`/`grpcio-tools` (or target Python `>=3.10,<3.15` and test on 3.12/3.13/3.14 via `uv`).

2. **Node.js / TypeScript (`@grpc/grpc-js` + `@grpc/proto-loader`)**:
   - Bundle `proto/nezha.proto` inside the npm package (e.g., copied into `node/proto/nezha.proto` on build) and load dynamically with `@grpc/proto-loader`, OR generate static TS types alongside it.
   - Required `@grpc/proto-loader` options:
     ```ts
     {
       keepCase: true,       // Preserve proto snake_case field names (mem_total, net_in_speed, etc.)
       longs: String,        // Avoid IEEE-754 precision loss on uint64 (Task.id >= 2^32, transfer bytes, timestamps)
       enums: String,
       defaults: true,       // Populate proto3 zero-value defaults consistently
       oneofs: true,
     }
     ```
   - Convert numeric `uint64` fields cleanly at SDK boundaries (accept `number | bigint | string`, serialize to decimal string or `Long` for `@grpc/proto-loader`).

### 2.3 Authentication Metadata Headers

Every RPC (unary and streaming) MUST attach per-RPC HTTP/2 metadata containing **both** hyphenated and underscored header names (`model/auth.go`):

| Metadata Key | Value | Notes |
|---|---|---|
| `client-secret` | `config.client_secret` | Preferred by modern servers (`firstMetadataValue` checks hyphenated first); survives strict proxies (Nginx/Cloudflare/Envoy) that drop `_` headers |
| `client-uuid` | `config.uuid` | Preferred by modern servers |
| `client_secret` | `config.client_secret` | Backward compatibility with older Nezha v1 dashboards |
| `client_uuid` | `config.uuid` | Backward compatibility with older Nezha v1 dashboards |

Server authentication rules (`nezhahq/nezha/service/rpc/auth.go`):
- Both `client_secret` and `uuid` MUST be non-empty; fail locally before dialing/sending if missing.
- `client_uuid` MUST be a valid RFC 4122 UUID (`xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx`). Invalid UUID or invalid secret triggers the server's gRPC WAF (`WAFBlockReasonTypeAgentAuthFail`) and can IP-ban the client.
- If `client_secret` matches a user's `AgentSecret` and `client_uuid` is unknown, the server automatically registers a new server record on the first authenticated RPC (`ReportSystemInfo2`) and assigns a random petname.
- On server ownership transfer (`TaskTypeServerTransferApply`), the agent rotates `client_secret` to a per-transfer 32-char base62 `HandshakeSecret` and reconnects; the server authenticates it strictly bound to `(serverID, client_uuid)`.

### 2.4 Transport, TLS, DNS & Reconnect Lifecycle

1. **Transport Security (`connection_config.go`)**:
   - `tls: false` → plaintext (`grpc.aio.insecure_channel` / `grpc.credentials.createInsecure()`).
   - `tls: true, insecure_tls: false` → TLS with system root CAs and minimum TLS 1.2.
   - `tls: true, insecure_tls: true` → TLS with certificate verification disabled (emit a loud security warning log).
   - `server` format is `host:port` (e.g., `data.example.com:443` or `127.0.0.1:8008`). Do NOT strip port; gRPC targets expect `host:port` (or `ipv6:port` bracketed `[::1]:8008`). In Go, default resolver scheme is `"passthrough"`.

2. **Connection Session Lifecycle (`cmd/agent/main.go`, `connection_session.go`)**:

> **Stealth Transport Extension (DoH & Hidden SNI)**: By default, both Python and Node.js SDKs resolve non-IP/non-localhost `server` hostnames via IP-based RFC 8484 DoH (`doh: true`) and omit the TLS ClientHello SNI extension (`hide_sni: true`) using an in-process loopback TLS bridge while preserving HTTP/2 `:authority` and strict real-hostname X.509 verification. See [`docs/STEALTH_SPEC.md`](STEALTH_SPEC.md) for the complete stealth transport specification, config/CLI keys, and verification contract.
   ```
   Loop until stopped:
     1. Snapshot connection tuple (server, tls, insecure_tls, client_secret, uuid) atomically
        so credentials and TLS mode always belong to the same config generation.
     2. Create gRPC channel.
     3. Collect initial Host metrics BEFORE starting the RPC timeout clock
        (GPU probes can take several seconds and would otherwise blow the 10s deadline).
     4. Call unary ReportSystemInfo2(host) with 10s RPC timeout.
        - On error: tear down session, sleep reconnect_delay (default 10s), retry.
        - On success:
          dashboard_boot_time = receipt.data
          geoip_reported = geoip_reported && prev_dashboard_boot_time > 0 && dashboard_boot_time == prev_dashboard_boot_time
          prev_dashboard_boot_time = dashboard_boot_time
          initialized = true
     5. Open bidi stream RequestTask() -> spawn task receive loop.
     6. Open bidi stream ReportSystemState() -> spawn state report loop.
     7. Wait for ANY of:
        - Agent stop signal
        - Config reload signal (from ApplyConfig / ServerTransferApply)
        - RequestTask stream error / EOF
        - ReportSystemState stream error / EOF
     8. Graceful session teardown (10s grace timeout):
        a. Stop accepting new RequestTask sends; wait for in-flight TaskResult Send.
        b. Close registration & cancel all active long-lived IOStream tasks (Terminal/NAT/FM/FsTransfer); wait for them to clean up.
        c. Stop ReportSystemState cadence, wait for in-flight State Send, call CloseSend(), drain server Recv() to EOF/error.
        d. Call CloseSend() on RequestTask.
        e. Cancel stream contexts and wait for background workers.
        f. Close gRPC channel.
     9. If not explicitly stopped: sleep reconnect_delay (10s upstream default) and repeat.
   ```

3. **Message Size Limits**:
   - Standard gRPC 4 MiB max receive/send message size applies.
   - Dashboard caps MCP `Task.data` at `4 MiB - 64 KiB` (`4,128,768` bytes).
   - Dashboard caps `TaskTypeReportConfig` response at `64 KiB` (`65,536` bytes) and truncates `TaskTypeCommand` / service probe `TaskResult.data` at `64 KiB` on UTF-8 rune boundaries.

### 2.5 RPC Interaction Details

#### `ReportSystemInfo2(Host) -> Uint64Receipt`
- Invoked on initial connect AND every **10 minutes** inside the state reporting loop (guarded by a single-flight lock `hostStatus` so concurrent refreshes do not overlap).
- Timeout: **10 seconds** (started *after* `collectHost()` returns).
- Response: `Uint64Receipt.data` is the dashboard's Unix boot timestamp (`singleton.DashboardBootTime`).
- If `receipt.data != prev_dashboard_boot_time`, `geoip_reported` resets to `false`, forcing an immediate `ReportGeoIP` call on the next tick.

#### `ReportSystemState(stream State) -> stream Receipt`
- Strict request/ack lockstep per tick (`cmd/agent/main.go:449-480`):
  1. Call `trackNetworkSpeed()` to update NIC byte counters and compute bytes/sec speed delta.
  2. Call `collectState()` and `Send(state)` on the stream.
  3. Await `Recv()` for `Receipt{proced: true}`. Any send or recv error exits the daemon and triggers reconnect.
  4. If `now - last_host_report >= 10 minutes`: run `ReportSystemInfo2` (best-effort; errors logged, does not kill state stream).
  5. If `now - last_ip_report > ip_report_period` OR `!geoip_reported`: run `ReportGeoIP` (best-effort).
  6. Sleep `report_delay` seconds (1–4s, default 3s), interruptible by shutdown/reload.
- **Server lease semantics**: Only one live `ReportSystemState` stream may be active per server UUID; a newer stream supersedes the older one (which receives an error `"state stream superseded"`).

#### `ReportGeoIP(GeoIP) -> GeoIP`
- Timeout: **10 seconds** (started *after* public IP lookup completes).
- Request:
  ```protobuf
  GeoIP {
    use6: config.use_ipv6_country_code,
    ip: IP { ipv4: "<ipv4 or empty>", ipv6: "<ipv6 or empty>" }
  }
  ```
- **Skip-when-unchanged optimization**: If `force_update == false` (`geoip_reported == true`) and the selected primary IP (`ipv6` if `ipv6 != "" && (use6 || ipv4 == "")`, else `ipv4`) has not changed since the last successful report, do NOT invoke the RPC (still update `last_ip_report = now`).
- **Fallback to connecting IP**: If public IP lookup fails > 2 consecutive times, during the backoff window `now < latest_retry_at + 2 * (latest_retry_at - failed_started_at)`, send `GeoIP{use6: false, ip: IP{ipv4: "", ipv6: ""}}`. The server detects both fields empty and falls back to the gRPC peer / `X-Real-IP` address.
- **Strict server IP validation**: Non-empty `ipv4` MUST be a pure IPv4 address (no zone, no IPv4-mapped IPv6); non-empty `ipv6` MUST be a pure IPv6 address (no zone, not IPv4-mapped).
- Response: `GeoIP{ip: nil, country_code: "<ISO-3166-1 alpha-2>", dashboard_boot_time: <uint64>}`. Agent updates `prev_dashboard_boot_time = resp.dashboard_boot_time`, caches `country_code`, and sets `geoip_reported = true`, `geoip_changed = false`.

#### `RequestTask(stream TaskResult) -> stream Task`
- Agent continuously calls `Recv()` on the stream.
- All sends of `TaskResult` on the stream MUST be serialized via a mutex/queue (gRPC streams forbid concurrent `Send`).
- Dispatch concurrency:
  - `TaskTypeApplyConfig` (13) and `TaskTypeServerTransferApply` (14): executed **inline/serialized** under `reloadMu` so ordering and supersede semantics are strictly deterministic.
  - Long-lived IOStream tasks (`8`, `9`, `11`, `20`): spawned as tracked long-lived tasks cancelled when the connection session shuts down; they **never** send a `TaskResult` on `RequestTask`.
  - All other tasks: spawned concurrently; when done, if a non-nil `TaskResult` is returned, serialize-send it on `RequestTask`.

---

## 3. Configuration Schema & Persistence

### 3.1 `config.yml` Keys & Environment Variables

Upstream uses YAML (`config.yml`, default beside executable, or `-c/--config <path>`) overlaid by environment variables prefixed with `NZ_` mapped to lowercase keys (e.g., `NZ_SERVER`, `NZ_CLIENT_SECRET`, `NZ_TLS`, `NZ_REPORT_DELAY`).

| Key (`config.yml` / JSON) | Env Var | Type | Default | Validation / Behavior |
|---|---|---|---|---|
| `server` | `NZ_SERVER` | `string` | `""` | **Required** non-empty `host:port` |
| `client_secret` | `NZ_CLIENT_SECRET` | `string` | `""` | **Required** non-empty auth secret |
| `uuid` | `NZ_UUID` | `string` | Auto UUIDv4 | Must parse as valid RFC 4122 UUID; auto-generated & persisted if empty |
| `debug` | `NZ_DEBUG` | `bool` | `false` | Enables verbose debug logging |
| `tls` | `NZ_TLS` | `bool` | `false` | Enables TLS (>= 1.2) on gRPC channel |
| `insecure_tls` | `NZ_INSECURE_TLS` | `bool` | `false` | Skips TLS certificate verification when `tls=true` |
| `report_delay` | `NZ_REPORT_DELAY` | `uint32` | `3` | If `0` -> coerced to `3`; must satisfy `1 <= report_delay <= 4` |
| `ip_report_period` | `NZ_IP_REPORT_PERIOD` | `uint32` | `1800` | Seconds. If `0` -> `1800`; if `0 < x < 30` -> clamped to `30` |
| `use_ipv6_country_code` | `NZ_USE_IPV6_COUNTRY_CODE` | `bool` | `false` | Sent as `GeoIP.use6`; prefers IPv6 for country flag |
| `custom_ip_api` | `NZ_CUSTOM_IP_API` | `string[]` | `[]` | Every entry MUST parse with `http` or `https` scheme; overrides default Cloudflare trace list |
| `hard_drive_partition_allowlist` | `NZ_HARD_DRIVE_PARTITION_ALLOWLIST` | `string[]` | `[]` | Mountpoint paths; if non-empty, replaces default partition discovery |
| `nic_allowlist` | `NZ_NIC_ALLOWLIST` | `map<string,bool>` | `{}` | Map of interface name -> `true`. Overrides default exclusion list and restricts NICs |
| `dns` | `NZ_DNS` | `string[]` | `[]` | Custom `ip:port` UDP DNS servers (e.g. `1.1.1.1:53`) |
| `gpu` | `NZ_GPU` | `bool` | `false` | Enable GPU model + usage/VRAM collection |
| `temperature` | `NZ_TEMPERATURE` | `bool` | `false` | Enable hardware sensor temperature collection |
| `skip_connection_count` | `NZ_SKIP_CONNECTION_COUNT` | `bool` | `false` | Skip TCP/UDP connection count collection |
| `skip_procs_count` | `NZ_SKIP_PROCS_COUNT` | `bool` | `false` | Skip running process count collection |
| `disable_command_execute` | `NZ_DISABLE_COMMAND_EXECUTE` | `bool` | `false` | Disables Command(4), Terminal(8), FM(11), ReportConfig(12), ApplyConfig(13), ServerTransferApply(14), and all MCP tasks(15–20) |
| `disable_send_query` | `NZ_DISABLE_SEND_QUERY` | `bool` | `false` | Disables HTTPGet(1), ICMPPing(2), TCPPing(3) |
| `disable_nat` | `NZ_DISABLE_NAT` | `bool` | `false` | Disables NAT tunnel(9) |
| `disable_auto_update` | `NZ_DISABLE_AUTO_UPDATE` | `bool` | `false` | Upstream binary self-update toggle (no-op in library SDKs) |
| `disable_force_update` | `NZ_DISABLE_FORCE_UPDATE` | `bool` | `false` | Disables Upgrade(6) task |
| `self_update_period` | `NZ_SELF_UPDATE_PERIOD` | `uint32` | `0` | Minutes; `0` = random 1440..2880m in Go binary (no-op in library SDKs) |
| `use_gitee_to_upgrade` | `NZ_USE_GITEE_TO_UPGRADE` | `bool` | `false` | Upstream mirror preference (preserved in config schema for round-trip parity) |
| `use_atomgit_to_upgrade` | `NZ_USE_ATOMGIT_TO_UPGRADE` | `bool` | `false` | Upstream mirror preference (preserved in config schema for round-trip parity) |

### 3.2 Config Persistence & Permissions

- When loading from a config file path:
  - If the file does not exist or `uuid` is empty, generate a UUIDv4 and save the config back to `path` (when persistence is enabled).
  - Parent directories created with mode `0750`.
  - Config file written with mode `0600` AND explicitly `chmod 0600` after write (so an existing `0644` file cannot leak `client_secret` to other local users).
- Programmatic SDK usage MUST NOT require a `config.yml` file on disk: callers can pass an in-memory `AgentConfig` directly (in which case `save()` is a no-op unless `config_path` is provided or an `on_config_save` callback is registered).

### 3.3 Remote Config Reload (`ApplyConfig` & `ServerTransferApply`)

Both tasks merge incoming JSON (`Task.data`) onto a clone of the current active `AgentConfig`, then run full validation (`ValidateConfig`):
1. If `disable_command_execute == true`: reject with `successful=false`, `data="此 Agent 已禁止命令执行 (DisableCommandExecute)"`.
2. **`TaskTypeApplyConfig` (13)**:
   - Rejects if `new.client_secret != current.client_secret` (`"ApplyConfig rejected: client_secret rotation must use TaskTypeServerTransferApply"`).
   - Rejects if a transfer reload timer is currently pending (`reloadTimer != nil && reloadIsTransfer`).
   - Schedules a **10-second delayed reload** (`isTransfer=false`), superseding any earlier non-transfer timer, and immediately returns `TaskResult{id, type, successful: true}`.
3. **`TaskTypeServerTransferApply` (14)**:
   - Validates `new.client_secret`: MUST be **exact length 32** and strictly ASCII `[0-9A-Za-z]`.
   - Mandatory TLS gate on the **new** config: MUST have `new.tls == true && new.insecure_tls == false` (rejects plaintext or `insecure_tls` so rotated secrets are never sent in cleartext or to an unverified peer).
   - Schedules a **10-second delayed reload** (`isTransfer=true`), superseding ANY earlier pending timer (this implements the dashboard's cancel/revert flow where a counter-task arrives within the 10s window). Returns `TaskResult{id, type, successful: true}`.
4. **Commit order when the 10s timer fires**:
   - Check timer identity under lock (skip if superseded).
   - **Save-first-then-swap**: persist to disk (or invoke `on_config_save` hook) FIRST; if persistence fails, abort swap and leave timer state retryable.
   - Publish new immutable runtime config snapshot, reset `geoip_reported = false`, update debug log flag, and signal connection worker to tear down and reconnect under the new config.

---

## 4. System Metrics Specification

### 4.1 `Host` Message (Static / Slow-Changing Info)

Collected at startup (before `ReportSystemInfo2`) and every 10 minutes:

| Proto Field | Type | Collection Rule |
|---|---|---|
| `platform` | `string` | OS/distro identifier (e.g., `ubuntu`, `debian`, `alpine`, `darwin`, `windows`) |
| `platform_version` | `string` | OS/distro version string (e.g., `24.04`, `14.5`) |
| `cpu` | `repeated string` | Grouped by CPU model name: `"<ModelName> <TotalCoresForModel> <Physical\|Virtual> Core"`. Uses `"Virtual"` if virtualization role is `"guest"`, else `"Physical"`. |
| `mem_total` | `uint64` | Total physical RAM in bytes |
| `swap_total` | `uint64` | Total swap space in bytes |
| `disk_total` | `uint64` | Sum of total bytes across selected partitions (see §4.4) |
| `arch` | `string` | Kernel/CPU architecture (e.g., `x86_64`, `aarch64`, `arm64`, `amd64`) |
| `virtualization` | `string` | Virtualization hypervisor name ONLY when role == `"guest"` (e.g., `kvm`, `docker`, `xen`, `vmware`, `openvz`), else `""` |
| `boot_time` | `uint64` | System boot time as Unix epoch seconds (also cached to compute `State.uptime`) |
| `version` | `string` | Agent version string. **IMPORTANT**: Server checks `semver.Compare(version, "v1.18.0") >= 0` (`server_transfer.go`) to enable `TaskTypeServerTransferApply`. Default SDK version string should declare a compatible semver (e.g., `"v2.4.0"` or configurable `agent_version`, defaulting to `"v2.4.0"` / SDK-mapped compatible tag). |
| `gpu` | `repeated string` | Only populated when `config.gpu == true`. Ordered list of GPU product/model names (index-aligned with `State.gpu` and `State.gpus`). |

### 4.2 `State` Message (Periodic Telemetry)

Collected every `report_delay` seconds:

| Proto Field | Type | Collection Rule |
|---|---|---|
| `cpu` | `double` | Overall CPU utilization percentage (`0.0..100.0`, non-blocking delta since previous sample) |
| `mem_used` | `uint64` | Used RAM in bytes (on Linux, if `used > INT64_MAX` due to wrap, fallback to `total - free`) |
| `swap_used` | `uint64` | Used swap in bytes (on Unix: `swap_total - swap_free`; on Windows/macOS: `swap.used`) |
| `disk_used` | `uint64` | Sum of used bytes across selected partitions (same allowlist/filter as `disk_total`) |
| `net_in_transfer` | `uint64` | Cumulative received bytes across selected NICs (see §4.5) |
| `net_out_transfer` | `uint64` | Cumulative transmitted bytes across selected NICs |
| `net_in_speed` | `uint64` | Checked delta `sub_checked(curr_in, prev_in) / elapsed_secs` (bytes/sec; `0` if `elapsed_secs == 0` or counter wrapped) |
| `net_out_speed` | `uint64` | Checked delta `sub_checked(curr_out, prev_out) / elapsed_secs` (bytes/sec) |
| `uptime` | `uint64` | Seconds since `boot_time` (`max(0, floor(now - cached_boot_time))`) |
| `load1`, `load5`, `load15` | `double` | 1-, 5-, and 15-minute load averages (`0.0` if unsupported, e.g. Windows) |
| `tcp_conn_count` | `uint64` | Count of TCP sockets (IPv4 + IPv6); `0` if `skip_connection_count == true` |
| `udp_conn_count` | `uint64` | Count of UDP sockets (IPv4 + IPv6); `0` if `skip_connection_count == true` |
| `process_count` | `uint64` | Total running PIDs; `0` if `skip_procs_count == true` |
| `temperatures` | `repeated State_SensorTemperature` | Only when `config.temperature == true`. Collected asynchronously (non-blocking cache update) so slow sensors don't stall telemetry. Filter `temperature > 0` and exclude sensor names `"PMU tcal"`, `"noname"`. Sort ascending by `name`. |
| `gpu` | `repeated double` | Only when `config.gpu == true`. Per-card utilization `%` (0..100). Kept populated alongside `gpus` for backward compatibility with older dashboards! |
| `gpus` | `repeated State_GPU` | Only when `config.gpu == true`. Per-card `{utilization, memory_used, memory_total}` index-aligned with `Host.gpu` and `State.gpu`. Memory units are **MiB** (`memory_total == 0` means unknown). |

**Finite float invariant**: Never send `NaN` or `±Inf` for any `double`/`float` field (server clamps them to `0`).

### 4.3 Probe Failure Circuit Breaker (`pkg/monitor/monitor.go`)

Expensive/flaky device probes (`CPU`, `GPU`, `Load`, `Temperatures`) track consecutive error counts separately for host and state collection:
- Max consecutive failures: `3` (`maxDeviceDataFetchAttempts = 3`).
- On success: reset failure counter to `0`.
- Once failures reach `3`: short-circuit and return empty/zero value without retrying the broken probe on every tick.

### 4.4 Disk Partition Selection (`pkg/monitor/disk/disk.go`)

- If `config.hard_drive_partition_allowlist` is non-empty: query `usage(mountpoint)` for each path in the allowlist and sum `total` / `used`.
- Otherwise (default discovery):
  1. Enumerate physical partitions, deduplicating by `device` (keep first mountpoint per device).
  2. Include only if `lowercase(fstype)` contains one of:
     `apfs`, `ext4`, `ext3`, `ext2`, `f2fs`, `reiserfs`, `jfs`, `bcachefs`, `btrfs`, `fuseblk`, `zfs`, `simfs`, `ntfs`, `fat32`, `exfat`, `xfs`, `fuse.rclone`
  3. Exclude mountpoints containing `"/var/lib/kubelet"`.
  4. **Linux fallback**: if summed `total == 0` (or `used == 0`), run `df -P -k /` and parse 1K-block columns (`[1] * 1024` for total, `[2] * 1024` for used) for OpenVZ/container environments.

### 4.5 NIC Filtering (`pkg/monitor/nic/nic.go`)

- Default excluded interface name substrings:
  `"lo"`, `"tun"`, `"docker"`, `"veth"`, `"br-"`, `"vmbr"`, `"vnet"`, `"kube"`, `"Meta"`, `"tailscale"`, `"fw"`, `"tap"`
- For each NIC `v`:
  1. If `v.name` contains any excluded substring AND `!nic_allowlist[v.name]` → skip.
  2. If `len(nic_allowlist) > 0` AND `!nic_allowlist[v.name]` → skip.
  3. Otherwise add `v.bytes_recv` and `v.bytes_sent`.

### 4.6 GPU Vendor Detection (`pkg/monitor/gpu/`)

- Lazy detection on first GPU metric collection (never at import/startup, and skipped entirely if `config.gpu == false`).
- Linux probe order (10s tool timeout):
  1. NVIDIA: `nvidia-smi -q -x` (parses `<product_name>`, `<utilization><gpu_util>`, `<fb_memory_usage><used>` & `<total>` in MiB).
  2. AMD: `rocm-smi -u --showproductname --json` (parses `"Card series"`, `"GPU use (%)"`).
  3. Intel: `intel_gpu_top -s 1000 -l` (skips first data row, max busy % across `RCS`/`BCS`/`VCS`/`VECS`/`CCS`).
- Windows / macOS: best-effort platform probe or graceful empty list (custom collectors can override).

### 4.7 Public IP Discovery (`pkg/monitor/myip.go`)

- Default endpoints (tried sequentially — NOT shuffled — separately over forced IPv4 and forced IPv6 stacks):
  1. `https://blog.cloudflare.com/cdn-cgi/trace`
  2. `https://developers.cloudflare.com/cdn-cgi/trace`
  3. `https://hostinger.com/cdn-cgi/trace`
  4. `https://ahrefs.com/cdn-cgi/trace`
- Overridden by `config.custom_ip_api` when non-empty.
- Request header: `User-Agent: nezha-agent/1.0`. Timeouts: 20s total, 5s dial. Max response body read: **64 KiB**.
- Parsing:
  - If response contains `"ip="`, extract the line starting with `ip=` (strip `ip=` and whitespace/CR).
  - Otherwise strip whitespace/newlines from full body.
  - Validate parsed IP matches the requested address family (strict IPv4 for v4 probe, strict non-v4 IPv6 for v6 probe). Stop early on `"no route to host"`.

---

## 5. Task Types & Execution Semantics

### 5.1 Complete Task Type Registry (`model/task.go`)

| ID | Constant | Feature Gate | Channel / Reply | `Task.data` Format |
|---|---|---|---|---|
| `1` | `TaskTypeHTTPGet` | `disable_send_query` | `RequestTask` → `TaskResult` | URL string (`http://` or `https://`) |
| `2` | `TaskTypeICMPPing` | `disable_send_query` | `RequestTask` → `TaskResult` | Hostname or IP |
| `3` | `TaskTypeTCPPing` | `disable_send_query` | `RequestTask` → `TaskResult` | `host:port` |
| `4` | `TaskTypeCommand` | `disable_command_execute` | `RequestTask` → `TaskResult` | Shell command string |
| `5` | `TaskTypeTerminal` | — | Legacy / unsupported (`return nil`) | Deprecated (superseded by type `8`) |
| `6` | `TaskTypeUpgrade` | `disable_force_update` | `RequestTask` → `TaskResult` (or hook) | Empty (triggers upgrade check) |
| `7` | `TaskTypeKeepalive` | None | `RequestTask` → `TaskResult{id, type}` | Empty |
| `8` | `TaskTypeTerminalGRPC` | `disable_command_execute` | `IOStream` (no `TaskResult`) | JSON `{"StreamID": "<uuid>"}` |
| `9` | `TaskTypeNAT` | `disable_nat` | `IOStream` (no `TaskResult`) | JSON `{"StreamID": "<uuid>", "Host": "h:p"}` |
| `10` | `TaskTypeReportHostInfoDeprecated` | — | Ignored (`return nil`) | Deprecated |
| `11` | `TaskTypeFM` | `disable_command_execute` | `IOStream` (no `TaskResult`) | JSON `{"StreamID": "<uuid>"}` |
| `12` | `TaskTypeReportConfig` | `disable_command_execute` | `RequestTask` → `TaskResult` | Empty |
| `13` | `TaskTypeApplyConfig` | `disable_command_execute` | `RequestTask` → `TaskResult` (inline) | JSON partial `AgentConfig` |
| `14` | `TaskTypeServerTransferApply` | `disable_command_execute` | `RequestTask` → `TaskResult` (inline) | JSON partial `AgentConfig` w/ rotated `client_secret` |
| `15` | `TaskTypeExec` | `disable_command_execute` | `RequestTask` → `TaskResult` (MCP) | JSON `ExecRequest` |
| `16` | `TaskTypeFsList` | `disable_command_execute` | `RequestTask` → `TaskResult` (MCP) | JSON `FsListRequest` |
| `17` | `TaskTypeFsRead` | `disable_command_execute` | `RequestTask` → `TaskResult` (MCP) | JSON `FsReadRequest` |
| `18` | `TaskTypeFsWrite` | `disable_command_execute` | `RequestTask` → `TaskResult` (MCP) | JSON `FsWriteRequest` |
| `19` | `TaskTypeFsDelete` | `disable_command_execute` | `RequestTask` → `TaskResult` (MCP) | JSON `FsDeleteRequest` |
| `20` | `TaskTypeFsTransfer` | `disable_command_execute` | `IOStream` (no `TaskResult`) (MCP) | JSON `FsTransferRequest` |

### 5.2 Service Probes (`1`, `2`, `3`)

When `disable_send_query == true`, all three return `TaskResult{id, type, successful: false, data: "This server has disabled query sending"}`.

1. **`TaskTypeHTTPGet` (1)**:
   - Parse URL; reject if scheme is not `http` or `https` (`data: "invalid URL: only http and https schemes are supported"`).
   - Perform HTTP `GET` with **30s timeout**, **redirects disabled** (return first response as-is), and headers:
     - `User-Agent: nezha-agent/1.0`
     - `Accept: text/html,application/xhtml+xml,application/xml;q=0.9,image/webp,image/apng,*/*;q=0.8`
     - `Accept-Language: en,zh-CN;q=0.9,zh;q=0.8`
   - Read and discard response body completely.
   - `result.delay` = elapsed time in **milliseconds** (`float32(microseconds) / 1000.0`).
   - If `status < 200 || status > 399`: `successful = false`, `data = "\n应用错误: <status>"`.
   - If `200 <= status <= 399`: `successful = true`. If HTTPS with peer certificate, set:
     ```
     result.data = "<Issuer.CommonName>|<NotAfter formatted as YYYY-MM-DD HH:MM:SS +0000 UTC>"
     ```
     **CRITICAL PROTOCOL GOTCHA**: The Nezha server parses `NotAfter` strictly with Go layout `"2006-01-02 15:04:05 -0700 MST"` (`servicesentinel.go:1008`). Emitting ISO-8601 (`2027-01-01T00:00:00Z`) causes the dashboard to reject it as malformed! Always format UTC as `%Y-%m-%d %H:%M:%S +0000 UTC`.

2. **`TaskTypeICMPPing` (2)**:
   - Resolve target hostname to IP (if not already IP).
   - Send 5 ICMP Echo requests with 20s overall timeout.
   - If 0 replies received: `successful = false`, `data = "pockets recv 0"` (sic — exact upstream string).
   - On success: `successful = true`, `delay = avg_rtt_ms` (`float32`).
   - SDK portability note: unprivileged processes often cannot open raw ICMP sockets (`EPERM`); SDKs should support unprivileged ping fallback via OS `ping` command (`ping -c 5 -W 4` / `ping -n 5`) or custom probe hook when raw/DGRAM ICMP sockets fail with permission error.

3. **`TaskTypeTCPPing` (3)**:
   - Split `host:port`, resolve `host` to IP, TCP connect with **10s timeout**, immediately close socket.
   - On success: `successful = true`, `delay = elapsed_ms` (`float32`).
   - On error: `successful = false`, `data = err.message`.

### 5.3 Scheduled Command (`4`), Keepalive (`7`), Upgrade (`6`), ReportConfig (`12`)

1. **`TaskTypeCommand` (4)**:
   - Gate `disable_command_execute`: `data = "此 Agent 已禁止命令执行"`, `successful = false`.
   - Execute via shell (`sh -c <data>` on Unix, `cmd /C <data>` on Windows) in its own process group (`setsid`/`setpgid` on Unix, Job Object / tree kill on Windows) with full environment.
   - Timeout: **2 hours** (`7200s`). On timeout, kill entire process group and set `data = "任务执行超时\n" + stdout + "\n" + err`.
   - **UNIT GOTCHA**: Unlike probes (milliseconds), `TaskTypeCommand` sets `result.delay` in **seconds** (`float32(elapsed.Seconds())`)! The dashboard computes `LastExecutedAt = time.Now().Add(-time.Duration(result.Delay) * time.Second)`.
   - On exit code 0: `successful = true`, `data = stdout`. On non-zero exit: `successful = false`, `data = stdout + "\n" + err`.

2. **`TaskTypeUpgrade` (6)**:
   - Gate `disable_force_update`: return empty `TaskResult{id, type}` (or no-op).
   - In embedded Python/Node SDKs, binary self-replacement does not apply; emit an `upgrade` event/hook (default no-op) and return `TaskResult{id, type, successful: false, data: "self-upgrade not supported in SDK mode"}` (or allow caller hook to handle).

3. **`TaskTypeKeepalive` (7)**:
   - Echo back `TaskResult{id: task.id, type: 7}` (`successful: false`, `delay: 0`, `data: ""` — matches Go `case model.TaskTypeKeepalive:` fallthrough to `return result`).

4. **`TaskTypeReportConfig` (12)**:
   - If a reload timer is pending: `successful = false`, `data = "another reload is in process"`.
   - If `disable_command_execute == true`: `successful = false`, `data = "此 Agent 已禁止命令执行"`.
   - Otherwise serialize current `AgentConfig` as snake_case JSON (`<= 64 KiB`) into `result.data` and set `successful = true`.

### 5.4 MCP Request-Response RPC Tasks (`15`–`19`)

All 5 MCP request-response tasks share a strict JSON envelope contract (`cmd/agent/mcp_handlers.go`):
- On **JSON unmarshal failure** of `Task.data`: `result.successful = false`, `result.data = "invalid request: ..."`.
- On **any other outcome** (including domain errors like permission denied, not found, `disable_command_execute`): `result.successful = true`, and `result.data` is a JSON-serialized result object with `"error": "<sanitized message>"` populated on failure!
- **Error sanitization policy (`mcp_error_sanitize.go`)**: Never leak raw OS error strings / internal temp paths in `result.data`. Map `ENOENT` → `"file or directory does not exist"` (or `"command or working directory not found"` for exec), `EACCES`/`EPERM` → `"permission denied"`, unknown OS errors → `"internal agent error"`.
- **Path validation (`mcp_fs_root_guard.go`)**:
  - Path MUST be non-empty and absolute (`os.path.isabs` / `path.isAbsolute`).
  - Reject Windows NTFS Alternate Data Streams (`C:\file:stream`, `\\srv\share\file:stream`).
  - Reject filesystem roots (`/`, `C:\`, `C:/`, `\\host\share`, `\\?\C:\`, etc.) on write (`fs.write`, `fs.transfer` upload) and delete (`fs.delete`).

1. **`TaskTypeExec` (15)**:
   - Request JSON: `{"cmd": str, "args"?: str[], "cwd"?: str, "env"?: Record<str,str>, "timeout_seconds"?: uint32, "stdin"?: str, "max_output_bytes"?: uint32}`
   - Response JSON: `{"exit_code": int, "stdout": str, "stderr": str, "duration_ms": int64, "stdout_truncated"?: bool, "stderr_truncated"?: bool, "timed_out"?: bool, "error"?: str}`
   - Direct exec (`cmd` + `args`, NO `sh -c`).
   - Environment allowlist inherited from parent: `PATH`, `HOME`, `USER`, `LOGNAME`, `SHELL`, `LANG`, `LC_ALL`, `TZ`, `TERM`, `SystemRoot`, `windir`, `TEMP`, `TMP`, `PATHEXT`, `ComSpec`, `USERPROFILE`, `HOMEDRIVE`, `HOMEPATH`, `SystemDrive`, `ProgramFiles`, merged with `request.env`.
   - `timeout_seconds`: default `30`, max `300`. On timeout: kill process group, set `timed_out: true`.
   - `max_output_bytes`: default `65536` (64 KiB), max `1048576` (1 MiB) independently for stdout and stderr. Truncating buffer drops excess bytes and sets `stdout_truncated` / `stderr_truncated`.

2. **`TaskTypeFsList` (16)**:
   - Request JSON: `{"path": str, "show_hidden"?: bool}`
   - Response JSON: `{"entries": FsEntry[], "truncated"?: bool, "total"?: int, "error"?: str}`
   - `FsEntry`: `{"name": str, "type": "file"|"dir"|"symlink"|"special", "size": int64, "mode": "0755" (octal string via %#o), "mtime": int64 (unix sec), "is_symlink"?: bool, "link_target"?: str}`
   - Lstat-verify target is a directory; open with `O_DIRECTORY | O_NOFOLLOW | O_NONBLOCK` on Unix to prevent FIFO DoS.
   - Skip dotfiles (starting with `.`) when `show_hidden` is false.
   - Cap returned `entries` at `5000`; keep counting `total` and set `truncated: true` if exceeded.

3. **`TaskTypeFsRead` (17)**:
   - Request JSON: `{"path": str, "offset"?: int64, "length"?: int64, "encoding"?: "utf8"|"base64"}`
   - Response JSON: `{"content": str, "encoding": str, "size": int64, "sha256"?: str, "truncated"?: bool, "error"?: str}`
   - Lstat + open with `O_NOFOLLOW | O_NONBLOCK` + fstat; reject non-regular files (`"path is not a regular file"`).
   - `length`: default & max `1048576` (1 MiB). Seek to `offset` if `> 0`.
   - `encoding`: default `"utf8"`, supports `"utf8"` or `"base64"`.
   - `sha256`: lowercase hex SHA-256 of the *returned* slice `data`. `truncated = (offset + len(data) < total_file_size)`.

4. **`TaskTypeFsWrite` (18)**:
   - Request JSON: `{"path": str, "content": str, "encoding"?: "utf8"|"base64", "mode"?: str (octal), "if_match_sha256"?: str, "create_dirs"?: bool}`
   - Response JSON: `{"size": int64, "sha256": str, "error"?: str}`
   - Max decoded write size: **8 MiB** (`8,388,608` bytes).
   - Per-path in-process mutex serializing optimistic lock check + atomic rename.
   - If `if_match_sha256 != ""`: target must exist, be a regular file, and have matching hex SHA-256; else fail with `"if_match precondition failed: ..."`.
   - If `create_dirs`: `mkdir -p` parent directory (`0755`).
   - Mode resolution: if `mode` given, parse octal; else preserve existing regular file's mode; else `0644`. Preserve existing file owner (`chown`) when possible.
   - Atomic write: write temp file `.mcp-write-*` in same directory → `chmod` → `fsync` → `close` → `rename` → `fsync(parent_dir)`.

5. **`TaskTypeFsDelete` (19)**:
   - Request JSON: `{"path": str, "recursive"?: bool}`
   - Response JSON: `{"deleted_count": int, "error"?: str}`
   - Reject filesystem roots (`"refusing to delete root"`).
   - If `recursive == false`: `unlink`/`rmdir`; if `EISDIR`, return `"is a directory; pass recursive=true to remove"`. `deleted_count = 1`.
   - If `recursive == true`: count entries via walk, then `rm -rf` target.

---

## 6. IOStream Sub-Protocols & Binary Framing

All four IOStream tasks (`8`, `9`, `11`, `20`) share the same transport conventions on `/proto.NezhaService/IOStream`:

### 6.1 Common Framing & Concurrency Rules

1. **Attach Handshake (MANDATORY FIRST FRAME)**:
   ```
   Offset 0..3:  0xFF 0x05 0xFF 0x05   (4-byte magic)
   Offset 4..N:  UTF-8(stream_id)
   ```
   Example for `stream_id = "stream-7"`:
   `ff 05 ff 05 73 74 72 65 61 6d 2d 37`
2. **Keepalive Heartbeat**:
   - Both agent and server send an empty message `IOStreamData{data: b""}` every **30 seconds**.
   - Receivers MUST skip any frame where `len(data) == 0` without treating it as EOF or invalid data.
3. **Serialized Writes**:
   - Every `IOStream` MUST use a single serialized write owner (mutex/queue) so keepalive ticks never race with data/control frame sends.
4. **Graceful Close Ordering**:
   - Stop keepalive → wait for in-flight send (2s grace) → call `CloseSend()` → (where applicable, drain peer to EOF) → cancel stream context.
   - **CRITICAL**: Never cancel the gRPC stream before `CloseSend()` flushes, or HTTP/2 `RST_STREAM` can overtake the final control frame (`NZTO`, `NZTE`, `NZDE`) and cause data loss on the server.
5. **Case-Insensitive JSON Keys for Legacy IOStream Tasks (`8`, `9`, `11`)**:
   - Upstream Go structs `TerminalTask`, `TaskNAT`, `TaskFM`, and `terminalWindowSize` have NO `json:` tags, so the Go server marshals PascalCase (`"StreamID"`, `"Host"`), while web frontends may send lowercase (`"cols"`, `"rows"`). Non-Go SDKs MUST parse these fields case-insensitively (`StreamID` / `stream_id` / `streamId`, `Host` / `host`, `Cols` / `cols`, `Rows` / `rows`).

### 6.2 Terminal (`TaskTypeTerminalGRPC = 8`)

- **Gate**: `disable_command_execute` (silently return if disabled).
- **`Task.data`**: `{"StreamID": "<uuid>"}`.
- **PTY Initialization**:
  - Default window size: `80 cols x 24 rows`.
  - Unix shell lookup order: `zsh` → `fish` → `bash` → `sh`.
  - Environment overrides: `TERM=xterm-256color`, `COLORTERM=truecolor`, `TERM_PROGRAM=Nezha`.
- **Server → Agent Frames**:
  - `len == 0`: keepalive, ignore.
  - `data[0] == 0x00`: write `data[1:]` to PTY stdin.
  - `data[0] == 0x01`: parse `data[1:]` as JSON `{Cols, Rows}` (case-insensitive). Validate `2 <= Cols <= 1000` and `2 <= Rows <= 500`; if valid, resize PTY.
- **Agent → Server Frames**:
  - Raw PTY stdout bytes (up to `32 KiB` chunks; **no prefix byte**).
  - On unexpected PTY read error (not local cancellation), send UTF-8 `err.Error()` as a raw frame before shutting down.

### 6.3 NAT Tunnel (`TaskTypeNAT = 9`)

- **Gate**: `disable_nat` (silently return if disabled).
- **`Task.data`**: `{"StreamID": "<uuid>", "Host": "<host:port>"}`.
- **Flow**:
  1. Open `IOStream`, send attach frame `FF 05 FF 05 + stream_id`.
  2. TCP dial `Host`. If dial fails, shut down `IOStream` immediately.
  3. Start 30s keepalive and bidirectional raw relay:
     - `Server → Agent → TCP`: write `frame.data` directly to TCP socket (empty frames ignored / 0-byte write).
     - `TCP → Agent → Server`: read into `10,240`-byte buffer and send raw `IOStreamData{data: chunk}`.
  4. **Half-close behavior (`nat_half_close.go`)**: when local TCP read ends (e.g. `EOF`), stop keepalive, send any remaining tail bytes, send `[]byte(readErr.Error())` (matching upstream Go quirk), call `CloseSend()`, then wait up to **30 seconds** (`natHalfCloseDrainTimeout`) for the remote receive side to finish before closing the TCP connection and cancelling the stream.

### 6.4 File Manager (`TaskTypeFM = 11`)

- **Gate**: `disable_command_execute` (silently return if disabled).
- **`Task.data`**: `{"StreamID": "<uuid>"}`.
- **Max frame size**: `1 MiB` (`1,048,576` bytes — matches server relay buffer).

#### Server → Agent Command Frames (byte 0 = opcode)

| Opcode | Name | Wire Layout | Behavior |
|---|---|---|---|
| `0x00` | `commandList` | `0x00 \|\| UTF-8(path)` | List `path`. If `ReadDir(path)` fails, retry ONCE with `currentUserHomeDir() + sep`; if that also fails, send `NERR`. |
| `0x01` | `commandDownload` | `0x01 \|\| UTF-8(path)` | Spawn async download producer for `path`. |
| `0x02` | `commandUpload` | `0x02 \|\| uint64_be(fileSize) \|\| UTF-8(path)` (min 9 B) | Synchronously read subsequent `IOStreamData` frames until `totalReceived >= fileSize`, writing raw bytes to `path`, then send `NZUP`. **CRITICAL**: If creating or writing the file fails, you **MUST drain** the remaining `fileSize - arrived` bytes from incoming frames BEFORE sending `NERR` (otherwise raw upload body bytes would be parsed as FM commands on the next loop iteration!). |
| `0x03` | `commandHello` | `0x03 \|\| uint8(peerVersion)` (min 2 B) | Protocol version negotiation: if `peerVersion >= 2`, enable framed v2 (`version = 2`), else `version = 1`. Respond with `NZHI \|\| uint8(version)`. |

Invalid/malformed command frame → send `NERR || "data is invalid"`.

#### Agent → Server Response Frames (4-byte ASCII Magic)

| Magic | Hex | Protocol | Wire Layout |
|---|---|---|---|
| `NERR` | `4E 45 52 52` | v1 & v2 | `NERR \|\| UTF-8(error_message)` |
| `NZUP` | `4E 5A 55 50` | v1 & v2 | `NZUP` (exact 4 bytes — upload complete) |
| `NZHI` | `4E 5A 48 49` | v2 negotiation | `NZHI \|\| uint8(negotiated_version)` (exact 5 bytes) |
| `NZFN` | `4E 5A 46 4E` | **v1 only** | `NZFN \|\| uint32_be(len(dir)) \|\| UTF-8(dir) \|\| repeat(uint8(isDir?1:0) \|\| uint8(len(name)) \|\| UTF-8(name))`. Skip entries with `len(name) > 255`. |
| `NZL2` | `4E 5A 4C 32` | **v2 only** | Paginated directory listing (each page `<= 1 MiB`): `NZL2 \|\| uint8(flags) \|\| uint32_be(len(dir)) \|\| UTF-8(dir) \|\| repeat(uint8(isDir?1:0) \|\| uint16_be(len(name)) \|\| UTF-8(name))`. `flags = 0x01` on last page (including empty dirs), `0x00` otherwise. Skip entries with `len(name) > 65535` or exceeding page cap. |
| `NZTD` | `4E 5A 54 44` | v1 & v2 | `NZTD \|\| uint64_be(fileSize)` (exact 12 bytes — download start). In v1, reject `fileSize == 0` with `NERR + "requested file is empty"`; in v2, 0-byte downloads are allowed. |
| *(raw)* | — | **v1 only** | Exact `1 MiB` full-read chunks (`io.ReadFull`) up to `fileSize` (last chunk may be shorter). If file truncated before `fileSize`, send `NERR`. No end frame. |
| `NZDC` | `4E 5A 44 43` | **v2 only** | `NZDC` (`4E 5A 44 43`) `\|\| payload` (total frame `<= 1 MiB`, so `len(payload) <= 1048572`). |
| `NZDE` | `4E 5A 44 45` | **v2 only** | `NZDE \|\| uint64_be(sentBytes)` (exact 12 bytes — download end). |

*(Careful: FM v2 download chunk magic is `NZDC` = `4E 5A 44 43`, whereas MCP FsTransfer chunk magic is `NZTC` = `4E 5A 54 43`!)*

### 6.5 MCP Large File Transfer (`TaskTypeFsTransfer = 20`)

- **Hard limits**: Max file size `100 MiB` (`104,857,600` bytes). Chunk size `1 MiB`. Stream timeout `5 minutes`.
- **`Task.data` JSON (`FsTransferRequest`)**:
  ```json
  {
    "stream_id": "<uuid>",
    "op": "upload" | "download",
    "path": "/abs/path",
    "size": 12345,
    "mode": "0644",
    "create_dirs": false,
    "if_match_sha256": "<hex>",
    "expected_sha256": "<hex>"
  }
  ```
- **Early-Error Fast-Fail Rule**:
  - If JSON fails to parse or `stream_id == ""`: log and return without opening `IOStream`.
  - If `stream_id != ""` AND an early error occurs (`disable_command_execute`, empty `path`, unknown `op`): **STILL open `IOStream`, send attach frame `FF 05 FF 05 + stream_id`, send `NZTE + errMsg`, `CloseSend()`, drain EOF, then cancel** so the dashboard surfaces the error immediately instead of waiting 30s!
- **Exact Binary Frame Layouts** (verified against upstream `iostream_wire_golden_test.go`):

| Magic | Hex | Exact Byte Layout | Length | Direction |
|---|---|---|---|---|
| `NZTU` | `4E 5A 54 55` | `NZTU \|\| uint64_be(size)` | **12 bytes** | Agent → Server (upload ready) |
| `NZTD` | `4E 5A 54 44` | `NZTD \|\| uint64_be(size) \|\| 32 zero bytes` | **44 bytes** | Agent → Server (download header; SHA-256 placeholder is 32x `0x00`) |
| `NZTC` | `4E 5A 54 43` | `NZTC \|\| uint64_be(len(payload)) \|\| payload` | `12 + len` | Agent → Server (download data chunk) |
| `NZTO` | `4E 5A 54 4F` | `NZTO \|\| uint64_be(size) \|\| 32 raw SHA-256 bytes` | **44 bytes** | Agent → Server (upload or download complete OK) |
| `NZTE` | `4E 5A 54 45` | `NZTE \|\| UTF-8(message)` | `4 + len` | Agent → Server (error) |

- **Upload sequence (`op == "upload"`)**:
  1. Validate path (absolute, no ADS, not root), `0 <= size <= 104,857,600`, optional `if_match_sha256`, optional `create_dirs`, resolve replacement mode/owner, create temp file `.mcp-xfer-*` in target dir. On any error send `NZTE` and return.
  2. Send `NZTU(size)`.
  3. Loop `Recv()` ignoring empty keepalive frames until `size` bytes received. If any frame exceeds `remaining`, abort with `NZTE` (`"upload oversend: payload exceeds declared remaining size"`). Stream bytes into temp file + SHA-256 hasher.
  4. Verify `expected_sha256` if set (`NZTE "sha256 mismatch"`).
  5. Preserve owner, `chmod`, `fsync`, `close`; re-check `if_match_sha256` under per-path lock; `rename` into place; `fsync(parent_dir)`.
  6. Send `NZTO(size, sha256_bytes)`.
  7. Stop keepalive → `CloseSend()` → drain incoming frames to EOF → cancel context.
- **Download sequence (`op == "download"`)**:
  1. Validate path, Lstat + open `O_NOFOLLOW` + fstat regular file, check `size <= 104,857,600`.
  2. Send `NZTD(size, 32 zero bytes)`.
  3. Stream `size` bytes in up to `1 MiB` chunks wrapped in `NZTC(len, payload)` while updating SHA-256. If file shrinks mid-read, send `NZTE("source truncated mid-transfer")`.
  4. Send `NZTO(size, sha256_bytes)`.
  5. Stop keepalive → `CloseSend()` → drain incoming frames to EOF → cancel context.

---

## 7. Programmatic SDK API Design

Both SDKs share identical concepts, config field names, defaults, and lifecycle semantics while feeling completely native to Python and TypeScript respectively.

### 7.1 Python SDK (`nz-sdk`, package `nz_sdk`)

- **Runtime**: Python `>= 3.10`, async-first (`grpc.aio` + `asyncio`), with a thin synchronous wrapper (`SyncNezhaAgent`) for scripts/threads.
- **Dependencies**: `grpcio`, `protobuf`, `psutil`, `PyYAML`, `httpx` (or stdlib `urllib`/`ssl` for minimal footprint — `httpx` recommended for clean async HTTPGet & single-stack IP fetch). Optional extra `[pty]` (Unix stdlib `pty`/`termios`/`fcntl` requires zero extra deps!).
- **Public Exports (`nz_sdk/__init__.py`)**:

```python
from nz_sdk import (
    AgentConfig,
    NezhaAgent,
    SyncNezhaAgent,
    HostInfo,
    HostState,
    GPUStat,
    SensorTemperature,
    GeoIPInfo,
    TaskType,
    TaskRequest,
    TaskResponse,
    SystemCollector,
    PsutilCollector,
    load_config,
    save_config,
)
```

- **Key Types & Signatures**:

```python
@dataclass
class AgentConfig:
    server: str
    client_secret: str
    uuid: str = ""  # auto-generated UUIDv4 if empty
    debug: bool = False
    tls: bool = False
    insecure_tls: bool = False
    report_delay: int = 3
    ip_report_period: int = 1800
    use_ipv6_country_code: bool = False
    custom_ip_api: list[str] = field(default_factory=list)
    hard_drive_partition_allowlist: list[str] = field(default_factory=list)
    nic_allowlist: dict[str, bool] = field(default_factory=dict)
    dns: list[str] = field(default_factory=list)
    gpu: bool = False
    temperature: bool = False
    skip_connection_count: bool = False
    skip_procs_count: bool = False
    disable_auto_update: bool = True
    disable_force_update: bool = False
    disable_command_execute: bool = False
    disable_nat: bool = False
    disable_send_query: bool = False
    self_update_period: int = 0
    use_gitee_to_upgrade: bool = False
    use_atomgit_to_upgrade: bool = False
    # SDK extensions (not serialized to upstream config.yml unless set):
    agent_version: str = "v2.4.0"
    reconnect_delay: float = 10.0
    config_path: str | Path | None = None

    @classmethod
    def from_yaml(cls, path: str | Path, *, env_prefix: str = "NZ_", auto_save: bool = True) -> "AgentConfig": ...
    @classmethod
    def from_env(cls, *, env_prefix: str = "NZ_") -> "AgentConfig": ...
    def validate(self) -> None: ...
    def save(self, path: str | Path | None = None) -> None: ...
    def to_upstream_dict(self) -> dict[str, Any]: ...  # exact snake_case keys for ReportConfig


class SystemCollector(Protocol):
    async def collect_host(self, config: AgentConfig) -> HostInfo: ...
    async def collect_state(self, config: AgentConfig) -> HostState: ...
    async def collect_geoip(self, config: AgentConfig) -> GeoIPInfo | None: ...


class NezhaAgent:
    def __init__(
        self,
        config: AgentConfig,
        *,
        collector: SystemCollector | None = None,        # defaults to PsutilCollector
        task_handlers: dict[TaskType, TaskHandler] | None = None,  # override individual task types
        on_connected: Callable[[int], Awaitable[None] | None] | None = None,
        on_disconnected: Callable[[Exception | None], Awaitable[None] | None] | None = None,
        on_state_reported: Callable[[HostState], Awaitable[None] | None] | None = None,
        on_host_reported: Callable[[HostInfo, int], Awaitable[None] | None] | None = None,
        on_geoip_reported: Callable[[GeoIPInfo], Awaitable[None] | None] | None = None,
        on_task: Callable[[TaskRequest], Awaitable[None] | None] | None = None,
        on_config_reload: Callable[[AgentConfig], Awaitable[None] | None] | None = None,
        on_config_save: Callable[[AgentConfig], Awaitable[None] | None] | None = None,
    ) -> None: ...

    async def start(self) -> None: ...           # launches background supervision task
    async def stop(self, timeout: float = 10.0) -> None: ...
    async def run_forever(self) -> None: ...     # blocks until stop() or CancelledError
    async def __aenter__(self) -> "NezhaAgent": ...
    async def __aexit__(self, *exc: object) -> None: ...
    @property
    def config(self) -> AgentConfig: ...
    @property
    def connected(self) -> bool: ...
    @property
    def dashboard_boot_time(self) -> int: ...


class SyncNezhaAgent:
    """Thread-backed synchronous wrapper around NezhaAgent."""
    def __init__(self, config: AgentConfig, **kwargs: Any) -> None: ...
    def start(self) -> None: ...
    def stop(self, timeout: float = 10.0) -> None: ...
    def run_forever(self) -> None: ...  # installs SIGINT/SIGTERM handling when on main thread
    def __enter__(self) -> "SyncNezhaAgent": ...
    def __exit__(self, *exc: object) -> None: ...
```

- **CLI Entrypoint**:
  - Console script `nz-sdk` (and `python -m nz_sdk`):
    - `nz-sdk [-c/--config path/to/config.yml] [--server ...] [--secret ...] [--uuid ...] [--tls] [--insecure-tls] [--debug]`
    - `nz-sdk -v / --version`

### 7.2 Node.js / TypeScript SDK (`nz-sdk`)

- **Runtime**: Node.js `>= 18` (ESM + CJS dual package built with `tsup`, full `.d.ts` declarations, strict TypeScript).
- **Dependencies**: `@grpc/grpc-js`, `@grpc/proto-loader`, `yaml` (pure JS, zero native addons required for core telemetry & tasks!). PTY support uses optional dynamic import of `node-pty` if installed, falling back gracefully to `script`/pipe shell or reporting PTY unavailable when `node-pty` is absent.
- **Public Exports (`node/src/index.ts`)**:

```ts
export interface AgentConfig {
  server: string;
  client_secret: string;
  uuid?: string; // auto-generated UUIDv4 if omitted
  debug?: boolean;
  tls?: boolean;
  insecure_tls?: boolean;
  report_delay?: number; // 1..4, default 3
  ip_report_period?: number; // >= 30, default 1800
  use_ipv6_country_code?: boolean;
  custom_ip_api?: string[];
  hard_drive_partition_allowlist?: string[];
  nic_allowlist?: Record<string, boolean>;
  dns?: string[];
  gpu?: boolean;
  temperature?: boolean;
  skip_connection_count?: boolean;
  skip_procs_count?: boolean;
  disable_auto_update?: boolean;
  disable_force_update?: boolean;
  disable_command_execute?: boolean;
  disable_nat?: boolean;
  disable_send_query?: boolean;
  self_update_period?: number;
  use_gitee_to_upgrade?: boolean;
  use_atomgit_to_upgrade?: boolean;
  // SDK extensions:
  agentVersion?: string; // default "v2.4.0"
  reconnectDelayMs?: number; // default 10_000
  configPath?: string;
}

export enum TaskType {
  HTTPGet = 1,
  ICMPPing = 2,
  TCPPing = 3,
  Command = 4,
  Terminal = 5,
  Upgrade = 6,
  Keepalive = 7,
  TerminalGRPC = 8,
  NAT = 9,
  ReportHostInfoDeprecated = 10,
  FM = 11,
  ReportConfig = 12,
  ApplyConfig = 13,
  ServerTransferApply = 14,
  Exec = 15,
  FsList = 16,
  FsRead = 17,
  FsWrite = 18,
  FsDelete = 19,
  FsTransfer = 20,
}

export interface SystemCollector {
  collectHost(config: ResolvedAgentConfig): Promise<HostInfo>;
  collectState(config: ResolvedAgentConfig): Promise<HostState>;
  collectGeoIP?(config: ResolvedAgentConfig): Promise<GeoIPInfo | null>;
}

export interface NezhaAgentEvents {
  connected: [info: { server: string; dashboardBootTime: bigint }];
  disconnected: [error?: Error];
  hostReported: [host: HostInfo, dashboardBootTime: bigint];
  stateReported: [state: HostState];
  geoipReported: [geoip: GeoIPInfo];
  task: [task: TaskRequest];
  taskResult: [result: TaskResponse];
  configReload: [config: ResolvedAgentConfig];
  upgrade: [task: TaskRequest];
  error: [error: Error];
}

export class NezhaAgent extends EventEmitter<NezhaAgentEvents> {
  constructor(config: AgentConfig, options?: NezhaAgentOptions);
  start(): Promise<void>;
  stop(timeoutMs?: number): Promise<void>;
  getConfig(): ResolvedAgentConfig;
  isConnected(): boolean;
  getDashboardBootTime(): bigint;
}

export function loadConfig(path?: string, options?: { envPrefix?: string; autoSave?: boolean }): ResolvedAgentConfig;
export function saveConfig(config: ResolvedAgentConfig, path: string): void;
export function validateConfig(config: AgentConfig): ResolvedAgentConfig;
```

- **CLI Entrypoint**:
  - `bin`: `{ "nz-sdk": "./dist/cli.cjs" }` supporting `-c/--config`, `--server`, `--secret`, `--uuid`, `--tls`, `--insecure-tls`, `--debug`, `-v/--version`.

---

## 8. Feature Parity Checklist

| Feature | Upstream Go Agent | Python SDK (`nz-sdk`) | Node.js/TS SDK (`nz-sdk`) | Notes |
|---|---|---|---|---|
| `ReportSystemInfo2` + 10m refresh + `dashboard_boot_time` | Yes | Yes | Yes | Identical wire format |
| `ReportSystemState` bidi stream + Receipt ack | Yes | Yes | Yes | Lockstep send/recv |
| `ReportGeoIP` + dual-stack IP + fallback + `custom_ip_api` | Yes | Yes | Yes | 64 KiB cap, backoff |
| `RequestTask` bidi stream + serialized send | Yes | Yes | Yes | Inline config apply, concurrent tasks |
| Auth metadata (4 headers: hyphen + underscore) | Yes | Yes | Yes | Proxy & legacy compat |
| TLS >= 1.2 & `insecure_tls` | Yes | Yes | Yes | Warning on `insecure_tls` |
| `config.yml` + `NZ_*` env + UUIDv4 persistence (`0600`) | Yes | Yes | Yes | Plus in-memory SDK mode |
| CPU, Mem, Swap, Disk (+ allowlist & Linux `df` fallback) | Yes | Yes | Yes | Identical filter lists |
| NIC transfer/speed (+ allowlist & default exclusions) | Yes | Yes | Yes | Checked uint64 delta |
| Load 1/5/15, Uptime, TCP/UDP conns, Process count | Yes | Yes | Yes | Linux `/proc` + cross-OS |
| Temperatures (async, ignore list, sorted) | Yes | Yes | Yes | `psutil` / `/sys/class/thermal` |
| GPU host + dual `gpu` & `gpus` (MiB) | Yes | Yes | Yes | `nvidia-smi` / `rocm-smi` |
| `HTTPGet` (1, no redirects, `Issuer\|NotAfter` Go format) | Yes | Yes | Yes | Exact Go time layout |
| `ICMPPing` (2) | Yes | Yes | Yes | Raw/DGRAM or OS `ping` fallback |
| `TCPPing` (3) | Yes | Yes | Yes | 10s timeout, ms delay |
| `Command` (4, process group, 2h timeout, delay in sec) | Yes | Yes | Yes | `setsid`/`setpgid` |
| `Upgrade` (6) | Self-replace binary | Hook / event | Hook / event | Not self-replacing in library SDK |
| `Keepalive` (7) | Yes | Yes | Yes | Echo `{id, type}` |
| `TerminalGRPC` (8, IOStream + PTY + resize) | Yes | Yes (Unix stdlib `pty`) | Yes (`node-pty` optional / fallback) | Case-insensitive JSON |
| `NAT` (9, IOStream + TCP + 30s half-close) | Yes | Yes | Yes | Raw relay + keepalive |
| `FM` (11, IOStream v1 legacy + v2 framed) | Yes | Yes | Yes | Upload drain-before-`NERR` |
| `ReportConfig` (12), `ApplyConfig` (13) | Yes | Yes | Yes | 10s delayed save-first-then-swap |
| `ServerTransferApply` (14, 32-char base62 + strict TLS) | Yes | Yes | Yes | Supersede timer logic |
| MCP `Exec` (15, env allowlist, truncating buffers) | Yes | Yes | Yes | No shell expansion |
| MCP `FsList` (16), `FsRead` (17), `FsWrite` (18), `FsDelete` (19) | Yes | Yes | Yes | Atomic write, root/ADS guards, sanitized errors |
| MCP `FsTransfer` (20, IOStream `NZTU`/`NZTD`/`NZTC`/`NZTO`/`NZTE`) | Yes | Yes | Yes | Exact 100 MiB cap & golden wire frames |
| Programmatic custom collector & task hooks | No | Yes | Yes | Core SDK value-add |

---

## 9. Wire-Compatibility Test Contract

Both Python and Node.js test suites MUST include an in-process mock gRPC `proto.NezhaService` server and assert every scenario below:

1. **Auth Metadata & Rejection**:
   - Verify EVERY RPC (`ReportSystemInfo2`, `ReportSystemState`, `ReportGeoIP`, `RequestTask`, `IOStream`) carries all 4 metadata headers: `client-secret`, `client-uuid`, `client_secret`, `client_uuid` matching config.
   - Verify `UNAUTHENTICATED` response causes clean teardown and reconnect retry without crashing.
   - Verify missing `server` / `client_secret` / invalid `uuid` fails config validation before dialing.

2. **TLS & Insecure TLS**:
   - Mock server with self-signed certificate: `tls=true, insecure_tls=false` fails TLS handshake; `tls=true, insecure_tls=true` connects and completes `ReportSystemInfo2`.

3. **Registration, `dashboard_boot_time`, & Telemetry Streaming**:
   - Agent calls `ReportSystemInfo2` FIRST, receives `Uint64Receipt{data: 1700000000}`, then opens `RequestTask` and `ReportSystemState`.
   - `ReportSystemState` sends `State`, waits for `Receipt{proced: true}`, respects `report_delay` cadence, populates non-NaN metrics, and populates both `State.gpu` and `State.gpus` when GPU metrics exist.
   - When `ReportSystemInfo2` later returns a *new* `dashboard_boot_time`, agent triggers a fresh `ReportGeoIP` call even if IP is unchanged.

4. **GeoIP Reporting & Fallback**:
   - Agent sends `ReportGeoIP` with `use6` and `{ipv4, ipv6}` and caches returned `country_code` + `dashboard_boot_time`.
   - When IP probe fails > 2 times, fallback sends empty `{ipv4: "", ipv6: ""}` with `use6: false`.

5. **Reconnect & Graceful Shutdown**:
   - When mock server aborts `ReportSystemState` or `RequestTask`, agent tears down the other stream, waits `reconnect_delay`, and re-registers cleanly.
   - Calling `agent.stop()` cleanly sends `CloseSend()` and resolves within grace timeout without leaked tasks/timers/handles.

6. **RequestTask Handlers & Feature Gates**:
   - `Keepalive (7)` echoes `TaskResult{id, type}`.
   - `HTTPGet (1)` against local HTTP & HTTPS servers: verifies no redirect following, `delay` in ms, 200→`successful=true`, 500→`successful=false`, HTTPS returns `Issuer|YYYY-MM-DD HH:MM:SS +0000 UTC` matching Go layout.
   - `TCPPing (3)` against local TCP listener: `successful=true`, `delay >= 0`; closed port → `successful=false`.
   - `Command (4)`: runs shell command, captures stdout, sets `delay` in **seconds**; respects `disable_command_execute`.
   - `disable_send_query=true` blocks types `1, 2, 3` with exact error text `"This server has disabled query sending"`.
   - `ReportConfig (12)` returns valid JSON of `AgentConfig`; rejects while reload pending.
   - `ApplyConfig (13)` rejects `client_secret` mutation; accepts non-secret mutation and triggers reload after delay; rejects if transfer reload is pending.
   - `ServerTransferApply (14)` rejects non-32-char or non-base62 secret; rejects `tls=false` or `insecure_tls=true`; accepts valid TLS + 32-char base62 secret; later transfer task supersedes earlier pending timer.

7. **MCP Tasks (`15`–`19`)**:
   - `Exec (15)`: executes directly without shell interpolation, enforces env allowlist, respects `timeout_seconds`, truncates stdout/stderr at `max_output_bytes` with `*_truncated=true`.
   - `FsList (16)`: hides dotfiles unless `show_hidden=true`, returns octal `mode` (`0644`), rejects non-directory.
   - `FsRead (17)`: supports `offset`/`length`, `utf8` & `base64`, returns accurate `sha256` & `truncated`.
   - `FsWrite (18)`: verifies `if_match_sha256` optimistic lock (fail on mismatch/missing, succeed on match), preserves mode, refuses root `/`, atomic replace.
   - `FsDelete (19)`: refuses root `/`, rejects non-recursive dir with clear error, counts recursive deletions.

8. **IOStream Golden Wire Tests (`8`, `9`, `11`, `20`)**:
   - **Attach frame**: first frame on every IOStream MUST equal exact bytes `ff 05 ff 05 || UTF-8(stream_id)`.
   - **Empty keepalive**: incoming `IOStreamData{data: b""}` is silently ignored across all 4 sub-protocols.
   - **NAT (9)**: relays TCP payload bidirectionally to a local echo TCP server and handles half-close cleanly.
   - **FM (11)**:
     - Legacy v1 `0x00` list returns `NZFN + uint32_be(len) + path + entries`.
     - Framed v2 negotiation: `0x03 0x02` → `NZHI 0x02`; `0x00` list → `NZL2` with last-page flag `0x01`; `0x01` download (including 0-byte file!) → `NZTD + NZDC* + NZDE`.
     - Upload `0x02`: receives chunks totaling `fileSize` → `NZUP`; on unwritable path drains full upload body before sending `NERR`.
   - **Terminal (8)**: accepts `0x00` stdin and `0x01` JSON resize (both `{"Cols":100,"Rows":30}` and `{"cols":100,"rows":30}`), streams raw stdout back.
   - **MCP FsTransfer (20)** — literal byte-exact checks against upstream goldens:
     - `NZTU` for `size = 0x0102030405060708`: `4e 5a 54 55 01 02 03 04 05 06 07 08`
     - `NZTU` at exact 100 MiB (`104857600`): `4e 5a 54 55 00 00 00 00 06 40 00 00`
     - `size = 104857601` (cap + 1): `NZTE` + `"size out of range: must be 0..100MiB"`
     - `NZTD` for `size = 3`: `4e 5a 54 44 00 00 00 00 00 00 00 03` + 32 zero bytes (44 bytes total)
     - `NZTC` for `aa bb cc`: `4e 5a 54 43 00 00 00 00 00 00 00 03 aa bb cc`
     - `NZTO` for `size = 3` + 32-byte digest: `4e 5a 54 4f 00 00 00 00 00 00 00 03` + 32 raw digest bytes (44 bytes total)
     - `NZTE` for `"bad"`: `4e 5a 54 45 62 61 64`
     - Early error with valid `stream_id` (e.g. `disable_command_execute=true` or unknown `op`): attaches with `ff 05 ff 05 + stream_id` and immediately emits `NZTE`.
