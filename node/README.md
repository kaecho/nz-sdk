# nz-sdk (Node.js / TypeScript)

Wire-compatible native Node.js & TypeScript SDK and drop-in CLI (`nz-agent`) reimplementing [`nezhahq/agent`](https://github.com/nezhahq/agent) for Nezha Monitoring dashboards.

- **Pure JavaScript / Zero Native Compilation Required**: Installs cleanly on Linux, macOS, and Windows without C++ build tools (`node-pty` is strictly optional for interactive PTYs, with a built-in zero-native-dep fallback).
- **Dual ESM & CJS + Full TypeScript Declarations**: Works seamlessly with both `import` and `require`.
- **Self-Contained**: Bundles the canonical `proto/nezha.proto` schema directly inside the npm package.
- **Default-On Stealth Transport (DoH, TLS 1.3 ECH & Hidden SNI)**: Uses RFC 8484 binary DNS over HTTPS (`doh: true`), automatically negotiates RFC 9849 TLS 1.3 Encrypted Client Hello (`ech: true`) when a domain publishes DoH `HTTPS` (TYPE 65) ECH records (such as Cloudflare-proxied panels), and omits TLS ClientHello SNI (`hide_sni: true`) otherwise — all with zero extra dependencies, full X.509 CA + hostname verification against the real target domain, and exact HTTP/2 `:authority` routing.
- **Complete Protocol Parity**: Supports all 6 gRPC RPCs (`ReportSystemInfo2`, `ReportSystemState`, `RequestTask`, `IOStream`, `ReportGeoIP`, `ReportSystemInfo`), 4 auth metadata headers, TLS & `insecure_tls`, all 20 task types (probes, command, config hot-reload & server transfer, MCP RPCs, and IOStream Terminal/NAT/FM v1+v2/FsTransfer).

## Installation

```bash
npm install nz-sdk
```

Requires Node.js `>= 18.0.0`.

## Quick Start (ESM / TypeScript)

```ts
import { NezhaAgent, loadConfig } from 'nz-sdk';

const agent = new NezhaAgent({
  server: 'data.example.com:443',
  client_secret: 'your-agent-secret',
  tls: true,
  report_delay: 3,
});

agent.on('connected', ({ server, dashboardBootTime }) => {
  console.log(`Connected to ${server} (boot=${dashboardBootTime})`);
});

agent.on('stateReported', (state) => {
  console.log(`CPU=${state.cpu.toFixed(1)}% mem_used=${state.mem_used}`);
});

await agent.start();

// Later, shut down cleanly:
// await agent.stop();
```

## Quick Start (CommonJS)

```js
const { NezhaAgent } = require('nz-sdk');

const agent = new NezhaAgent({
  server: '127.0.0.1:8008',
  client_secret: 'your-agent-secret',
});

agent.on('connected', ({ server }) => console.log('Connected:', server));
agent.start();
```

## Loading YAML Config (`config.yml` + `NZ_*` Environment Variables)

```ts
import { NezhaAgent, loadConfig } from 'nz-sdk';

// Loads YAML, overlays NZ_* env vars, auto-generates & persists RFC 4122 UUIDv4 with 0600 permissions
const config = loadConfig('./config.yml');
const agent = new NezhaAgent(config);
await agent.start();
```

## Custom Collectors & Task Overrides

```ts
import { NezhaAgent, TaskType } from 'nz-sdk';

const agent = new NezhaAgent(
  {
    server: '127.0.0.1:8008',
    client_secret: 'secret',
  },
  {
    taskHandlers: {
      [TaskType.Upgrade]: (task) => ({
        id: task.id,
        type: task.type,
        delay: 0,
        data: 'custom upgrade handler invoked',
        successful: true,
      }),
    },
  }
);
```

## CLI (`nz-agent`)

```bash
# Using a config.yml file
npx nz-agent -c ./config.yml

# Using CLI flags or NZ_* environment variables
npx nz-agent --server data.example.com:443 --secret your-secret --tls --debug
```

## License

MIT License — see [LICENSE](./LICENSE).
