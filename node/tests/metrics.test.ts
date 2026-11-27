import { describe, expect, it } from 'vitest';
import {
  AsyncTemperatureCollector,
  DefaultSystemCollector,
  GeoIPState,
  NetworkSpeedTracker,
  ProbeCircuitBreaker,
  filterAndSortTemperatures,
  formatCpuStrings,
  isNicIncluded,
  parseDfRootOutput,
  parseIntelGpuTopOutput,
  parseIpResponse,
  parseNvidiaSmiXml,
  parseProcMounts,
  parseProcNetDev,
  parseRocmSmiJson,
  selectPartitions,
  sumNicCounters,
  validateConfig,
} from '../src/index.js';

describe('Metrics collectors & parsers', () => {
  it('collects Host and State with finite numbers and compatible Host.version', async () => {
    const cfg = validateConfig({ server: '127.0.0.1:8008', client_secret: 'sec' });
    const collector = new DefaultSystemCollector();

    const host = await collector.collectHost(cfg);
    expect(host.platform.length).toBeGreaterThan(0);
    expect(host.arch.length).toBeGreaterThan(0);
    expect(host.mem_total).toBeGreaterThan(0n);
    expect(host.boot_time).toBeGreaterThan(0n);
    expect(host.version).toBe('v2.4.0');
    expect(host.cpu.length).toBeGreaterThan(0);

    const state = await collector.collectState(cfg);
    expect(Number.isFinite(state.cpu)).toBe(true);
    expect(Number.isFinite(state.load1)).toBe(true);
    expect(state.mem_used).toBeGreaterThanOrEqual(0n);
    expect(state.uptime).toBeGreaterThanOrEqual(0n);
  });

  it('groups CPU strings by model and Physical/Virtual role', () => {
    const cpus = [
      { model: 'AMD EPYC 7763' },
      { model: 'AMD EPYC 7763' },
      { model: 'Intel Xeon' },
    ];
    expect(formatCpuStrings(cpus, false)).toEqual([
      'AMD EPYC 7763 2 Physical Core',
      'Intel Xeon 1 Physical Core',
    ]);
    expect(formatCpuStrings(cpus, true)).toEqual([
      'AMD EPYC 7763 2 Virtual Core',
      'Intel Xeon 1 Virtual Core',
    ]);
  });

  it('selects disk partitions by fs whitelist, deduplicates devices, excludes kubelet, and parses df fallback', () => {
    const mounts = parseProcMounts(`
/dev/sda1 / ext4 rw,relatime 0 0
/dev/sda1 /var/snap ext4 rw,relatime 0 0
/dev/sdb1 /var/lib/kubelet/pods/abc ext4 rw 0 0
tmpfs /tmp tmpfs rw 0 0
/dev/nvme0n1p1 /data xfs rw 0 0
rclone:bucket /mnt/cloud fuse.rclone rw 0 0
`);
    const selected = selectPartitions(mounts);
    expect(selected.map((m) => m.mountpoint)).toEqual(['/', '/data', '/mnt/cloud']);

    const df = parseDfRootOutput(`Filesystem     1024-blocks      Used Available Capacity Mounted on
/dev/simfs        20971520   4194304  16777216      20% /
`);
    expect(df.total).toBe(20971520n * 1024n);
    expect(df.used).toBe(4194304n * 1024n);
  });

  it('filters NICs with default exclusions + allowlist and computes checked speed deltas', () => {
    const procNetDev = `Inter-|   Receive                                                |  Transmit
 face |bytes    packets errs drop fifo frame compressed multicast|bytes    packets errs drop fifo colls carrier compressed
    lo: 1000 10 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
  eth0: 5000 50 0 0 0 0 0 0 3000 30 0 0 0 0 0 0
docker0: 9999 99 0 0 0 0 0 0 8888 88 0 0 0 0 0 0
tailscale0: 777 7 0 0 0 0 0 0 666 6 0 0 0 0 0 0
  ens3: 2000 20 0 0 0 0 0 0 1000 10 0 0 0 0 0 0
`;
    const counters = parseProcNetDev(procNetDev);
    expect(isNicIncluded('lo', {})).toBe(false);
    expect(isNicIncluded('docker0', {})).toBe(false);
    expect(isNicIncluded('docker0', { docker0: true })).toBe(true);
    expect(isNicIncluded('eth0', { docker0: true })).toBe(false);

    const defSum = sumNicCounters(counters, {});
    expect(defSum).toEqual({ inTransfer: 7000n, outTransfer: 4000n });

    const allowSum = sumNicCounters(counters, { docker0: true, eth0: true });
    expect(allowSum).toEqual({ inTransfer: 14999n, outTransfer: 11888n });

    const tracker = new NetworkSpeedTracker();
    const t0 = tracker.update({ inTransfer: 1000n, outTransfer: 2000n }, 10_000);
    expect(t0.inSpeed).toBe(0n);
    const t1 = tracker.update({ inTransfer: 4000n, outTransfer: 5000n }, 13_000);
    expect(t1.inSpeed).toBe(1000n);
    expect(t1.outSpeed).toBe(1000n);
    // Counter wrap returns 0 speed rather than underflowing
    const t2 = tracker.update({ inTransfer: 100n, outTransfer: 100n }, 16_000);
    expect(t2.inSpeed).toBe(0n);
    expect(t2.outSpeed).toBe(0n);
  });

  it('parses NVIDIA XML, AMD rocm-smi JSON, and Intel intel_gpu_top outputs in MiB', () => {
    const nvXml = `
<nvidia_smi_log>
  <gpu id="0">
    <product_name>NVIDIA RTX 4090</product_name>
    <fb_memory_usage>
      <total>24564 MiB</total>
      <used>1024 MiB</used>
    </fb_memory_usage>
    <utilization>
      <gpu_util>42 %</gpu_util>
    </utilization>
  </gpu>
</nvidia_smi_log>`;
    const nv = parseNvidiaSmiXml(nvXml);
    expect(nv.models).toEqual(['NVIDIA RTX 4090']);
    expect(nv.stats).toEqual([
      { utilization: 42, memory_used: 1024n, memory_total: 24564n },
    ]);

    const amdJson = JSON.stringify({
      card0: {
        'Card series': 'AMD Instinct MI250',
        'GPU use (%)': '67.5',
        'VRAM Total Used Memory (B)': 2 * 1024 * 1024 * 1024,
        'VRAM Total Memory (B)': 64 * 1024 * 1024 * 1024,
      },
    });
    const amd = parseRocmSmiJson(amdJson);
    expect(amd.models).toEqual(['AMD Instinct MI250']);
    expect(amd.stats).toEqual([
      { utilization: 67.5, memory_used: 2048n, memory_total: 65536n },
    ]);

    const intelOut = `
 Freq MHz      IRQ rc6   RCS   BCS   VCS  VECS   CCS
    300       12   90   99.0   1.0   2.0   0.0   0.0
    600       45   60   15.5   2.0  48.2   0.0   5.0
`;
    const intel = parseIntelGpuTopOutput(intelOut);
    expect(intel.models).toEqual(['Intel GPU']);
    expect(intel.stats[0].utilization).toBe(48.2);
  });

  it('filters and sorts temperatures asynchronously', async () => {
    const sorted = filterAndSortTemperatures([
      { name: 'z_sensor', temperature: 55.5 },
      { name: 'PMU tcal', temperature: 40 },
      { name: 'noname', temperature: 45 },
      { name: 'zero_temp', temperature: 0 },
      { name: 'a_sensor', temperature: 32.1 },
    ]);
    expect(sorted).toEqual([
      { name: 'a_sensor', temperature: 32.1 },
      { name: 'z_sensor', temperature: 55.5 },
    ]);

    const collector = new AsyncTemperatureCollector(async () => [
      { name: 'coretemp', temperature: 48.0 },
    ]);
    await collector.refreshNow();
    expect(collector.getSnapshotAndRefresh()).toEqual([
      { name: 'coretemp', temperature: 48.0 },
    ]);
  });

  it('enforces 3-attempt probe circuit breaker', async () => {
    const breaker = new ProbeCircuitBreaker(3);
    let calls = 0;
    const failing = async () => {
      calls += 1;
      throw new Error('sensor broken');
    };

    expect(await breaker.run(failing, -1)).toBe(-1);
    expect(await breaker.run(failing, -1)).toBe(-1);
    expect(await breaker.run(failing, -1)).toBe(-1);
    expect(breaker.isOpen).toBe(true);
    // 4th call must short-circuit without invoking probe
    expect(await breaker.run(failing, -1)).toBe(-1);
    expect(calls).toBe(3);
  });

  it('parses dual-stack IP responses and enforces GeoIP skip-unchanged + >2 failure fallback', () => {
    const cfTrace = 'fl=123\nh=blog.cloudflare.com\nip=203.0.113.42\nts=1700000000\n';
    expect(parseIpResponse(cfTrace, 4)).toBe('203.0.113.42');
    expect(parseIpResponse(cfTrace, 6)).toBeNull();
    expect(parseIpResponse('2001:db8::1\n', 6)).toBe('2001:db8::1');
    expect(parseIpResponse('::ffff:192.0.2.1', 6)).toBeNull();
    expect(parseIpResponse('fe80::1%eth0', 6)).toBeNull();

    const state = new GeoIPState();
    const d1 = state.evaluateProbe({ ipv4: '203.0.113.1', ipv6: '', use6: false }, 1000);
    expect(d1.shouldReport).toBe(true);
    state.recordSuccess(d1.payload!, 'US', 1000);

    // Unchanged IP skipped
    const d2 = state.evaluateProbe({ ipv4: '203.0.113.1', ipv6: '', use6: false }, 2000);
    expect(d2.shouldReport).toBe(false);

    // Dashboard restart forces re-report even with identical IP
    state.resetForDashboardRestart();
    const d3 = state.evaluateProbe({ ipv4: '203.0.113.1', ipv6: '', use6: false }, 3000);
    expect(d3.shouldReport).toBe(true);

    // >2 consecutive probe failures trigger fallback {ipv4:"", ipv6:"", use6:false}
    const failState = new GeoIPState();
    expect(failState.evaluateProbe(null, 1000).shouldReport).toBe(false);
    expect(failState.evaluateProbe(null, 2000).shouldReport).toBe(false);
    const fallback = failState.evaluateProbe(null, 3000);
    expect(fallback.shouldReport).toBe(true);
    expect(fallback.payload).toEqual({ ipv4: '', ipv6: '', use6: false });
  });
});
