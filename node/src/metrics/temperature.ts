import fs from 'node:fs';
import path from 'node:path';
import type { SensorTemperature } from '../types.js';

const EXCLUDED_SENSOR_NAMES = new Set(['PMU tcal', 'noname']);

export function filterAndSortTemperatures(
  readings: SensorTemperature[]
): SensorTemperature[] {
  return readings
    .filter(
      (r) =>
        Number.isFinite(r.temperature) &&
        r.temperature > 0 &&
        r.name.length > 0 &&
        !EXCLUDED_SENSOR_NAMES.has(r.name)
    )
    .sort((a, b) => (a.name < b.name ? -1 : a.name > b.name ? 1 : 0));
}

async function readTrimmed(filePath: string): Promise<string | null> {
  try {
    return (await fs.promises.readFile(filePath, 'utf8')).trim();
  } catch {
    return null;
  }
}

export async function readLinuxTemperatures(): Promise<SensorTemperature[]> {
  if (process.platform !== 'linux') {
    return [];
  }

  const readings: SensorTemperature[] = [];
  const seenNames = new Set<string>();

  // 1. Read /sys/class/hwmon
  try {
    const hwmonDirs = await fs.promises.readdir('/sys/class/hwmon');
    for (const dir of hwmonDirs) {
      const base = path.join('/sys/class/hwmon', dir);
      const chipName = (await readTrimmed(path.join(base, 'name'))) ?? dir;
      let files: string[];
      try {
        files = await fs.promises.readdir(base);
      } catch {
        continue;
      }
      for (const file of files) {
        const m = file.match(/^temp(\d+)_input$/);
        if (!m) continue;
        const idx = m[1];
        const rawTemp = await readTrimmed(path.join(base, file));
        if (!rawTemp) continue;
        const milli = Number(rawTemp);
        if (!Number.isFinite(milli)) continue;
        const tempC = milli / 1000;
        const label = await readTrimmed(path.join(base, `temp${idx}_label`));
        const sensorName = label
          ? `${chipName}_${label.toLowerCase().replace(/\s+/g, '_')}`
          : `${chipName}_temp${idx}`;
        if (!seenNames.has(sensorName)) {
          seenNames.add(sensorName);
          readings.push({ name: sensorName, temperature: tempC });
        }
      }
    }
  } catch {
    // Ignore missing /sys/class/hwmon
  }

  // 2. Fallback/supplement with /sys/class/thermal if hwmon found nothing
  if (readings.length === 0) {
    try {
      const zones = await fs.promises.readdir('/sys/class/thermal');
      for (const zone of zones) {
        if (!zone.startsWith('thermal_zone')) continue;
        const base = path.join('/sys/class/thermal', zone);
        const rawTemp = await readTrimmed(path.join(base, 'temp'));
        if (!rawTemp) continue;
        const milli = Number(rawTemp);
        if (!Number.isFinite(milli)) continue;
        const zoneType = (await readTrimmed(path.join(base, 'type'))) ?? zone;
        const sensorName = seenNames.has(zoneType) ? `${zoneType}_${zone}` : zoneType;
        seenNames.add(sensorName);
        readings.push({ name: sensorName, temperature: milli / 1000 });
      }
    } catch {
      // Ignore missing /sys/class/thermal
    }
  }

  return filterAndSortTemperatures(readings);
}

export class AsyncTemperatureCollector {
  private cache: SensorTemperature[] = [];
  private inFlight: Promise<void> | null = null;
  private lastError: Error | null = null;

  constructor(
    private readonly reader: () => Promise<SensorTemperature[]> = readLinuxTemperatures
  ) {}

  /** Non-blocking: returns latest cached temperatures and triggers an async refresh if idle. */
  getSnapshotAndRefresh(): SensorTemperature[] {
    if (!this.inFlight) {
      this.inFlight = this.reader()
        .then((res) => {
          this.cache = filterAndSortTemperatures(res);
          this.lastError = null;
        })
        .catch((err: unknown) => {
          this.lastError = err instanceof Error ? err : new Error(String(err));
        })
        .finally(() => {
          this.inFlight = null;
        });
    }
    return this.cache;
  }

  async refreshNow(): Promise<SensorTemperature[]> {
    const res = await this.reader();
    this.cache = filterAndSortTemperatures(res);
    this.lastError = null;
    return this.cache;
  }

  getLastError(): Error | null {
    return this.lastError;
  }
}
