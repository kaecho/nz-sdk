import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __filename = fileURLToPath(import.meta.url);
const __dirname = path.dirname(__filename);

const nodeDir = path.resolve(__dirname, '..');
const srcProto = path.resolve(nodeDir, '..', 'proto', 'nezha.proto');
const destDir = path.resolve(nodeDir, 'proto');
const destProto = path.resolve(destDir, 'nezha.proto');

if (fs.existsSync(srcProto)) {
  fs.mkdirSync(destDir, { recursive: true });
  fs.copyFileSync(srcProto, destProto);
} else if (!fs.existsSync(destProto)) {
  console.error(`Error: nezha.proto not found at ${srcProto} or ${destProto}`);
  process.exit(1);
}
