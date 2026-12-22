import fs from 'node:fs';
import path from 'node:path';
import JSZip from 'jszip';

const VPS_DIR = path.resolve(process.env.PANEL_VPS_DIR || path.join(process.cwd(), 'vps-deploy'));

function collectFiles(rootDir: string, currentDir: string, out: string[]) {
  const entries = fs.readdirSync(currentDir, { withFileTypes: true });
  for (const entry of entries) {
    if (entry.name === '__pycache__' || entry.name === '.pytest_cache' || entry.name.endsWith('.pyc')) {
      continue;
    }
    const fullPath = path.join(currentDir, entry.name);
    if (entry.isDirectory()) {
      collectFiles(rootDir, fullPath, out);
    } else if (entry.isFile()) {
      out.push(fullPath);
    }
  }
}

export async function buildVpsBundleZip(): Promise<Buffer> {
  const zip = new JSZip();
  if (!fs.existsSync(VPS_DIR)) {
    throw new Error('vps-deploy directory not found');
  }

  const files: string[] = [];
  collectFiles(VPS_DIR, VPS_DIR, files);

  for (const absPath of files) {
    const resolved = path.resolve(absPath);
    if (!resolved.startsWith(VPS_DIR + path.sep)) {
      continue;
    }
    const relPath = path.relative(VPS_DIR, resolved).split(path.sep).join('/');
    const content = fs.readFileSync(resolved);
    zip.file(`xray-reality-panel/${relPath}`, content);
  }

  return zip.generateAsync({ type: 'nodebuffer', compression: 'DEFLATE', compressionOptions: { level: 6 } });
}

export function listVpsBundleFiles(): string[] {
  if (!fs.existsSync(VPS_DIR)) return [];
  const files: string[] = [];
  collectFiles(VPS_DIR, VPS_DIR, files);
  return files
    .map((absPath) => path.relative(VPS_DIR, absPath).split(path.sep).join('/'))
    .sort((a, b) => a.localeCompare(b));
}
