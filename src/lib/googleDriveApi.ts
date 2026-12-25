import type { DriveLinkFormat } from '../types';

export const DRIVE_FOLDER_NAME = 'VPN Panel Subscriptions';

export interface DriveFileItem {
  id: string;
  name: string;
  mimeType: string;
  size?: string;
  modifiedTime?: string;
  webViewLink?: string;
  webContentLink?: string;
  shared?: boolean;
  parents?: string[];
}

export interface DriveStatusResponse {
  configured: boolean;
  folderName: string;
  hasSecret: boolean;
}

export const DRIVE_FORMAT_META: Record<
  DriveLinkFormat,
  { label: string; ext: string; mimeType: string; short: string }
> = {
  happ_base64: {
    label: 'Happ / v2rayNG (Base64)',
    ext: 'txt',
    mimeType: 'text/plain; charset=utf-8',
    short: 'Base64',
  },
  links_txt: {
    label: 'Список ссылок (TXT)',
    ext: 'txt',
    mimeType: 'text/plain; charset=utf-8',
    short: 'TXT',
  },
  clash_yaml: {
    label: 'Clash / Mihomo (YAML)',
    ext: 'yaml',
    mimeType: 'text/yaml; charset=utf-8',
    short: 'Clash',
  },
  singbox_json: {
    label: 'sing-box (JSON)',
    ext: 'json',
    mimeType: 'application/json; charset=utf-8',
    short: 'sing-box',
  },
  bundle_json: {
    label: 'Сводный экспорт панели (JSON)',
    ext: 'json',
    mimeType: 'application/json; charset=utf-8',
    short: 'JSON',
  },
};

export function encodeUtf8Base64(text: string): string {
  const bytes = new TextEncoder().encode(text);
  let binary = '';
  for (let i = 0; i < bytes.length; i++) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function sanitizeDriveFileName(raw: string, ext: string): string {
  const base = raw
    .normalize('NFKD')
    .replace(/[\u0300-\u036f]/g, '')
    .replace(/[^a-zA-Z0-9а-яА-ЯёЁ._-]+/g, '_')
    .replace(/^_+|_+$/g, '')
    .slice(0, 72);
  return `${base || 'subscription'}.${ext}`;
}

export function buildDriveDirectUrls(fileId: string) {
  const encodedId = encodeURIComponent(fileId);
  const directUrl = `https://drive.google.com/uc?export=download&id=${encodedId}`;
  const altDirectUrl = `https://drive.usercontent.google.com/download?id=${encodedId}&export=download&confirm=t`;
  const viewUrl = `https://drive.google.com/file/d/${encodedId}/view`;
  const happDeepLink = `happ://add/${encodeURIComponent(directUrl)}`;
  return { directUrl, altDirectUrl, viewUrl, happDeepLink };
}

export function formatSubscriptionPayloadForDrive(
  format: DriveLinkFormat,
  source: {
    happSubscriptionText?: string;
    allLinksText?: string;
    clashYaml?: string;
    singboxJson?: string;
    bundleJson?: string;
  }
): { content: string; ext: string; mimeType: string } {
  const meta = DRIVE_FORMAT_META[format];
  if (format === 'happ_base64') {
    const raw = (source.happSubscriptionText || '').trim();
    const looksBase64 = /^[A-Za-z0-9+/=\s]+$/.test(raw) && !raw.includes('://');
    const content = raw ? (looksBase64 ? raw : encodeUtf8Base64(raw)) : '';
    return { content, ext: meta.ext, mimeType: meta.mimeType };
  }
  if (format === 'links_txt') {
    return { content: (source.allLinksText || '').trim(), ext: meta.ext, mimeType: meta.mimeType };
  }
  if (format === 'clash_yaml') {
    return { content: (source.clashYaml || '').trim(), ext: meta.ext, mimeType: meta.mimeType };
  }
  if (format === 'singbox_json') {
    return { content: (source.singboxJson || '').trim(), ext: meta.ext, mimeType: meta.mimeType };
  }
  return { content: (source.bundleJson || '').trim(), ext: meta.ext, mimeType: meta.mimeType };
}

/**
 * Ready-to-deploy Google Apps Script Web App code.
 * Runs inside the owner's Google account — zero Firebase, zero domain allowlists.
 * Optional: set script property WEBHOOK_SECRET to match GOOGLE_DRIVE_WEBHOOK_SECRET.
 */
export const GOOGLE_DRIVE_APPS_SCRIPT_CODE = `// Google Apps Script Web App for VPN Panel Subscriptions
// Deploy -> New deployment -> Web app -> Execute as: Me -> Who has access: Anyone
// Optional: Project Settings -> Script Properties -> add WEBHOOK_SECRET

const DEFAULT_FOLDER = 'VPN Panel Subscriptions';

function jsonOut(obj) {
  return ContentService
    .createTextOutput(JSON.stringify(obj))
    .setMimeType(ContentService.MimeType.JSON);
}

function getOrCreateFolder(name) {
  const folderName = String(name || DEFAULT_FOLDER).trim() || DEFAULT_FOLDER;
  const it = DriveApp.getFoldersByName(folderName);
  if (it.hasNext()) return it.next();
  return DriveApp.createFolder(folderName);
}

function checkSecret(data) {
  const expected = PropertiesService.getScriptProperties().getProperty('WEBHOOK_SECRET') || '';
  if (!expected) return true;
  return String(data.secret || '') === expected;
}

function doPost(e) {
  try {
    const data = JSON.parse((e && e.postData && e.postData.contents) || '{}');
    if (!checkSecret(data)) {
      return jsonOut({ ok: false, error: 'Unauthorized' });
    }

    const action = String(data.action || '');
    const folder = getOrCreateFolder(data.folderName);

    if (action === 'list') {
      const files = [];
      const it = folder.getFiles();
      while (it.hasNext()) {
        const f = it.next();
        if (f.isTrashed()) continue;
        files.push({
          id: f.getId(),
          name: f.getName(),
          mimeType: f.getMimeType(),
          size: String(f.getSize()),
          modifiedTime: f.getLastUpdated().toISOString(),
          webViewLink: f.getUrl(),
          shared: f.getSharingAccess() === DriveApp.Access.ANYONE_WITH_LINK || f.getSharingAccess() === DriveApp.Access.ANYONE,
        });
      }
      files.sort((a, b) => String(b.modifiedTime).localeCompare(String(a.modifiedTime)));
      return jsonOut({
        ok: true,
        folderId: folder.getId(),
        folderUrl: folder.getUrl(),
        files,
      });
    }

    if (action === 'upload') {
      const fileName = String(data.fileName || 'subscription.txt').slice(0, 160);
      const mimeType = String(data.mimeType || 'text/plain').split(';')[0].trim() || 'text/plain';
      const content = String(data.content || '');
      const existingId = data.existingFileId ? String(data.existingFileId).trim() : '';
      let file = null;

      if (existingId) {
        try {
          const candidate = DriveApp.getFileById(existingId);
          if (!candidate.isTrashed()) {
            candidate.setContent(content);
            candidate.setName(fileName);
            file = candidate;
          }
        } catch (err) {
          file = null;
        }
      }

      if (!file) {
        const byName = folder.getFilesByName(fileName);
        if (byName.hasNext()) {
          file = byName.next();
          file.setContent(content);
        } else {
          file = folder.createFile(Utilities.newBlob(content, mimeType, fileName));
        }
      }

      if (data.makePublic !== false) {
        file.setSharing(DriveApp.Access.ANYONE_WITH_LINK, DriveApp.Permission.VIEW);
      }

      return jsonOut({
        ok: true,
        fileId: file.getId(),
        fileName: file.getName(),
        folderId: folder.getId(),
        isPublic: data.makePublic !== false,
      });
    }

    if (action === 'delete') {
      const fileId = String(data.fileId || '').trim();
      if (!fileId) return jsonOut({ ok: false, error: 'Missing fileId' });
      try {
        DriveApp.getFileById(fileId).setTrashed(true);
      } catch (err) {
        // Already deleted
      }
      return jsonOut({ ok: true });
    }

    return jsonOut({ ok: false, error: 'Unknown action' });
  } catch (err) {
    return jsonOut({ ok: false, error: String(err && err.message ? err.message : err) });
  }
}
`;
