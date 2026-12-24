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

export class DriveApiError extends Error {
  status: number;
  constructor(message: string, status: number) {
    super(message);
    this.status = status;
  }
}

export interface DriveUploadResult {
  fileId: string;
  fileName: string;
  folderId: string | null;
  directUrl: string;
  altDirectUrl: string;
  viewUrl: string;
  happDeepLink: string;
  isPublic: boolean;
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

async function handleDriveResponse<T>(res: Response): Promise<T> {
  if (res.status === 204) {
    return undefined as T;
  }
  const text = await res.text();
  let json: any = null;
  try {
    json = text ? JSON.parse(text) : null;
  } catch {
    json = null;
  }
  if (!res.ok) {
    const detail =
      json?.error?.message ||
      (res.status === 401
        ? 'Сессия Google Drive истекла. Войдите снова.'
        : `Ошибка Google Drive API (${res.status})`);
    throw new DriveApiError(String(detail), res.status);
  }
  return json as T;
}

function escapeQueryValue(value: string): string {
  return value.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
}

export async function ensureDriveFolder(
  accessToken: string,
  folderName = DRIVE_FOLDER_NAME
): Promise<string> {
  const q = `mimeType = 'application/vnd.google-apps.folder' and name = '${escapeQueryValue(folderName)}' and trashed = false`;
  const url = `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&fields=files(id,name)&pageSize=5`;
  const listRes = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const data = await handleDriveResponse<{ files?: Array<{ id: string; name: string }> }>(listRes);
  if (data.files && data.files.length > 0) {
    return data.files[0].id;
  }

  const createRes = await fetch('https://www.googleapis.com/drive/v3/files?fields=id,name', {
    method: 'POST',
    headers: {
      Authorization: `Bearer ${accessToken}`,
      'Content-Type': 'application/json',
    },
    body: JSON.stringify({
      name: folderName,
      mimeType: 'application/vnd.google-apps.folder',
    }),
  });
  const created = await handleDriveResponse<{ id: string }>(createRes);
  return created.id;
}

export async function listDriveFolderFiles(
  accessToken: string,
  folderId: string
): Promise<DriveFileItem[]> {
  const q = `'${escapeQueryValue(folderId)}' in parents and trashed = false`;
  const fields = 'files(id,name,mimeType,size,modifiedTime,webViewLink,webContentLink,shared,parents)';
  const url = `https://www.googleapis.com/drive/v3/files?q=${encodeURIComponent(q)}&orderBy=modifiedTime%20desc&pageSize=100&fields=${encodeURIComponent(fields)}`;
  const res = await fetch(url, {
    headers: { Authorization: `Bearer ${accessToken}` },
  });
  const data = await handleDriveResponse<{ files?: DriveFileItem[] }>(res);
  return data.files || [];
}

function buildMultipartBody(
  metadata: Record<string, unknown>,
  content: string,
  contentType: string
): { body: string; boundary: string } {
  const boundary = `-------vpnpanel_${Math.random().toString(36).slice(2, 12)}`;
  const body =
    `--${boundary}\r\n` +
    'Content-Type: application/json; charset=UTF-8\r\n\r\n' +
    `${JSON.stringify(metadata)}\r\n` +
    `--${boundary}\r\n` +
    `Content-Type: ${contentType}\r\n\r\n` +
    `${content}\r\n` +
    `--${boundary}--`;
  return { body, boundary };
}

export async function setDriveFilePublicReader(
  accessToken: string,
  fileId: string
): Promise<void> {
  const res = await fetch(
    `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}/permissions`,
    {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${accessToken}`,
        'Content-Type': 'application/json',
      },
      body: JSON.stringify({
        role: 'reader',
        type: 'anyone',
      }),
    }
  );
  await handleDriveResponse(res);
}

export async function uploadOrUpdateDriveFile(
  accessToken: string,
  opts: {
    existingFileId?: string | null;
    folderId?: string | null;
    fileName: string;
    mimeType: string;
    content: string;
    makePublic?: boolean;
  }
): Promise<DriveUploadResult> {
  const folderId = opts.folderId || (await ensureDriveFolder(accessToken));
  const fields = 'id,name,webViewLink,webContentLink,shared,modifiedTime';

  const createNew = async () => {
    const metadata: Record<string, unknown> = {
      name: opts.fileName,
      mimeType: opts.mimeType,
      parents: [folderId],
    };
    const { body, boundary } = buildMultipartBody(metadata, opts.content, opts.mimeType);
    const res = await fetch(
      `https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart&fields=${encodeURIComponent(fields)}`,
      {
        method: 'POST',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body,
      }
    );
    return handleDriveResponse<{ id: string; name: string }>(res);
  };

  let uploaded: { id: string; name: string };
  if (opts.existingFileId) {
    const metadata: Record<string, unknown> = {
      name: opts.fileName,
      mimeType: opts.mimeType,
    };
    const { body, boundary } = buildMultipartBody(metadata, opts.content, opts.mimeType);
    const res = await fetch(
      `https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(opts.existingFileId)}?uploadType=multipart&fields=${encodeURIComponent(fields)}`,
      {
        method: 'PATCH',
        headers: {
          Authorization: `Bearer ${accessToken}`,
          'Content-Type': `multipart/related; boundary=${boundary}`,
        },
        body,
      }
    );
    if (res.status === 404) {
      // File was deleted manually on Google Drive — recreate cleanly
      uploaded = await createNew();
    } else {
      uploaded = await handleDriveResponse<{ id: string; name: string }>(res);
    }
  } else {
    uploaded = await createNew();
  }

  let isPublic = false;
  if (opts.makePublic !== false) {
    await setDriveFilePublicReader(accessToken, uploaded.id);
    isPublic = true;
  }

  const urls = buildDriveDirectUrls(uploaded.id);
  return {
    fileId: uploaded.id,
    fileName: uploaded.name || opts.fileName,
    folderId,
    isPublic,
    ...urls,
  };
}

export async function deleteDriveFile(accessToken: string, fileId: string): Promise<void> {
  const res = await fetch(
    `https://www.googleapis.com/drive/v3/files/${encodeURIComponent(fileId)}`,
    {
      method: 'DELETE',
      headers: { Authorization: `Bearer ${accessToken}` },
    }
  );
  if (res.status === 404) return;
  await handleDriveResponse(res);
}

export function formatSubscriptionPayloadForDrive(
  format: DriveLinkFormat,
  data: {
    happSubscriptionText?: string;
    allLinksText: string;
    clashYaml?: string;
    singboxJson?: string;
    bundleJson?: string;
  }
): { content: string; mimeType: string; ext: string } {
  const meta = DRIVE_FORMAT_META[format];
  if (format === 'clash_yaml') {
    return { content: data.clashYaml || '', mimeType: meta.mimeType, ext: meta.ext };
  }
  if (format === 'singbox_json') {
    return { content: data.singboxJson || '{}', mimeType: meta.mimeType, ext: meta.ext };
  }
  if (format === 'bundle_json') {
    return { content: data.bundleJson || '{}', mimeType: meta.mimeType, ext: meta.ext };
  }
  if (format === 'links_txt') {
    return { content: data.allLinksText || '', mimeType: meta.mimeType, ext: meta.ext };
  }
  // happ_base64: prefer raw text list base64-encoded for universal Happ / v2rayNG / Streisand compatibility
  const raw = (data.happSubscriptionText || data.allLinksText || '').trim();
  const base64 = raw ? encodeUtf8Base64(raw) : '';
  return { content: base64, mimeType: meta.mimeType, ext: meta.ext };
}
