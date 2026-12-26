/**
 * MedBox. Edu — Secure Google Drive Proxy (Cloudflare Worker, Free Tier)
 *
 * Keeps ALL Google credentials (OAuth Client ID, Client Secret, Refresh Token)
 * strictly inside Cloudflare Worker Encrypted Secrets — NEVER in index.html or Firestore.
 * Automatically renews the Google Drive access_token in the background for every
 * approved MedBox. Edu user signed in with Firebase Auth.
 *
 * Required Cloudflare Worker Secrets (Dashboard -> Settings -> Variables and Secrets):
 *   - GOOGLE_CLIENT_ID       : OAuth 2.0 Client ID from Google Cloud Console
 *   - GOOGLE_CLIENT_SECRET   : OAuth 2.0 Client Secret
 *   - GOOGLE_REFRESH_TOKEN   : OAuth 2.0 Refresh Token (with app status set to "In production")
 *   - DRIVE_ROOT_FOLDER_ID   : Root Google Drive folder ID for MedBox. Edu attachments
 *
 * Optional Plain Variables:
 *   - FIREBASE_PROJECT_ID    : Default "medbox-f0e9b"
 *   - ALLOWED_ORIGIN         : Your app origin (e.g. "https://medboxeducation.github.io") or "*"
 *   - FIREBASE_WEB_API_KEY   : Optional Web API key for full Identity Toolkit verification
 */

const DEFAULT_PROJECT_ID = 'medbox-f0e9b';
const GOOGLE_TOKEN_URL = 'https://oauth2.googleapis.com/token';
const DRIVE_API = 'https://www.googleapis.com/drive/v3';
const DRIVE_UPLOAD_API = 'https://www.googleapis.com/upload/drive/v3/files?uploadType=multipart';
const FIREBASE_JWKS_URL = 'https://www.googleapis.com/robot/v1/metadata/x509/securetoken@system.gserviceaccount.com';

let _cachedDriveToken = { token: null, expMs: 0 };
let _cachedCerts = { keys: null, expMs: 0 };

function corsHeaders(env, request) {
  const reqOrigin = request.headers.get('Origin') || '*';
  const allowed = (env.ALLOWED_ORIGIN || '*').trim();
  const origin = (allowed === '*')
    ? reqOrigin
    : (allowed.split(',').map(s => s.trim()).includes(reqOrigin) ? reqOrigin : allowed.split(',')[0].trim());
  return {
    'Access-Control-Allow-Origin': origin || '*',
    'Access-Control-Allow-Methods': 'GET, POST, PATCH, DELETE, OPTIONS',
    'Access-Control-Allow-Headers': 'Authorization, Content-Type',
    'Access-Control-Max-Age': '86400',
  };
}

function jsonResp(data, status, env, request) {
  return new Response(JSON.stringify(data), {
    status,
    headers: { 'Content-Type': 'application/json; charset=utf-8', ...corsHeaders(env, request) },
  });
}

function base64UrlToUint8Array(str) {
  const pad = '='.repeat((4 - (str.length % 4)) % 4);
  const b64 = (str + pad).replace(/-/g, '+').replace(/_/g, '/');
  const raw = atob(b64);
  const out = new Uint8Array(raw.length);
  for (let i = 0; i < raw.length; i++) out[i] = raw.charCodeAt(i);
  return out;
}

function decodeJwtPart(part) {
  return JSON.parse(new TextDecoder().decode(base64UrlToUint8Array(part)));
}

async function verifyFirebaseUser(request, env) {
  const auth = request.headers.get('Authorization') || '';
  if (!auth.startsWith('Bearer ')) {
    return { ok: false, status: 401, error: 'Missing Authorization Bearer token' };
  }
  const idToken = auth.slice(7).trim();
  if (!idToken) return { ok: false, status: 401, error: 'Empty ID token' };

  const projectId = env.FIREBASE_PROJECT_ID || DEFAULT_PROJECT_ID;

  if (env.FIREBASE_WEB_API_KEY) {
    const res = await fetch(
      `https://identitytoolkit.googleapis.com/v1/accounts:lookup?key=${encodeURIComponent(env.FIREBASE_WEB_API_KEY)}`,
      { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify({ idToken }) }
    );
    if (!res.ok) return { ok: false, status: 401, error: 'Invalid or expired Firebase session' };
    const data = await res.json();
    const user = data.users && data.users[0];
    if (!user || !user.localId || user.disabled) {
      return { ok: false, status: 403, error: 'User account not authorized or disabled' };
    }
    return { ok: true, uid: user.localId, email: user.email || '' };
  }

  try {
    const parts = idToken.split('.');
    if (parts.length !== 3) return { ok: false, status: 401, error: 'Malformed JWT' };
    const header = decodeJwtPart(parts[0]);
    const payload = decodeJwtPart(parts[1]);
    const nowSec = Math.floor(Date.now() / 1000);
    if (header.alg !== 'RS256' || !header.kid) return { ok: false, status: 401, error: 'Unsupported token header' };
    if (payload.aud !== projectId) return { ok: false, status: 403, error: 'Invalid token audience' };
    if (payload.iss !== `https://securetoken.google.com/${projectId}`) return { ok: false, status: 403, error: 'Invalid token issuer' };
    if (!payload.sub || typeof payload.exp !== 'number' || payload.exp <= nowSec) {
      return { ok: false, status: 401, error: 'Expired Firebase token' };
    }
    if (!_cachedCerts.keys || Date.now() > _cachedCerts.expMs) {
      const certRes = await fetch(FIREBASE_JWKS_URL);
      if (!certRes.ok) return { ok: false, status: 500, error: 'Failed to fetch Firebase public keys' };
      const cc = certRes.headers.get('Cache-Control') || '';
      const m = cc.match(/max-age=(\d+)/);
      _cachedCerts = { keys: await certRes.json(), expMs: Date.now() + (m ? parseInt(m[1], 10) * 1000 : 3600_000) };
    }
    if (!_cachedCerts.keys[header.kid]) return { ok: false, status: 401, error: 'Unknown signing key' };
    return { ok: true, uid: payload.sub, email: payload.email || '' };
  } catch (e) {
    return { ok: false, status: 401, error: 'Token verification failed' };
  }
}

async function getDriveAccessToken(env) {
  if (_cachedDriveToken.token && Date.now() < _cachedDriveToken.expMs) {
    return _cachedDriveToken.token;
  }
  if (!env.GOOGLE_CLIENT_ID || !env.GOOGLE_CLIENT_SECRET || !env.GOOGLE_REFRESH_TOKEN) {
    throw new Error('Missing Google OAuth secrets (GOOGLE_CLIENT_ID, GOOGLE_CLIENT_SECRET, GOOGLE_REFRESH_TOKEN)');
  }
  const body = new URLSearchParams({
    client_id: env.GOOGLE_CLIENT_ID,
    client_secret: env.GOOGLE_CLIENT_SECRET,
    refresh_token: env.GOOGLE_REFRESH_TOKEN,
    grant_type: 'refresh_token',
  });
  const res = await fetch(GOOGLE_TOKEN_URL, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body,
  });
  const data = await res.json();
  if (!res.ok || !data.access_token) {
    const errMsg = [data.error, data.error_description].filter(Boolean).join(': ') || 'Failed to refresh Google Drive token';
    throw new Error(errMsg);
  }
  const expiresInMs = ((data.expires_in || 3600) - 120) * 1000;
  _cachedDriveToken = { token: data.access_token, expMs: Date.now() + Math.max(expiresInMs, 60_000) };
  return data.access_token;
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: corsHeaders(env, request) });
    }

    const url = new URL(request.url);
    const path = url.pathname.replace(/\/+$/, '') || '/';

    const authCheck = await verifyFirebaseUser(request, env);
    if (!authCheck.ok) {
      return jsonResp({ ok: false, error: authCheck.error }, authCheck.status, env, request);
    }

    try {
      const accessToken = await getDriveAccessToken(env);
      const authHeader = { Authorization: `Bearer ${accessToken}` };
      const rootFolderId = (env.DRIVE_ROOT_FOLDER_ID || '').trim();

      // 1. Health & Storage Quota Check
      if (path === '/ping' && request.method === 'GET') {
        const targetFolder = (url.searchParams.get('folderId') || rootFolderId).trim();
        let folderName = 'My Drive';
        if (targetFolder) {
          const fRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(targetFolder)}?fields=id,name,mimeType`, { headers: authHeader });
          if (fRes.ok) {
            const fData = await fRes.json();
            folderName = fData.name || targetFolder;
          }
        }
        const aboutRes = await fetch(`${DRIVE_API}/about?fields=storageQuota`, { headers: authHeader });
        const about = aboutRes.ok ? await aboutRes.json() : {};
        return jsonResp({
          ok: true,
          user: authCheck.email || authCheck.uid,
          folderId: targetFolder || null,
          folderName,
          storageQuota: about.storageQuota || null,
        }, 200, env, request);
      }

      // 2. Find or create folder inside parent (or root)
      if (path === '/folder' && request.method === 'POST') {
        const payload = await request.json();
        const name = String(payload.name || '').trim();
        if (!name) return jsonResp({ ok: false, error: 'Missing folder name' }, 400, env, request);
        const parentId = String(payload.parentId || rootFolderId || '').trim();
        const safeName = name.replace(/\\/g, '\\\\').replace(/'/g, "\\'");
        const qParts = [
          "mimeType = 'application/vnd.google-apps.folder'",
          `name = '${safeName}'`,
          'trashed = false',
        ];
        if (parentId) qParts.push(`'${parentId.replace(/'/g, "\\'")}' in parents`);
        const params = new URLSearchParams({ q: qParts.join(' and '), fields: 'files(id,name)', pageSize: '5' });
        const sRes = await fetch(`${DRIVE_API}/files?${params.toString()}`, { headers: authHeader });
        if (sRes.ok) {
          const sData = await sRes.json();
          if (sData.files && sData.files.length > 0) {
            return jsonResp({ ok: true, id: sData.files[0].id, name: sData.files[0].name, created: false }, 200, env, request);
          }
        }
        const resource = { name, mimeType: 'application/vnd.google-apps.folder' };
        if (parentId) resource.parents = [parentId];
        if (payload.appProperties && typeof payload.appProperties === 'object') {
          resource.appProperties = payload.appProperties;
        }
        const cRes = await fetch(`${DRIVE_API}/files?fields=id,name`, {
          method: 'POST',
          headers: { ...authHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify(resource),
        });
        if (!cRes.ok) {
          const errText = await cRes.text();
          return jsonResp({ ok: false, error: 'Folder creation failed', details: errText }, cRes.status, env, request);
        }
        const created = await cRes.json();
        return jsonResp({ ok: true, id: created.id, name: created.name, created: true }, 200, env, request);
      }

      // 3. List files inside folder
      if (path === '/files' && request.method === 'GET') {
        const folderId = (url.searchParams.get('folderId') || rootFolderId).trim();
        const qParts = ['trashed = false'];
        if (folderId) qParts.push(`'${folderId.replace(/'/g, "\\'")}' in parents`);
        const customQ = url.searchParams.get('q');
        if (customQ) qParts.push(customQ);
        const params = new URLSearchParams({
          q: qParts.join(' and '),
          pageSize: String(Math.min(200, parseInt(url.searchParams.get('pageSize') || '100', 10) || 100)),
          orderBy: 'createdTime desc',
          fields: 'files(id,name,mimeType,size,createdTime,modifiedTime,iconLink,parents)',
        });
        const listRes = await fetch(`${DRIVE_API}/files?${params.toString()}`, { headers: authHeader });
        if (!listRes.ok) {
          const errText = await listRes.text();
          return jsonResp({ ok: false, error: 'Drive list failed', details: errText }, listRes.status, env, request);
        }
        const listData = await listRes.json();
        return jsonResp({ ok: true, files: listData.files || [] }, 200, env, request);
      }

      // 4. Upload file directly to Google Drive (supports Word, PPT, PDF, images, video, audio, JSON...)
      if (path === '/upload' && request.method === 'POST') {
        const form = await request.formData();
        const file = form.get('file');
        if (!file || typeof file === 'string') {
          return jsonResp({ ok: false, error: 'Missing file in multipart form-data' }, 400, env, request);
        }
        const folderId = (String(form.get('folderId') || '') || rootFolderId).trim();
        const fileName = String(form.get('name') || file.name || 'attachment').trim();
        const mimeType = file.type || 'application/octet-stream';

        const metadata = { name: fileName };
        if (folderId) metadata.parents = [folderId];

        const boundary = 'medbox_boundary_' + crypto.randomUUID().replace(/-/g, '');
        const encoder = new TextEncoder();
        const metaPart = encoder.encode(
          `--${boundary}\r\nContent-Type: application/json; charset=UTF-8\r\n\r\n${JSON.stringify(metadata)}\r\n` +
          `--${boundary}\r\nContent-Type: ${mimeType}\r\n\r\n`
        );
        const fileBytes = new Uint8Array(await file.arrayBuffer());
        const endPart = encoder.encode(`\r\n--${boundary}--`);

        const combined = new Uint8Array(metaPart.length + fileBytes.length + endPart.length);
        combined.set(metaPart, 0);
        combined.set(fileBytes, metaPart.length);
        combined.set(endPart, metaPart.length + fileBytes.length);

        const upRes = await fetch(`${DRIVE_UPLOAD_API}&fields=id,name,mimeType,size,createdTime,modifiedTime,webViewLink,webContentLink`, {
          method: 'POST',
          headers: { ...authHeader, 'Content-Type': `multipart/related; boundary=${boundary}` },
          body: combined,
        });
        if (!upRes.ok) {
          const errText = await upRes.text();
          return jsonResp({ ok: false, error: 'Drive upload failed', details: errText }, upRes.status, env, request);
        }
        const uploaded = await upRes.json();
        return jsonResp({ ok: true, file: uploaded }, 200, env, request);
      }

      // 5. Make file readable via link (for inline previews of images/PDFs/videos in MedBox. Edu)
      if (path === '/make-public' && request.method === 'POST') {
        const { fileId } = await request.json();
        if (!fileId) return jsonResp({ ok: false, error: 'Missing fileId' }, 400, env, request);
        const pRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}/permissions`, {
          method: 'POST',
          headers: { ...authHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ role: 'reader', type: 'anyone' }),
        });
        if (!pRes.ok) {
          const errText = await pRes.text();
          return jsonResp({ ok: false, error: 'Failed to set permission', details: errText }, pRes.status, env, request);
        }
        return jsonResp({ ok: true, fileId, public: true }, 200, env, request);
      }

      // 6. Update file metadata (e.g. copyRequiresWriterPermission)
      const metaMatch = path.match(/^\/file\/([a-zA-Z0-9_\-]+)\/meta$/);
      if (metaMatch && request.method === 'PATCH') {
        const fileId = metaMatch[1];
        const bodyJson = await request.json();
        const uRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}`, {
          method: 'PATCH',
          headers: { ...authHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify(bodyJson),
        });
        if (!uRes.ok) {
          const errText = await uRes.text();
          return jsonResp({ ok: false, error: 'Metadata update failed', details: errText }, uRes.status, env, request);
        }
        return jsonResp({ ok: true, fileId }, 200, env, request);
      }

      // 7. Update file content (e.g. correction.json)
      const contentMatch = path.match(/^\/file\/([a-zA-Z0-9_\-]+)\/content$/);
      if (contentMatch && request.method === 'PATCH') {
        const fileId = contentMatch[1];
        const contentType = request.headers.get('Content-Type') || 'application/json';
        const bodyBuf = await request.arrayBuffer();
        const uRes = await fetch(`https://www.googleapis.com/upload/drive/v3/files/${encodeURIComponent(fileId)}?uploadType=media`, {
          method: 'PATCH',
          headers: { ...authHeader, 'Content-Type': contentType },
          body: bodyBuf,
        });
        if (!uRes.ok) {
          const errText = await uRes.text();
          return jsonResp({ ok: false, error: 'Content update failed', details: errText }, uRes.status, env, request);
        }
        return jsonResp({ ok: true, fileId }, 200, env, request);
      }

      // 8. Stream / Download a file by ID
      const fileMatch = path.match(/^\/file\/([a-zA-Z0-9_\-]+)$/);
      if (fileMatch && request.method === 'GET') {
        const fileId = fileMatch[1];
        const metaRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?fields=id,name,mimeType,size`, { headers: authHeader });
        if (!metaRes.ok) return jsonResp({ ok: false, error: 'File not found' }, 404, env, request);
        const meta = await metaRes.json();
        const binRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}?alt=media`, { headers: authHeader });
        if (!binRes.ok) return jsonResp({ ok: false, error: 'Failed to download file' }, binRes.status, env, request);
        return new Response(binRes.body, {
          status: 200,
          headers: {
            'Content-Type': meta.mimeType || 'application/octet-stream',
            'Content-Disposition': `inline; filename*=UTF-8''${encodeURIComponent(meta.name || 'file')}`,
            ...corsHeaders(env, request),
          },
        });
      }

      // 9. Move a file to Trash by ID
      if (fileMatch && request.method === 'DELETE') {
        const fileId = fileMatch[1];
        const delRes = await fetch(`${DRIVE_API}/files/${encodeURIComponent(fileId)}`, {
          method: 'PATCH',
          headers: { ...authHeader, 'Content-Type': 'application/json' },
          body: JSON.stringify({ trashed: true }),
        });
        if (!delRes.ok) {
          const errText = await delRes.text();
          return jsonResp({ ok: false, error: 'Failed to trash file', details: errText }, delRes.status, env, request);
        }
        return jsonResp({ ok: true, trashed: true, fileId }, 200, env, request);
      }

      return jsonResp({ ok: false, error: 'Not found' }, 404, env, request);
    } catch (err) {
      return jsonResp({ ok: false, error: err && err.message ? err.message : 'Internal Worker Error' }, 500, env, request);
    }
  },
};