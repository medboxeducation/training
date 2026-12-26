/**
 * MedBox.Edu — Cloudflare Worker مجاني 100% لإشعارات الموبايل في الخلفية (Android + iOS + Desktop)
 * بدون بطاقة بنكية — يعمل مع خطة Firebase Spark المجانية.
 */

const CORS_HEADERS = {
  'Access-Control-Allow-Origin': '*',
  'Access-Control-Allow-Methods': 'POST, OPTIONS',
  'Access-Control-Allow-Headers': 'Content-Type, Authorization, X-MedBox-Secret'
};

function base64UrlEncode(input) {
  const bytes = typeof input === 'string' ? new TextEncoder().encode(input) : new Uint8Array(input);
  let str = '';
  for (let i = 0; i < bytes.length; i++) str += String.fromCharCode(bytes[i]);
  return btoa(str).replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}

function pemToArrayBuffer(pem) {
  const b64 = pem.replace(/-----[^-]+-----/g, '').replace(/\s+/g, '');
  const bin = atob(b64);
  const buf = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) buf[i] = bin.charCodeAt(i);
  return buf.buffer;
}

async function getGoogleAccessToken(sa) {
  const now = Math.floor(Date.now() / 1000);
  const header = base64UrlEncode(JSON.stringify({ alg: 'RS256', typ: 'JWT' }));
  const claim = base64UrlEncode(JSON.stringify({
    iss: sa.client_email,
    scope: 'https://www.googleapis.com/auth/firebase.messaging https://www.googleapis.com/auth/datastore',
    aud: 'https://oauth2.googleapis.com/token',
    iat: now,
    exp: now + 3600
  }));
  const unsigned = `${header}.${claim}`;
  const key = await crypto.subtle.importKey(
    'pkcs8',
    pemToArrayBuffer(sa.private_key),
    { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' },
    false,
    ['sign']
  );
  const sig = await crypto.subtle.sign('RSASSA-PKCS1-v1_5', key, new TextEncoder().encode(unsigned));
  const jwt = `${unsigned}.${base64UrlEncode(sig)}`;

  const res = await fetch('https://oauth2.googleapis.com/token', {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded' },
    body: `grant_type=urn:ietf:params:oauth:grant-type:jwt-bearer&assertion=${jwt}`
  });
  const data = await res.json();
  if (!data.access_token) throw new Error('OAuth token error: ' + JSON.stringify(data));
  return data.access_token;
}

function parseFirestoreDoc(doc) {
  const f = doc.fields || {};
  const str = (k) => f[k]?.stringValue || '';
  const arr = (k) => (f[k]?.arrayValue?.values || []).map((v) => v.stringValue).filter(Boolean);
  const singleToken = str('token');
  const multiTokens = arr('tokens');
  const tokens = singleToken ? Array.from(new Set([...multiTokens, singleToken])) : multiTokens;
  return {
    uid: str('uid') || (doc.name || '').split('/').pop(),
    role: str('role'),
    traineeId: str('traineeId'),
    name: str('name'),
    tokens
  };
}

export default {
  async fetch(request, env) {
    if (request.method === 'OPTIONS') {
      return new Response(null, { status: 204, headers: CORS_HEADERS });
    }
    if (request.method !== 'POST') {
      return new Response('MedBox Free Push Worker OK', { status: 200, headers: CORS_HEADERS });
    }

    try {
      if (env.PUSH_SECRET) {
        const provided = request.headers.get('X-MedBox-Secret') || '';
        if (provided !== env.PUSH_SECRET) {
          return new Response(JSON.stringify({ error: 'Unauthorized' }), { status: 401, headers: CORS_HEADERS });
        }
      }

      const sa = JSON.parse(env.FIREBASE_SERVICE_ACCOUNT || '{}');
      if (!sa.project_id || !sa.private_key || !sa.client_email) {
        return new Response(JSON.stringify({ error: 'Missing FIREBASE_SERVICE_ACCOUNT' }), { status: 500, headers: CORS_HEADERS });
      }

      const body = await request.json();
      const title = String(body.title || 'إشعار جديد — MedBox.Edu');
      const msgBody = String(body.body || '');
      const notifId = String(body.notifId || Date.now());
      const type = String(body.type || '');
      const convId = String(body.convId || '');
      const actorUid = body.actorUid || null;
      const isDirectChatOrCall = type === 'message' || type === 'call';

      const accessToken = await getGoogleAccessToken(sa);

      const fsUrl = `https://firestore.googleapis.com/v1/projects/${sa.project_id}/databases/(default)/documents/fcmTokens?pageSize=300`;
      const fsRes = await fetch(fsUrl, { headers: { Authorization: `Bearer ${accessToken}` } });
      const fsData = await fsRes.json();
      const docs = (fsData.documents || []).map(parseFirestoreDoc);

      const targetTokens = new Set();
      for (const u of docs) {
        // لرسائل الدردشة المرسَلة من المرسل: لا نرسل للمرسل نفسه، فقط للمستقبل المستهدف
        if (actorUid && u.uid === actorUid && !(!isDirectChatOrCall && Array.isArray(body.targetUids) && body.targetUids.includes(u.uid))) {
          continue;
        }
        let match = false;
        if (type === 'regrequest') {
          match = u.role === 'admin';
        } else if (Array.isArray(body.targetUids) && body.targetUids.length) {
          match = body.targetUids.includes(u.uid);
        } else if (Array.isArray(body.targetTraineeIds) && body.targetTraineeIds.length) {
          match = u.role === 'admin' || (u.traineeId && body.targetTraineeIds.includes(u.traineeId));
        } else if (Array.isArray(body.targetTrainerNames) && body.targetTrainerNames.length) {
          match = u.role === 'admin' || (u.role === 'trainer' && u.name && body.targetTrainerNames.some((n) => n && (n.includes(u.name) || u.name.includes(n))));
        } else if (Array.isArray(body.targetRole) && body.targetRole.length) {
          match = body.targetRole.includes(u.role);
        } else {
          match = true;
        }
        if (match) u.tokens.forEach((t) => targetTokens.add(t));
      }

      const fcmUrl = `https://fcm.googleapis.com/v1/projects/${sa.project_id}/messages:send`;
      let sent = 0;
      let failed = 0;
      const errors = [];
      await Promise.all(Array.from(targetTokens).map(async (token) => {
        // إرسال notification + data معاً مع أولوية high لضمان الوصول على iOS Safari PWA و Android و Desktop
        const res = await fetch(fcmUrl, {
          method: 'POST',
          headers: {
            Authorization: `Bearer ${accessToken}`,
            'Content-Type': 'application/json'
          },
          body: JSON.stringify({
            message: {
              token,
              notification: {
                title,
                body: msgBody
              },
              data: {
                title,
                body: msgBody,
                notifId,
                type,
                convId,
                tag: type === 'call' ? ('medbox_call_' + (convId || notifId)) : ('medbox_' + notifId)
              },
              webpush: {
                headers: {
                  Urgency: 'high',
                  TTL: '86400'
                }
              }
            }
          })
        });
        if (res.ok) sent++;
        else {
          failed++;
          const errTxt = await res.text().catch(() => '');
          errors.push(errTxt.slice(0, 180));
        }
      }));

      return new Response(JSON.stringify({ ok: true, sent, failed, targets: targetTokens.size, errors: errors.slice(0, 3) }), {
        status: 200,
        headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
      });
    } catch (err) {
      return new Response(JSON.stringify({ ok: false, error: err?.message || String(err) }), {
        status: 500,
        headers: { ...CORS_HEADERS, 'Content-Type': 'application/json' }
      });
    }
  }
};