const json = (data, status = 200, headers = {}) => new Response(JSON.stringify(data), { status, headers: { 'content-type': 'application/json; charset=utf-8', 'cache-control': 'no-store', ...headers } });
const cookie = (value, maxAge) => `archive_session=${value}; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=${maxAge}`;
const clearCookie = 'archive_session=; Path=/; HttpOnly; Secure; SameSite=Strict; Max-Age=0';
const encoder = new TextEncoder();
async function sha256(value) { const digest = await crypto.subtle.digest('SHA-256', encoder.encode(value)); return [...new Uint8Array(digest)].map(x => x.toString(16).padStart(2, '0')).join(''); }
async function ensureViewEventsSchema(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS view_events (id INTEGER PRIMARY KEY AUTOINCREMENT, work_id TEXT, viewed_at INTEGER NOT NULL)').run();
  const info = await env.DB.prepare('PRAGMA table_info(view_events)').all();
  const existing = new Set((info.results || []).map(column => column.name));
  for (const [column, type] of [['visitor_hash','TEXT'],['user_agent','TEXT'],['referrer','TEXT'],['country','TEXT'],['visitor_type','TEXT'],['device_type','TEXT']]) {
    if (!existing.has(column)) await env.DB.prepare('ALTER TABLE view_events ADD COLUMN ' + column + ' ' + type).run();
  }
  await env.DB.prepare('CREATE INDEX IF NOT EXISTS idx_view_events_viewed_at ON view_events(viewed_at)').run();
}
async function getAdminCredential(env) {
  await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_credentials (id INTEGER PRIMARY KEY CHECK (id = 1), username TEXT NOT NULL, salt TEXT NOT NULL, password_hash TEXT NOT NULL, updated_at INTEGER NOT NULL)').run();
  return await env.DB.prepare('SELECT username, salt, password_hash FROM admin_credentials WHERE id = 1').first();
}
async function derivePasswordHash(password, saltHex) {
  const salt = Uint8Array.from((saltHex.match(/.{2}/g) || []).map(x => parseInt(x, 16)));
  const key = await crypto.subtle.importKey('raw', encoder.encode(password), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 210000, hash: 'SHA-256' }, key, 256);
  return [...new Uint8Array(bits)].map(x => x.toString(16).padStart(2, '0')).join('');
}
async function verifyAdminCredentials(env, username, password) {
  const stored = await getAdminCredential(env);
  if (stored) return safeEqual(username || '', stored.username) && safeEqual(await derivePasswordHash(password || '', stored.salt), stored.password_hash);
  return !!env.ADMIN_USERNAME && !!env.ADMIN_PASSWORD && safeEqual(username || '', env.ADMIN_USERNAME) && safeEqual(password || '', env.ADMIN_PASSWORD);
}
function safeEqual(a, b) { if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false; let out = 0; for (let i = 0; i < a.length; i++) out |= a.charCodeAt(i) ^ b.charCodeAt(i); return out === 0; }
function getCookie(request, name) { return (request.headers.get('Cookie') || '').split(';').map(v => v.trim()).find(v => v.startsWith(name + '='))?.slice(name.length + 1) || ''; }
async function isAdmin(request, env) { const raw = getCookie(request, 'archive_session'); if (!raw) return false; const hash = await sha256(raw); const row = await env.DB.prepare('SELECT expires_at FROM sessions WHERE token_hash = ?').bind(hash).first(); if (!row || row.expires_at < Date.now()) { if (row) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(hash).run(); return false; } return true; }
function originAllowed(request) { const origin = request.headers.get('Origin'); return !origin || origin === new URL(request.url).origin; }
async function requireAdmin(request, env) { if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403); if (!(await isAdmin(request, env))) return json({ error: '請先登入管理員帳號' }, 401); return null; }
function imageUrl(value) {
  const raw = String(value || '').trim();
  if (!raw || raw.length > 2048) return null;
  try {
    const u = new URL(raw);
    if (u.protocol !== 'https:' || !u.hostname.includes('.') || u.username || u.password) return null;
    return u.href;
  } catch { return null; }
}
function cleanTextHtml(value) {
  let html = String(value || '').slice(0, 24000);
  html = html.replace(/<!--[\s\S]*?-->/g, '').replace(/<(script|style|iframe|object|svg|math)[^>]*>[\s\S]*?<\/\1\s*>/gi, '');
  const allowed = new Set(['p','div','br','strong','b','em','i','u','s','span','font','img','ul','ol','li','blockquote','h1','h2','h3']);
  html = html.replace(/<\/?([a-z0-9-]+)\b([^>]*)>/gi, (tag, rawName, rawAttrs) => {
    const name = rawName.toLowerCase();
    if (!allowed.has(name)) return '';
    const closing = /^<\//.test(tag);
    if (closing) return name === 'br' || name === 'img' ? '' : '</' + name + '>';
    if (name === 'br') return '<br>';
    if (name === 'img') {
      const srcMatch = rawAttrs.match(/\bsrc\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
      const srcRaw = srcMatch && (srcMatch[1] || srcMatch[2] || srcMatch[3]);
      const src = imageUrl(String(srcRaw || '').replace(/&amp;/gi, '&'));
      if (!src) return '';
      const altMatch = rawAttrs.match(/\balt\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
      const alt = String(altMatch && (altMatch[1] || altMatch[2] || altMatch[3]) || '').replace(/[&<>"']/g, '');
      return '<img src="' + src.replace(/&/g, '&amp;').replace(/"/g, '&quot;') + '" alt="' + alt.slice(0,100) + '">';
    }
    const styles = [];
    const classMatch = rawAttrs.match(/\bclass\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const allowedClasses = new Set(['text-workspace-outline-text','text-workspace-outline-reset']);
    const safeClasses = classMatch ? (classMatch[1] || classMatch[2] || '').split(/\s+/).filter(value => allowedClasses.has(value)) : [];
    const styleMatch = rawAttrs.match(/\bstyle\s*=\s*(?:"([^"]*)"|'([^']*)')/i);
    const style = styleMatch ? (styleMatch[1] || styleMatch[2] || '') : '';
    const align = style.match(/text-align\s*:\s*(left|center|right)\b/i);
    if (align) styles.push('text-align:' + align[1].toLowerCase());
    const color = style.match(/(?:^|;)\s*color\s*:\s*(#[0-9a-f]{3,8}|rgb\(\s*\d{1,3}\s*,\s*\d{1,3}\s*,\s*\d{1,3}\s*\))\s*(?:;|$)/i);
    if (color) styles.push('color:' + color[1]);
    const family = style.match(/(?:^|;)\s*font-family\s*:\s*([^;]+)/i);
    if (family && /^[a-z0-9 ,'"-]{1,120}$/i.test(family[1].trim())) styles.push('font-family:' + family[1].trim());
    const fontSize = style.match(/(?:^|;)\s*font-size\s*:\s*(\d{1,2}(?:\.\d+)?px)\s*(?:;|$)/i);
    if (fontSize && Number.parseFloat(fontSize[1]) >= 8 && Number.parseFloat(fontSize[1]) <= 72) styles.push('font-size:' + fontSize[1]);
    const weight = style.match(/(?:^|;)\s*font-weight\s*:\s*(normal|bold|[4-9]00)\s*(?:;|$)/i);
    if (weight) styles.push('font-weight:' + weight[1].toLowerCase());
    const fontStyle = style.match(/(?:^|;)\s*font-style\s*:\s*(italic|oblique|normal)\s*(?:;|$)/i);
    if (fontStyle) styles.push('font-style:' + fontStyle[1].toLowerCase());
    const textFill = style.match(/(?:^|;)\s*-webkit-text-fill-color\s*:\s*(transparent|currentColor|#[0-9a-f]{3,8})\s*(?:;|$)/i);
    if (textFill) styles.push('-webkit-text-fill-color:' + textFill[1].toLowerCase());
    const textStroke = style.match(/(?:^|;)\s*-webkit-text-stroke\s*:\s*(0|\d{1,2}(?:\.\d+)?px)(?:\s+(currentColor|#[0-9a-f]{3,8}))?\s*(?:;|$)/i);
    if (textStroke && (textStroke[1] === '0' || Number.parseFloat(textStroke[1]) <= 4)) styles.push('-webkit-text-stroke:' + textStroke[1] + (textStroke[2] ? ' ' + textStroke[2] : ''));
    const textShadow = style.match(/(?:^|;)\s*text-shadow\s*:\s*none\s*(?:;|$)/i);
    if (textShadow) styles.push('text-shadow:none');
    const sizeMatch = rawAttrs.match(/\bsize\s*=\s*["']?([1-7])\b/i);
    const colorMatch = rawAttrs.match(/\bcolor\s*=\s*["']?(#[0-9a-f]{3,8})["']?/i);
    const faceMatch = rawAttrs.match(/\bface\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s>]+))/i);
    const face = faceMatch && (faceMatch[1] || faceMatch[2] || faceMatch[3] || '');
    let attrs = safeClasses.length ? ' class="' + safeClasses.join(' ') + '"' : '';
    if (styles.length) attrs += ' style="' + styles.join(';') + '"';
    if (name === 'font') {
      if (sizeMatch) attrs += ' size="' + sizeMatch[1] + '"';
      if (colorMatch) attrs += ' color="' + colorMatch[1] + '"';
      if (face && /^[a-z0-9 ,'"-]{1,120}$/i.test(face)) attrs += ' face="' + face.replace(/"/g, '&quot;') + '"';
    }
    return '<' + name + attrs + '>';
  });
  return html.slice(0, 16000);
}
function publicImageUrl(stored) {
  const value = String(stored || '');
  if (/^https:\/\//i.test(value)) return value;
  // Compatibility for older records that were stored in the previous private R2 bucket.
  return `/api/image/${encodeURIComponent(value)}`;
}
function imageVersion(value) {
  let hash = 2166136261;
  for (let i = 0; i < value.length; i++) hash = Math.imul(hash ^ value.charCodeAt(i), 16777619);
  return (hash >>> 0).toString(36);
}
const SETTINGS_BASE = Symbol('settingsBase');
async function settings(env) {
  let row = await env.DB.prepare('SELECT value FROM settings WHERE id = 1').first();
  if (!row) {
    const initial = { categories: ['All', 'Illustration', 'Photography', 'Daily'], profile: { name: 'My Creative World', bio: 'A little place for everything I create.\n收藏靈感，也收藏每一個創作瞬間。', avatar: '' }, theme: { bg: '#fffaf7', tag: '#e8f2eb', tagText: '#668675', active: '#e9a9bd', activeText: '#ffffff', accent: '#e9a9bd', overrides: {} } };
    await env.DB.prepare('INSERT OR IGNORE INTO settings (id, value) VALUES (1, ?)').bind(JSON.stringify(initial)).run();
    row = await env.DB.prepare('SELECT value FROM settings WHERE id = 1').first();
  }
  const value = JSON.parse(row.value);
  Object.defineProperty(value, SETTINGS_BASE, { value: row.value, enumerable: false });
  return value;
}
async function saveSettings(env, next, baseObject = next) {
  const baseValue = baseObject && baseObject[SETTINGS_BASE];
  const base = baseValue ? JSON.parse(baseValue) : {};
  const changed = new Set([...Object.keys(base), ...Object.keys(next)].filter(key => JSON.stringify(base[key]) !== JSON.stringify(next[key])));
  for (let attempt = 0; attempt < 8; attempt++) {
    const row = await env.DB.prepare('SELECT value FROM settings WHERE id = 1').first();
    if (!row) throw new Error('網站設定尚未初始化，請重新整理後再試。');
    const current = JSON.parse(row.value);
    const merged = { ...current };
    for (const key of changed) {
      if (Object.prototype.hasOwnProperty.call(next, key)) merged[key] = next[key];
      else delete merged[key];
    }
    const result = await env.DB.prepare('UPDATE settings SET value = ? WHERE id = 1 AND value = ?').bind(JSON.stringify(merged), row.value).run();
    if (Number(result.meta?.changes || 0) > 0) return merged;
  }
  throw new Error('網站資料正在同步，請稍後再儲存一次。');
}
const cleanImageColor = value => { let v={}; try { v=typeof value==='string'?JSON.parse(value):(value||{}); } catch {} const clamp=(n,min,max,d)=>Math.max(min,Math.min(max,Number.isFinite(Number(n))?Number(n):d)); return {brightness:clamp(v.brightness,50,150,100),exposure:clamp(v.exposure,-2,2,0),contrast:clamp(v.contrast,50,160,100),saturation:clamp(v.saturation,0,180,100),temperature:clamp(v.temperature,-50,50,0),hue:clamp(v.hue,-180,180,0)}; };


async function uploadImageToGetPronto(sourceUrl, env) {
  const apiKey = String(env.GETPRONTO_API_KEY || '').trim();
  if (!apiKey) throw new Error('測試環境尚未設定 Get Pronto API Key。');
  const source = imageUrl(sourceUrl);
  if (!source) throw new Error('圖片網址無效。');
  const sourceUrlObject = new URL(source);
  const host = sourceUrlObject.hostname.toLowerCase();
  if (host === 'localhost' || host.endsWith('.local') || host.endsWith('.internal') || host.endsWith('.pages.dev') || /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || host === '::1') {
    throw new Error('圖片來源網址不允許使用這個主機。');
  }
  const sourceResponse = await fetch(source, { redirect: 'manual', headers: { accept: 'image/*' } });
  if (sourceResponse.status >= 300 && sourceResponse.status < 400) throw new Error('圖片來源重新導向，請使用直接圖片網址。');
  if (!sourceResponse.ok) throw new Error('無法讀取原始圖片，請確認圖片網址可公開瀏覽。');
  const mimeType = (sourceResponse.headers.get('content-type') || '').split(';')[0].trim().toLowerCase();
  if (!/^image\/(jpeg|png|webp|gif|avif|svg\+xml)$/.test(mimeType)) throw new Error('來源網址不是支援的圖片格式。');
  const declaredSize = Number(sourceResponse.headers.get('content-length') || 0);
  if (declaredSize > 10 * 1024 * 1024) throw new Error('Get Pronto 免費方案單張圖片上限為 10 MB，請先縮小圖片。');
  const bytes = await sourceResponse.arrayBuffer();
  if (!bytes.byteLength || bytes.byteLength > 10 * 1024 * 1024) throw new Error('圖片大小不可為空，且不能超過 10 MB。');
  const pathName = sourceUrlObject.pathname.split('/').filter(Boolean).pop() || 'gallery-image';
  const filename = decodeURIComponent(pathName).replace(/[^a-zA-Z0-9._-]/g, '_').slice(-120) || 'gallery-image';
  const authHeaders = { authorization: 'ApiKey ' + apiKey, 'content-type': 'application/json' };
  const presignResponse = await fetch('https://api.getpronto.io/v1/upload/presign', {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({ filename, mimetype: mimeType, size: bytes.byteLength })
  });
  const presignData = await presignResponse.json().catch(() => ({}));
  if (!presignResponse.ok || !presignData.uploadUrl || !presignData.pendingUploadId) {
    throw new Error(presignData.error || presignData.message || 'Get Pronto 無法建立上傳連結。');
  }
  const putResponse = await fetch(presignData.uploadUrl, { method: 'PUT', headers: { 'content-type': mimeType }, body: bytes });
  if (!putResponse.ok) throw new Error('圖片傳送到 Get Pronto 失敗。');
  const confirmResponse = await fetch('https://api.getpronto.io/v1/upload/confirm', {
    method: 'POST', headers: authHeaders,
    body: JSON.stringify({ pendingUploadId: presignData.pendingUploadId })
  });
  const confirmData = await confirmResponse.json().catch(() => ({}));
  const file = confirmData.file;
  if (!confirmResponse.ok || !file || !(file.rawUrl || file.secureUrl)) {
    throw new Error(confirmData.error || confirmData.message || 'Get Pronto 未能確認圖片上傳。');
  }
  return { url: file.rawUrl || file.secureUrl, previewUrl: getProntoGalleryPreviewUrl(file.rawUrl || file.secureUrl), fileId: file.id || null };
}

async function uploadImageFileToGetPronto(file, env) {
  const apiKey = String(env.GETPRONTO_API_KEY || '').trim();
  if (!apiKey) throw new Error('測試環境尚未設定 Get Pronto API Key。');
  if (!file || typeof file.arrayBuffer !== 'function' || !file.size) throw new Error('請選擇一張圖片。');
  if (file.size > 10 * 1024 * 1024) throw new Error('Get Pronto 免費方案單張圖片上限為 10 MB，請先縮小圖片。');
  const bytes = await file.arrayBuffer(), data = new Uint8Array(bytes);
  const isJpeg=data[0]===0xff&&data[1]===0xd8&&data[2]===0xff;
  const isPng=data[0]===0x89&&data[1]===0x50&&data[2]===0x4e&&data[3]===0x47;
  const isGif=data[0]===0x47&&data[1]===0x49&&data[2]===0x46&&data[3]===0x38;
  const isWebp=data[0]===0x52&&data[1]===0x49&&data[2]===0x46&&data[3]===0x46&&data.slice(8,12).every((v,i)=>v===[0x57,0x45,0x42,0x50][i]);
  const mimeType=isJpeg?'image/jpeg':isPng?'image/png':isGif?'image/gif':isWebp?'image/webp':'';
  if(!mimeType)throw new Error('目前支援 JPG、PNG、WEBP、GIF 圖片，SVG 或其他檔案格式不接受。');
  const filename=String(file.name||'gallery-image').replace(/[^a-zA-Z0-9._-]/g,'_').slice(-120)||'gallery-image';
  const authHeaders={authorization:'ApiKey '+apiKey,'content-type':'application/json'};
  const presignResponse=await fetch('https://api.getpronto.io/v1/upload/presign',{method:'POST',headers:authHeaders,body:JSON.stringify({filename,mimetype:mimeType,size:bytes.byteLength})});
  const presignData=await presignResponse.json().catch(()=>({}));
  if(!presignResponse.ok||!presignData.uploadUrl||!presignData.pendingUploadId)throw new Error(presignData.error||presignData.message||'Get Pronto 無法建立上傳連結。');
  const putResponse=await fetch(presignData.uploadUrl,{method:'PUT',headers:{'content-type':mimeType},body:bytes});
  if(!putResponse.ok)throw new Error('圖片傳送到 Get Pronto 失敗。');
  const confirmResponse=await fetch('https://api.getpronto.io/v1/upload/confirm',{method:'POST',headers:authHeaders,body:JSON.stringify({pendingUploadId:presignData.pendingUploadId})});
  const confirmData=await confirmResponse.json().catch(()=>({})),uploaded=confirmData.file;
  if(!confirmResponse.ok||!uploaded||!(uploaded.rawUrl||uploaded.secureUrl))throw new Error(confirmData.error||confirmData.message||'Get Pronto 未能確認圖片上傳。');
  const imageUrl=uploaded.rawUrl||uploaded.secureUrl;return {url:imageUrl,previewUrl:getProntoGalleryPreviewUrl(imageUrl),fileId:uploaded.id||null};
}


function getProntoGalleryPreviewUrl(originalUrl) {
  // Preview images should use the uploaded source file directly.
  // Avoid width/quality transformations so the browser receives original pixels.
  return originalUrl;
}

async function deleteGetProntoFile(fileId, env) {
  if (!fileId) return;
  const apiKey = String(env.GETPRONTO_API_KEY || '').trim();
  if (!apiKey) throw new Error('Get Pronto API Key 未設定，無法安全刪除圖床圖片。');
  const response = await fetch('https://api.getpronto.io/v1/files/' + encodeURIComponent(fileId), {
    method: 'DELETE', headers: { authorization: 'ApiKey ' + apiKey }
  });
  if (!response.ok && response.status !== 404) throw new Error('Get Pronto 圖片刪除失敗，作品資料已保留，請稍後重試。');
}

export async function onRequest(context) {
  const { request, env } = context; const url = new URL(request.url); const path = url.pathname.replace(/^\/api\/?/, '');
  try {
    if (!env.DB) return json({ error: '資料庫尚未綁定，請聯絡網站管理者。' }, 503);
    if (path === 'auth' && request.method === 'GET') return json({ authenticated: await isAdmin(request, env) });
    if (path === 'login' && request.method === 'POST') {
      if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403);
      const ip = request.headers.get('CF-Connecting-IP') || 'unknown';
      const attempt = await env.DB.prepare('SELECT attempts, window_start FROM login_attempts WHERE ip = ?').bind(ip).first();
      const now = Date.now(); if (attempt && now - attempt.window_start < 15 * 60 * 1000 && attempt.attempts >= 8) return json({ error: '嘗試次數過多，請 15 分鐘後再試。' }, 429);
      let body; try { body = await request.json(); } catch { return json({ error: '登入資料格式錯誤' }, 400); }
      const credentialsOk = await verifyAdminCredentials(env, body.username || '', body.password || '');
      if (!credentialsOk) {
        if (!attempt || now - attempt.window_start >= 15 * 60 * 1000) await env.DB.prepare('INSERT OR REPLACE INTO login_attempts (ip, attempts, window_start) VALUES (?, 1, ?)').bind(ip, now).run();
        else await env.DB.prepare('UPDATE login_attempts SET attempts = attempts + 1 WHERE ip = ?').bind(ip).run();
        return json({ error: '帳號或密碼不正確' }, 401);
      }
      await env.DB.prepare('DELETE FROM login_attempts WHERE ip = ?').bind(ip).run();
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_settings (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, verified_at INTEGER NOT NULL)').run();
      const verifiedEmail = await env.DB.prepare('SELECT email FROM admin_email_settings WHERE id = 1').first();
      // The isolated preview site uses its own D1 database and ADMIN_USERNAME/ADMIN_PASSWORD
      // secrets. Skip email OTP only on this exact preview alias; production keeps email OTP.
      if (url.hostname.endsWith('.ziszzzis00.pages.dev') && url.hostname !== 'ziszzzis00.pages.dev') {
        const sessionToken = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
        await env.DB.prepare('INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)').bind(await sha256(sessionToken), Date.now() + 7 * 24 * 60 * 60 * 1000).run();
        return json({ authenticated: true, previewEmailOtpSkipped: true }, 200, { 'set-cookie': cookie(sessionToken, 7 * 24 * 60 * 60) });
      }
      if (!verifiedEmail?.email) return json({ error: '尚未設定已驗證的管理員信箱，請先完成信箱綁定。' }, 403);
      if (!env.RESEND_API_KEY) return json({ error: '寄信服務暫時無法使用，請稍後再試。' }, 503);
      const previousLoginCode = await env.DB.prepare('SELECT sent_at FROM admin_login_challenges WHERE id = 1').first().catch(() => null);
      if (previousLoginCode && now - previousLoginCode.sent_at < 60000) return json({ error: '驗證碼已寄出，請稍等一分鐘再試。' }, 429);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_login_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), token_hash TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const challengeToken = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
      await env.DB.prepare('INSERT OR REPLACE INTO admin_login_challenges (id, token_hash, code_hash, expires_at, sent_at, attempts) VALUES (1, ?, ?, ?, ?, 0)').bind(await sha256(challengeToken), await sha256(challengeToken + ':' + code), now + 10 * 60 * 1000, now).run();
      const from = String(env.EMAIL_FROM || 'onboarding@resend.dev').trim();
      const sent = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { 'Authorization': 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from, to: [verifiedEmail.email], subject: 'Zis 管理員登入驗證碼', text: '你的 Zis 管理員登入驗證碼是：' + code + '\n\n驗證碼 10 分鐘內有效，請勿轉寄或分享。', html: '<div style="font-family:Arial,sans-serif;color:#765c69;line-height:1.8"><h2>Zis 管理員登入驗證</h2><p>你的驗證碼是：</p><p style="font-size:30px;font-weight:700;letter-spacing:8px">' + code + '</p><p>驗證碼 10 分鐘內有效，請勿轉寄或分享。</p></div>' }) });
      if (!sent.ok) { await env.DB.prepare('DELETE FROM admin_login_challenges WHERE id = 1').run(); return json({ error: '登入驗證信寄送失敗，請稍後再試。' }, 502); }
      return json({ twoFactorRequired: true, challengeToken, message: '驗證碼已寄至管理員信箱。' });
    }
    if (path === 'login/verify' && request.method === 'POST') {
      if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403);
      let body; try { body = await request.json(); } catch { return json({ error: '驗證資料格式錯誤' }, 400); }
      const token = String(body.challengeToken || ''), code = String(body.code || '').trim();
      if (!/^[a-f0-9]{64}$/.test(token) || !/^\d{6}$/.test(code)) return json({ error: '驗證資料格式不正確。' }, 400);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_login_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), token_hash TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const challenge = await env.DB.prepare('SELECT token_hash, code_hash, expires_at, attempts FROM admin_login_challenges WHERE id = 1').first();
      if (!challenge || challenge.expires_at < Date.now() || !safeEqual(await sha256(token), challenge.token_hash)) return json({ error: '登入驗證已失效，請重新登入。' }, 400);
      if (challenge.attempts >= 5) { await env.DB.prepare('DELETE FROM admin_login_challenges WHERE id = 1').run(); return json({ error: '驗證錯誤次數過多，請重新登入。' }, 429); }
      if (!safeEqual(await sha256(token + ':' + code), challenge.code_hash)) {
        await env.DB.prepare('UPDATE admin_login_challenges SET attempts = attempts + 1 WHERE id = 1').run();
        return json({ error: '驗證碼不正確，請再試一次。' }, 400);
      }
      await env.DB.prepare('DELETE FROM admin_login_challenges WHERE id = 1').run();
      const sessionToken = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
      await env.DB.prepare('INSERT INTO sessions (token_hash, expires_at) VALUES (?, ?)').bind(await sha256(sessionToken), Date.now() + 7 * 24 * 60 * 60 * 1000).run();
      return json({ authenticated: true }, 200, { 'set-cookie': cookie(sessionToken, 7 * 24 * 60 * 60) });
    }
    if (path === 'logout' && request.method === 'POST') { if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403); const raw = getCookie(request, 'archive_session'); if (raw) await env.DB.prepare('DELETE FROM sessions WHERE token_hash = ?').bind(await sha256(raw)).run(); return json({ ok: true }, 200, { 'set-cookie': clearCookie }); }
    if (path === 'security/email/status' && request.method === 'GET') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_settings (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, verified_at INTEGER NOT NULL)').run();
      const row = await env.DB.prepare('SELECT email, verified_at FROM admin_email_settings WHERE id = 1').first();
      return json({ email: row?.email || '', verified: !!row?.verified_at });
    }
    if (path === 'security/email/send-code' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      if (!env.RESEND_API_KEY) return json({ error: '寄信服務尚未設定 API Key。' }, 503);
      let body; try { body = await request.json(); } catch { return json({ error: '資料格式錯誤' }, 400); }
      const email = String(body.email || '').trim().toLowerCase();
      if (email.length > 254 || !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) return json({ error: '請輸入有效的電子郵件地址。' }, 400);
      const now = Date.now();
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const previous = await env.DB.prepare('SELECT sent_at FROM admin_email_challenges WHERE id = 1').first();
      if (previous && now - previous.sent_at < 60000) return json({ error: '請稍等一分鐘再重新寄送驗證碼。' }, 429);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
      const codeHash = await sha256(email + ':' + code);
      await env.DB.prepare('INSERT OR REPLACE INTO admin_email_challenges (id, email, code_hash, expires_at, sent_at, attempts) VALUES (1, ?, ?, ?, ?, 0)').bind(email, codeHash, now + 10 * 60 * 1000, now).run();
      const from = String(env.EMAIL_FROM || 'onboarding@resend.dev').trim();
      const sent = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { 'Authorization': 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from, to: [email], subject: 'Zis 管理員信箱驗證碼', text: '你的 Zis 管理員信箱驗證碼是：' + code + '\n\n驗證碼 10 分鐘內有效，請勿轉寄或分享。', html: '<div style="font-family:Arial,sans-serif;color:#765c69;line-height:1.8"><h2>Zis 管理員信箱驗證</h2><p>你的驗證碼是：</p><p style="font-size:30px;font-weight:700;letter-spacing:8px">' + code + '</p><p>驗證碼 10 分鐘內有效，請勿轉寄或分享。</p></div>' }) });
      if (!sent.ok) { await env.DB.prepare('DELETE FROM admin_email_challenges WHERE id = 1').run(); return json({ error: '驗證信寄送失敗，請確認 Resend 設定及收件地址。' }, 502); }
      return json({ ok: true, message: '驗證碼已寄出，請查看信箱（包含垃圾郵件匣）。' });
    }
    if (path === 'security/email/verify-code' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '資料格式錯誤' }, 400); }
      const email = String(body.email || '').trim().toLowerCase(), code = String(body.code || '').trim();
      if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || !/^\d{6}$/.test(code)) return json({ error: '信箱或驗證碼格式不正確。' }, 400);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const challenge = await env.DB.prepare('SELECT email, code_hash, expires_at, attempts FROM admin_email_challenges WHERE id = 1').first();
      if (!challenge || challenge.email !== email || challenge.expires_at < Date.now()) return json({ error: '驗證碼不存在或已過期，請重新寄送。' }, 400);
      if (challenge.attempts >= 5) { await env.DB.prepare('DELETE FROM admin_email_challenges WHERE id = 1').run(); return json({ error: '驗證錯誤次數過多，請重新寄送驗證碼。' }, 429); }
      if (!safeEqual(await sha256(email + ':' + code), challenge.code_hash)) {
        await env.DB.prepare('UPDATE admin_email_challenges SET attempts = attempts + 1 WHERE id = 1').run();
        return json({ error: '驗證碼不正確，請再試一次。' }, 400);
      }
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_settings (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, verified_at INTEGER NOT NULL)').run();
      await env.DB.prepare('INSERT OR REPLACE INTO admin_email_settings (id, email, verified_at) VALUES (1, ?, ?)').bind(email, Date.now()).run();
      await env.DB.prepare('DELETE FROM admin_email_challenges WHERE id = 1').run();
      return json({ ok: true, email });
    }
    if (path === 'security/password/send-code' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      if (!env.RESEND_API_KEY) return json({ error: '寄信服務暫時無法使用，請稍後再試。' }, 503);
      let body; try { body = await request.json(); } catch { return json({ error: '資料格式錯誤' }, 400); }
      const credential = await getAdminCredential(env);
      const username = credential?.username || env.ADMIN_USERNAME || '';
      if (!(await verifyAdminCredentials(env, username, body.currentPassword || ''))) return json({ error: '目前密碼不正確' }, 401);
      const nextPassword = String(body.newPassword || '');
      if (nextPassword.length < 12 || nextPassword.length > 256) return json({ error: '新密碼請設定為 12 至 256 個字元。' }, 400);
      if (safeEqual(nextPassword, String(body.currentPassword || ''))) return json({ error: '新密碼不能與目前密碼相同。' }, 400);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_settings (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, verified_at INTEGER NOT NULL)').run();
      const verifiedEmail = await env.DB.prepare('SELECT email FROM admin_email_settings WHERE id = 1').first();
      if (!verifiedEmail?.email) return json({ error: '請先完成管理員信箱驗證。' }, 403);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_password_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const previous = await env.DB.prepare('SELECT sent_at FROM admin_password_challenges WHERE id = 1').first();
      const now = Date.now();
      if (previous && now - previous.sent_at < 60000) return json({ error: '請稍等一分鐘再重新寄送驗證碼。' }, 429);
      const code = String(crypto.getRandomValues(new Uint32Array(1))[0] % 1000000).padStart(6, '0');
      await env.DB.prepare('INSERT OR REPLACE INTO admin_password_challenges (id, code_hash, expires_at, sent_at, attempts) VALUES (1, ?, ?, ?, 0)').bind(await sha256(verifiedEmail.email + ':password:' + code), now + 10 * 60 * 1000, now).run();
      const from = String(env.EMAIL_FROM || 'onboarding@resend.dev').trim();
      const sent = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { 'Authorization': 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' }, body: JSON.stringify({ from, to: [verifiedEmail.email], subject: 'Zis 管理員密碼變更驗證碼', text: '你的 Zis 管理員密碼變更驗證碼是：' + code + '\n\n驗證碼 10 分鐘內有效，請勿轉寄或分享。', html: '<div style="font-family:Arial,sans-serif;color:#765c69;line-height:1.8"><h2>Zis 管理員密碼變更驗證</h2><p>你的驗證碼是：</p><p style="font-size:30px;font-weight:700;letter-spacing:8px">' + code + '</p><p>驗證碼 10 分鐘內有效，請勿轉寄或分享。</p></div>' }) });
      if (!sent.ok) { await env.DB.prepare('DELETE FROM admin_password_challenges WHERE id = 1').run(); return json({ error: '驗證信寄送失敗，請稍後再試。' }, 502); }
      return json({ ok: true, message: '密碼變更驗證碼已寄出。' });
    }
    if (path === 'security/password/verify-code' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '資料格式錯誤' }, 400); }
      const credential = await getAdminCredential(env);
      const username = credential?.username || env.ADMIN_USERNAME || '';
      const currentPassword = String(body.currentPassword || ''), nextPassword = String(body.newPassword || ''), code = String(body.code || '').trim();
      if (!(await verifyAdminCredentials(env, username, currentPassword))) return json({ error: '目前密碼不正確' }, 401);
      if (nextPassword.length < 12 || nextPassword.length > 256) return json({ error: '新密碼請設定為 12 至 256 個字元。' }, 400);
      if (safeEqual(nextPassword, currentPassword)) return json({ error: '新密碼不能與目前密碼相同。' }, 400);
      if (!/^\d{6}$/.test(code)) return json({ error: '請輸入六位數驗證碼。' }, 400);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_email_settings (id INTEGER PRIMARY KEY CHECK (id = 1), email TEXT NOT NULL, verified_at INTEGER NOT NULL)').run();
      const verifiedEmail = await env.DB.prepare('SELECT email FROM admin_email_settings WHERE id = 1').first();
      if (!verifiedEmail?.email) return json({ error: '請先完成管理員信箱驗證。' }, 403);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS admin_password_challenges (id INTEGER PRIMARY KEY CHECK (id = 1), code_hash TEXT NOT NULL, expires_at INTEGER NOT NULL, sent_at INTEGER NOT NULL, attempts INTEGER NOT NULL DEFAULT 0)').run();
      const challenge = await env.DB.prepare('SELECT code_hash, expires_at, attempts FROM admin_password_challenges WHERE id = 1').first();
      if (!challenge || challenge.expires_at < Date.now()) return json({ error: '驗證碼不存在或已過期，請重新寄送。' }, 400);
      if (challenge.attempts >= 5) { await env.DB.prepare('DELETE FROM admin_password_challenges WHERE id = 1').run(); return json({ error: '驗證錯誤次數過多，請重新寄送。' }, 429); }
      if (!safeEqual(await sha256(verifiedEmail.email + ':password:' + code), challenge.code_hash)) {
        await env.DB.prepare('UPDATE admin_password_challenges SET attempts = attempts + 1 WHERE id = 1').run();
        return json({ error: '驗證碼不正確，請再試一次。' }, 400);
      }
      const salt = [...crypto.getRandomValues(new Uint8Array(16))].map(x => x.toString(16).padStart(2, '0')).join('');
      const password_hash = await derivePasswordHash(nextPassword, salt);
      await env.DB.prepare('INSERT OR REPLACE INTO admin_credentials (id, username, salt, password_hash, updated_at) VALUES (1, ?, ?, ?, ?)').bind(username, salt, password_hash, Date.now()).run();
      await env.DB.prepare('DELETE FROM sessions').run();
      await env.DB.prepare('DELETE FROM admin_password_challenges WHERE id = 1').run();
      return json({ ok: true }, 200, { 'set-cookie': clearCookie });
    }
    if (path === 'security/revoke-sessions' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await env.DB.prepare('DELETE FROM sessions').run();
      return json({ ok: true }, 200, { 'set-cookie': clearCookie });
    }
    if (path === 'state' && request.method === 'GET') {
      const [, , , data] = await Promise.all([
        env.DB.prepare('CREATE TABLE IF NOT EXISTS work_likes (work_id TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (work_id, voter_hash))').run(),
        env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_likes (region_id TEXT NOT NULL, image_hash TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, image_hash, voter_hash))').run(),
        env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_slot_likes (region_id TEXT NOT NULL, slot_index INTEGER NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, slot_index, voter_hash))').run(),
        settings(env)
      ]);
      const [rows, likeTotal, admin] = await Promise.all([
        env.DB.prepare('SELECT w.id, w.title, w.category, w.ratio, w.image_key, COALESCE(l.likes, 0) AS likes FROM works w LEFT JOIN (SELECT work_id, COUNT(*) AS likes FROM work_likes GROUP BY work_id) l ON l.work_id = w.id ORDER BY w.created_at DESC').all(),
        env.DB.prepare('SELECT (SELECT COUNT(*) FROM work_likes) + (SELECT COUNT(*) FROM collage_likes) + (SELECT COUNT(*) FROM collage_slot_likes) AS total').first(),
        isAdmin(request, env)
      ]);
      const workRows = rows.results || []; const savedOrder = Array.isArray(data.workOrder) ? data.workOrder : []; const positions = new Map(savedOrder.map((id, index) => [id, index]));
      workRows.sort((a, b) => { const ai = positions.has(a.id) ? positions.get(a.id) : Number.MAX_SAFE_INTEGER; const bi = positions.has(b.id) ? positions.get(b.id) : Number.MAX_SAFE_INTEGER; return ai - bi; });
      const visuals = data.workVisuals && typeof data.workVisuals === 'object' ? data.workVisuals : {};
      const imageAssets = data.workImageAssets && typeof data.workImageAssets === 'object' ? data.workImageAssets : {};
      const privateCategories = Array.isArray(data.privateCategories) ? data.privateCategories : [];
      const visibleWorkRows = admin ? workRows : workRows.filter(w => !privateCategories.includes(w.category));
      const visibleCollages = admin ? (data.collages || []) : (data.collages || []).filter(item => !privateCategories.includes(item.category));
      const visibleCategories = admin ? (data.categories || []) : (data.categories || []).filter(category => !privateCategories.includes(category));
      const visibleIds = new Set(visibleWorkRows.map(w => w.id));
      const visibleCollageIds = new Set(visibleCollages.map(item => item.id));
      const visibleRegionImageIds = new Set(visibleCollages.flatMap(region => (Array.isArray(region.items) ? region.items : []).filter(entry => entry && typeof entry === 'object' && entry.type === 'regionImage' && typeof entry.imageId === 'string').map(entry => entry.imageId)));
      const visibleRegionImages = (Array.isArray(data.regionImages) ? data.regionImages : []).filter(image => admin || visibleRegionImageIds.has(image.id));
      const visibleTheme = { ...(data.theme || {}), overrides: Object.fromEntries(Object.entries((data.theme || {}).overrides || {}).filter(([category]) => admin || !privateCategories.includes(category))) };
      const response = { ...data, regionImages: visibleRegionImages.map(({ id, title, category, usage, url, previewUrl, createdAt }) => ({ id, title, category, usage: usage || 'region', url, previewUrl: getProntoGalleryPreviewUrl(url || previewUrl), createdAt })), categories: visibleCategories, theme: visibleTheme, collages: visibleCollages, allOrder: (data.allOrder || []).filter(id => visibleCollageIds.has(id)), categoryOrders: Object.fromEntries(Object.entries(data.categoryOrders || {}).filter(([category]) => admin || !privateCategories.includes(category))), workOrder: (data.workOrder || []).filter(id => visibleIds.has(id)), homeWorkOrder: (Array.isArray(data.homeWorkOrder) ? data.homeWorkOrder : []).filter(id => visibleIds.has(id)), workCategoryOrders: Object.fromEntries(Object.entries(data.workCategoryOrders || {}).filter(([category]) => admin || !privateCategories.includes(category)).map(([category, order]) => [category, Array.isArray(order) ? order.filter(id => visibleIds.has(id)) : []])), workVisuals: Object.fromEntries(Object.entries(visuals).filter(([id]) => visibleIds.has(id))), totalLikes: Number(likeTotal?.total || 0), works: await Promise.all(visibleWorkRows.map(async w => { const originalUrl = publicImageUrl(w.image_key); const externalImage = /^https:\/\//i.test(String(w.image_key || '')); return { ...w, ...(visuals[w.id] || {}), url: originalUrl, previewUrl: imageAssets[w.id]?.fileId ? getProntoGalleryPreviewUrl(originalUrl) : (externalImage ? `/api/image-preview/${encodeURIComponent(w.id)}?v=${imageVersion(String(w.image_key))}` : originalUrl) }; })) };
      if (!admin) delete response.privateCategories;
      return json(response);
    }
    if (path.startsWith('image-preview/') && request.method === 'GET') {
      const imageId = decodeURIComponent(path.slice('image-preview/'.length));
      if (!imageId || imageId.length > 128) return new Response('Not found', { status: 404 });
      const row = await env.DB.prepare('SELECT image_key FROM works WHERE id = ?').bind(imageId).first();
      if (!row || typeof row.image_key !== 'string' || !/^https:\/\//i.test(row.image_key)) return new Response('Not found', { status: 404 });
      if (url.searchParams.get('v') !== imageVersion(row.image_key)) return new Response('Not found', { status: 404 });
      const source = imageUrl(row.image_key);
      if (!source) return new Response('Not found', { status: 404 });
      const sourceHost = new URL(source).hostname.toLowerCase();
      if (sourceHost === url.hostname.toLowerCase() || sourceHost === 'localhost' || sourceHost.endsWith('.local') || sourceHost.endsWith('.pages.dev') || /^\d{1,3}(\.\d{1,3}){3}$/.test(sourceHost)) return new Response('Not found', { status: 404 });
      try {
        const cache = caches.default;
        const cached = await cache.match(request);
        if (cached) return cached;
        // Preserve the source image's native resolution and encoding.
        return Response.redirect(source, 302);
      } catch {
        return Response.redirect(source, 302);
      }
    }
    if (path === 'views' && request.method === 'POST') {
      if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403);
      // Admin previewing or browsing their own site should not inflate public view counts.
      if (await isAdmin(request, env)) return json({ ok: true, ignored: true });
      let body; try { body = await request.json(); } catch { return json({ error: '瀏覽資料格式錯誤' }, 400); }
      const workId = body.workId ? String(body.workId).slice(0, 80) : null;
      if (workId) {
        const work = await env.DB.prepare('SELECT id FROM works WHERE id = ?').bind(workId).first();
        if (!work) return json({ error: '找不到這件作品' }, 404);
      }
      await ensureViewEventsSchema(env);
      const cookies = (request.headers.get('Cookie') || '').split(';').map(v => v.trim());
      let visitorToken = cookies.find(v => v.startsWith('site_visitor='))?.slice('site_visitor='.length) || '';
      let setVisitorCookie = false;
      if (!/^[a-f0-9]{64}$/.test(visitorToken)) {
        visitorToken = [...crypto.getRandomValues(new Uint8Array(32))].map(x => x.toString(16).padStart(2, '0')).join('');
        setVisitorCookie = true;
      }
      const visitorHash = await sha256(visitorToken);
      const ua = String(request.headers.get('User-Agent') || '').slice(0, 500);
      const referrer = String(request.headers.get('Referer') || '').slice(0, 500);
      const country = String(request.cf?.country || '').slice(0, 8);
      const lowerUa = ua.toLowerCase();
      // User-Agent classification is a hint only: it can be missing or spoofed.
      const searchCrawler = /googlebot|google-inspectiontool|bingbot|duckduckbot|baiduspider|yandex(bot|images)|applebot|petalbot|qwantify|sogou/i.test(ua);
      const socialPreview = /facebookexternalhit|facebot|twitterbot|linkedinbot|slackbot|discordbot|telegrambot|whatsapp|pinterestbot|embedly|vkshare/i.test(ua);
      const automationTool = /headlesschrome|phantomjs|selenium|webdriver|playwright|puppeteer|cypress|postmanruntime|scrapy|python-requests|python-urllib|aiohttp|httpx|curl\/|wget\/|go-http-client|okhttp|java\//i.test(ua);
      const genericBot = /\b(bot|crawler|spider|slurp|lighthouse|pagespeed|monitoring|uptime|fetcher|preview)\b/i.test(ua);
      const visitorType = !ua ? '無法判定'
        : searchCrawler ? '已知搜尋引擎爬蟲'
        : socialPreview ? '連結預覽／社群爬蟲'
        : (automationTool || genericBot) ? '疑似自動化工具'
        : '一般瀏覽器（真人未驗證）';
      const deviceType = /ipad|tablet/i.test(ua) ? '平板' : (/mobile|iphone|android/i.test(ua) ? '手機' : (ua ? '電腦' : '未知'));
      await env.DB.prepare('INSERT INTO view_events (work_id, viewed_at, visitor_hash, user_agent, referrer, country, visitor_type, device_type) VALUES (?, ?, ?, ?, ?, ?, ?, ?)').bind(workId, Date.now(), visitorHash, ua, referrer, country, visitorType, deviceType).run();
      return json({ ok: true }, 200, setVisitorCookie ? { 'set-cookie': 'site_visitor=' + visitorToken + '; Path=/; Max-Age=2592000; Secure; SameSite=Lax' } : {});
    }
    if (path === 'views/reset' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS view_events (id INTEGER PRIMARY KEY AUTOINCREMENT, work_id TEXT, viewed_at INTEGER NOT NULL)').run();
      const result = await env.DB.prepare('DELETE FROM view_events').run();
      return json({ ok: true, cleared: Number(result.meta?.changes || 0) });
    }
    if (path === 'views/stats' && request.method === 'GET') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS view_events (id INTEGER PRIMARY KEY AUTOINCREMENT, work_id TEXT, viewed_at INTEGER NOT NULL)').run();
      const site = await env.DB.prepare('SELECT COUNT(*) AS total FROM view_events WHERE work_id IS NULL').first();
      const work = await env.DB.prepare('SELECT COUNT(*) AS total FROM view_events WHERE work_id IS NOT NULL').first();
      const top = await env.DB.prepare('SELECT w.id, w.title, w.category, w.image_key, COUNT(v.id) AS views FROM view_events v INNER JOIN works w ON w.id = v.work_id GROUP BY w.id, w.title, w.category, w.image_key ORDER BY views DESC, w.created_at DESC').all();
      const since = Date.now() - 6 * 86400000;
      const trend = await env.DB.prepare("SELECT date(viewed_at / 1000, 'unixepoch') AS day, COUNT(*) AS count FROM view_events WHERE viewed_at >= ? GROUP BY day ORDER BY day").bind(since).all();
      return json({ siteViews: Number(site?.total || 0), workViews: Number(work?.total || 0), top: (top.results || []).map(row => ({ ...row, url: publicImageUrl(row.image_key) })), trend: trend.results || [] });
    }
    if (path === 'views/days' && request.method === 'GET') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await ensureViewEventsSchema(env);
      const days = await env.DB.prepare("SELECT date(viewed_at / 1000, 'unixepoch', '+8 hours') AS day, COUNT(*) AS total, COUNT(DISTINCT visitor_hash) AS unique_visitors FROM view_events WHERE viewed_at IS NOT NULL AND date(viewed_at / 1000, 'unixepoch', '+8 hours') IS NOT NULL GROUP BY day ORDER BY day DESC LIMIT 730").all();
      return json({ days: (days.results || []).map(row => ({ day: row.day, total: Number(row.total || 0), uniqueVisitors: Number(row.unique_visitors || 0) })) });
    }
    if (path === 'views/visitors' && request.method === 'GET') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await ensureViewEventsSchema(env);
      const day = url.searchParams.get('day');
      if (day && !/^\d{4}-\d{2}-\d{2}$/.test(day)) return json({ error: '日期格式錯誤' }, 400);
      if (!day) {
        const unique = await env.DB.prepare("SELECT COUNT(DISTINCT visitor_hash) AS total FROM view_events WHERE visitor_hash IS NOT NULL").first();
        return json({ uniqueVisitors: Number(unique?.total || 0), visitors: [] });
      }
      const start = Date.parse(day + 'T00:00:00+08:00');
      const end = start + 86400000;
      const range = 'viewed_at >= ? AND viewed_at < ?';
      const dayCount = await env.DB.prepare('SELECT COUNT(*) AS total FROM view_events WHERE ' + range).bind(start, end).first();
      const rows = await env.DB.prepare('SELECT v.id, v.viewed_at, v.work_id, v.visitor_hash, v.user_agent, v.referrer, v.country, v.visitor_type, v.device_type, w.title AS work_title FROM view_events v LEFT JOIN works w ON w.id = v.work_id WHERE ' + range + ' ORDER BY v.viewed_at DESC LIMIT 200').bind(start, end).all();
      return json({ dayViews: Number(dayCount?.total || 0), visitors: (rows.results || []).map(row => ({ id: row.id, viewedAt: row.viewed_at, workTitle: row.work_title || '', visitorHash: row.visitor_hash ? row.visitor_hash.slice(0, 12) : '', visitorType: row.visitor_type || (row.visitor_hash ? '無法判定' : '舊版紀錄'), deviceType: row.device_type || '未知', source: row.referrer ? (() => { try { return new URL(row.referrer).hostname; } catch { return '外部來源'; } })() : '直接進入／未知', country: row.country || '未知', userAgent: row.user_agent || '' })) });
    }
    if (path === 'likes' && request.method === 'POST') {
      if (!originAllowed(request)) return json({ error: '來源驗證失敗' }, 403);
      const body = await request.json();
      const voterId = String(body.voterId || '');
      const action = body.action === 'unlike' ? 'unlike' : 'like';
      if(body.kind==='collage'){
        const regionId=String(body.regionId||'').slice(0,80),normalizedUrl=imageUrl(body.imageUrl),slotIndex=Number(body.slotIndex);
        if(!regionId||!normalizedUrl||!Number.isInteger(slotIndex)||slotIndex<0||slotIndex>100||!/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(voterId))return json({error:'無效的拼貼愛心資料'},400);
        const config=await settings(env),regions=Array.isArray(config.collages)?config.collages:[];
        const region=regions.find(item=>item.id===regionId),entry=region&&Array.isArray(region.items)?region.items[slotIndex]:null;
        let validImageEntry=false;
        if(typeof entry==='string'){
          const work=await env.DB.prepare('SELECT id FROM works WHERE id=?').bind(entry).first();
          validImageEntry=!!work;
        }else if(entry&&typeof entry==='object'){
          if(entry.type==='regionImage'){
            validImageEntry=(Array.isArray(config.regionImages)?config.regionImages:[]).some(image=>image.id===entry.imageId&&!!imageUrl(image.url));
          }else if(entry.type==='work'){
            const work=await env.DB.prepare('SELECT id FROM works WHERE id=?').bind(String(entry.workId||'')).first();
            validImageEntry=!!work;
          }else validImageEntry=!!imageUrl(entry.url);
        }
        // The browser may submit a lightweight preview URL while the saved slot
        // stores only a reference ID (or the original URL). Validate the slot's
        // saved reference, not equality with its display/preview URL.
        if(!validImageEntry)return json({error:'找不到這個拼貼格子'},404);
        await env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_likes (region_id TEXT NOT NULL, image_hash TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, image_hash, voter_hash))').run();
        await env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_slot_likes (region_id TEXT NOT NULL, slot_index INTEGER NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, slot_index, voter_hash))').run();
        const legacy=await env.DB.prepare('SELECT image_hash,voter_hash,created_at FROM collage_likes WHERE region_id=?').bind(regionId).all();
        if(legacy.results?.length){
          const firstSlotByHash=new Map();
          for(let index=0;index<region.items.length;index++){
            const image=region.items[index];
            if(image&&typeof image==='object'&&typeof image.url==='string'){
              const hash=await sha256(imageUrl(image.url));
              if(!firstSlotByHash.has(hash))firstSlotByHash.set(hash,index);
            }
          }
          for(const row of legacy.results){
            const index=firstSlotByHash.get(row.image_hash);
            if(index!==undefined)await env.DB.prepare('INSERT OR IGNORE INTO collage_slot_likes (region_id,slot_index,voter_hash,created_at) VALUES (?,?,?,?)').bind(regionId,index,row.voter_hash,row.created_at).run();
          }
          await env.DB.prepare('DELETE FROM collage_likes WHERE region_id=?').bind(regionId).run();
        }
        const voterHash=await sha256(voterId);
        if(action==='unlike')await env.DB.prepare('DELETE FROM collage_slot_likes WHERE region_id=? AND slot_index=? AND voter_hash=?').bind(regionId,slotIndex,voterHash).run();
        else await env.DB.prepare('INSERT OR IGNORE INTO collage_slot_likes (region_id,slot_index,voter_hash,created_at) VALUES (?,?,?,?)').bind(regionId,slotIndex,voterHash,Date.now()).run();
        const count=await env.DB.prepare('SELECT COUNT(*) AS likes FROM collage_slot_likes WHERE region_id=? AND slot_index=?').bind(regionId,slotIndex).first();
        return json({ok:true,liked:action==='like',likes:Number(count?.likes||0)});
      }
      const workId = String(body.workId || '').slice(0, 80);
      if (!workId || !/^[0-9a-f]{8}-[0-9a-f]{4}-[1-8][0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/i.test(voterId)) return json({ error: '無效的愛心資料' }, 400);
      const work = await env.DB.prepare('SELECT id FROM works WHERE id = ?').bind(workId).first();
      if (!work) return json({ error: '找不到這件作品' }, 404);
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS work_likes (work_id TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (work_id, voter_hash))').run();
      const voterHash = await sha256(voterId);
      if (action === 'unlike') {
        await env.DB.prepare('DELETE FROM work_likes WHERE work_id = ? AND voter_hash = ?').bind(workId, voterHash).run();
      } else {
        await env.DB.prepare('INSERT OR IGNORE INTO work_likes (work_id, voter_hash, created_at) VALUES (?, ?, ?)').bind(workId, voterHash, Date.now()).run();
      }
      const count = await env.DB.prepare('SELECT COUNT(*) AS likes FROM work_likes WHERE work_id = ?').bind(workId).first();
      return json({ ok: true, liked: action === 'like', likes: Number(count?.likes || 0) });
    }
    if (path === 'likes/stats' && request.method === 'GET') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS work_likes (work_id TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (work_id, voter_hash))').run();
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_likes (region_id TEXT NOT NULL, image_hash TEXT NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, image_hash, voter_hash))').run();
      await env.DB.prepare('CREATE TABLE IF NOT EXISTS collage_slot_likes (region_id TEXT NOT NULL, slot_index INTEGER NOT NULL, voter_hash TEXT NOT NULL, created_at INTEGER NOT NULL, PRIMARY KEY (region_id, slot_index, voter_hash))').run();
      const total = await env.DB.prepare('SELECT (SELECT COUNT(*) FROM work_likes) + (SELECT COUNT(*) FROM collage_likes) + (SELECT COUNT(*) FROM collage_slot_likes) AS total').first();
      const top = await env.DB.prepare('SELECT w.id, w.title, w.category, w.image_key, COUNT(l.voter_hash) AS likes FROM works w LEFT JOIN work_likes l ON l.work_id = w.id GROUP BY w.id, w.title, w.category, w.image_key HAVING COUNT(l.voter_hash) > 0 ORDER BY likes DESC, w.created_at DESC').all();
      const since = Date.now() - 6 * 86400000;
      const trend = await env.DB.prepare("SELECT day, SUM(count) AS count FROM (SELECT date(created_at / 1000, 'unixepoch') AS day, COUNT(*) AS count FROM work_likes WHERE created_at >= ? GROUP BY day UNION ALL SELECT date(created_at / 1000, 'unixepoch') AS day, COUNT(*) AS count FROM collage_likes WHERE created_at >= ? GROUP BY day UNION ALL SELECT date(created_at / 1000, 'unixepoch') AS day, COUNT(*) AS count FROM collage_slot_likes WHERE created_at >= ? GROUP BY day) GROUP BY day ORDER BY day").bind(since,since,since).all();
      const config = await settings(env);
      return json({ total: Number(total?.total || 0), top: (top.results || []).map(row => ({ ...row, url: publicImageUrl(row.image_key) })), trend: trend.results || [], categories: config.categories || [], theme: config.theme || {} });
    }

    if (path === 'region-images' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      const form = await request.formData(), file = form.get('imageFile'), category = String(form.get('category') || '').trim().slice(0, 60), usage = String(form.get('usage') || 'region').trim();
      if (!['region', 'textCard'].includes(usage)) return json({ error: '圖片用途無效。' }, 400);
      const cfg = await settings(env);
      if (!category || !(cfg.categories || []).includes(category)) return json({ error: '請先選擇圖片標籤。' }, 400);
      let uploaded;
      try { uploaded = await uploadImageFileToGetPronto(file, env); }
      catch (error) { return json({ error: error.message || '區域圖片上傳失敗。' }, 502); }
      const item = { id: crypto.randomUUID(), title: String(file.name || '區域圖片').slice(0, 120), category, usage, url: uploaded.url, previewUrl: getProntoGalleryPreviewUrl(uploaded.url), fileId: uploaded.fileId || null, createdAt: Date.now() };
      cfg.regionImages = Array.isArray(cfg.regionImages) ? cfg.regionImages : [];
      cfg.regionImages.unshift(item);
      await saveSettings(env, cfg);
      return json({ ok: true, image: { id: item.id, title: item.title, category: item.category, usage: item.usage, url: item.url, previewUrl: item.previewUrl } });
    }
    if (path === 'region-images' && request.method === 'DELETE') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      const id = url.searchParams.get('id'); if (!id) return json({ error: '缺少區域圖片編號。' }, 400);
      const cfg = await settings(env), images = Array.isArray(cfg.regionImages) ? cfg.regionImages : [], target = images.find(item => item.id === id);
      if (!target) return json({ error: '找不到這張圖片。' }, 404);
      const requestedUsage = String(url.searchParams.get('usage') || 'region');
      if (requestedUsage !== (target.usage || 'region')) return json({ error: '圖片用途不符，已取消刪除以保護其他圖片。' }, 409);
      if (target?.fileId) { try { await deleteGetProntoFile(target.fileId, env); } catch (error) { return json({ error: error.message || '圖片刪除失敗。' }, 502); } }
      cfg.regionImages = images.filter(item => item.id !== id);
      if ((target.usage || 'region') === 'region') {
       cfg.collages = (Array.isArray(cfg.collages) ? cfg.collages : []).map(region => ({ ...region, items: (Array.isArray(region.items) ? region.items : []).map(entry => entry && typeof entry === 'object' && entry.type === 'regionImage' && entry.imageId === id ? null : entry) }));
      }
      await saveSettings(env, cfg);
      return json({ ok: true });
    }
    if (path === 'collages' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '拼貼資料格式錯誤' }, 400); }
      if (!Array.isArray(body.collages) || body.collages.length > 120) return json({ error: '拼貼區域數量無效' }, 400);
      const cfg = await settings(env); const validCategories = new Set(cfg.categories || []);
      const validLayouts = new Set(['equal4', 'equal3', 'equalLong4', 'heroLeft', 'heroRight', 'heroTop', 'heroLeftFourRight', 'heroRightFourLeft', 'heroTopFourBottom', 'heroBottomFourTop', 'heroLeftSevenRight', 'heroRightSevenLeft', 'heroTopSevenBottom', 'heroBottomSevenTop', 'fullBleed', 'banner', 'text', 'textWorkspace']);
      const validRatios = new Set(['4 / 5', '3 / 4', '2 / 3', '9 / 16', '16 / 9', '4 / 3', '3 / 2', '5 / 4', '1 / 1', '5 / 7', '7 / 5', '16 / 2']);
      const existingRows = await env.DB.prepare('SELECT id FROM works').all();
      const existingIds = new Set((existingRows.results || []).map(row => row.id));
      const regionImageIds = new Set((Array.isArray(cfg.regionImages) ? cfg.regionImages : []).map(image => image.id));
      const cleaned = [];
      for (const item of body.collages) {
        if (!item || typeof item.id !== 'string' || !validCategories.has(item.category) || !validLayouts.has(item.layout) || !validRatios.has(item.ratio)) continue;
        const ids = Array.isArray(item.items) ? item.items.slice(0, 20).map(entry => {
          if (typeof entry === 'string' && existingIds.has(entry)) return entry;
          if (entry && typeof entry === 'object' && !Array.isArray(entry)) {
            if (entry.type === 'color' && /^#[0-9a-f]{6}$/i.test(String(entry.color || ''))) return { type: 'color', color: String(entry.color).toLowerCase() };
            const refClamp = (value, fallback, min, max) => Math.max(min, Math.min(max, Number.isFinite(Number(value)) ? Number(value) : fallback));
            const refFilter = ['original','cream','soft','pink','vintage','mono','honey','peach','lavender','mint','sky','rosewood','film','dream'].includes(entry.filter) ? entry.filter : 'original';
            if (entry.type === 'work' && existingIds.has(String(entry.workId || ''))) return { type: 'work', workId: String(entry.workId), x: refClamp(entry.x,50,0,100), y: refClamp(entry.y,50,0,100), scale: refClamp(entry.scale,1,1,3), filter: refFilter, color: cleanImageColor(entry.color) };
            if (entry.type === 'regionImage' && regionImageIds.has(String(entry.imageId || ''))) return { type: 'regionImage', imageId: String(entry.imageId), x: refClamp(entry.x,50,0,100), y: refClamp(entry.y,50,0,100), scale: refClamp(entry.scale,1,1,3), filter: refFilter, color: cleanImageColor(entry.color) };
            const url = imageUrl(entry.url);
            if (!url) return null;
            const clamp = (value, fallback, min, max) => Math.max(min, Math.min(max, Number.isFinite(Number(value)) ? Number(value) : fallback));
            const filter = ['original','cream','soft','pink','vintage','mono','honey','peach','lavender','mint','sky','rosewood','film','dream'].includes(entry.filter) ? entry.filter : 'original';
            return { url, x: clamp(entry.x, 50, 0, 100), y: clamp(entry.y, 50, 0, 100), scale: clamp(entry.scale, 1, 1, 3), filter, color: cleanImageColor(entry.color) };
          }
          return null;
        }) : [];
        cleaned.push({ id: item.id.slice(0, 80), category: item.category, name: String(item.name ?? (item.layout === 'textWorkspace' ? '' : 'Little collage ✧')).slice(0, 50), description: String(item.description || '').trim().slice(0, 1500), credits: String(item.credits || '').trim().slice(0, 300), ratio: item.ratio, layout: item.layout, hideFrame: item.hideFrame === true, bgMode: ['tag','custom'].includes(item.bgMode) ? item.bgMode : 'white', bgColor: /^#[0-9a-f]{6}$/i.test(String(item.bgColor || '')) ? String(item.bgColor) : '#ffffff', frameColor: /^#[0-9a-f]{6}$/i.test(String(item.frameColor || '')) ? String(item.frameColor) : '#a98ca0', textHeading: String(item.textHeading || '').trim().slice(0, 100), textBody: item.layout === 'textWorkspace' ? cleanTextHtml(item.textBody) : String(item.textBody || '').trim().slice(0, 3000), textCardMode: ['glass','tag','custom'].includes(item.textCardMode) ? item.textCardMode : 'glass', textCardShadow: item.textCardShadow === true, textFrames: Array.isArray(item.textFrames) ? item.textFrames.slice(0, 20).map(frame => {
          if (!frame || typeof frame !== 'object' || Array.isArray(frame)) return null;
          const clampFrame = (value, fallback, min, max) => Math.max(min, Math.min(max, Number.isFinite(Number(value)) ? Number(value) : fallback));
          const hex = value => /^#[0-9a-f]{6}$/i.test(String(value || '')) ? String(value) : '#ffffff';
          const frameStyles = ['solid','dashed','dotted','double','groove','ridge','inset','outset','none'];
          const ornaments = ['none','cross','flower','star','ring','square','diamond','heart','pearl','fleur','mixed'];
          return {
            id: String(frame.id || '').slice(0, 80),
            x: clampFrame(frame.x, 0, 0, 100), y: clampFrame(frame.y, 0, 0, 100),
            w: clampFrame(frame.w, 30, 1, 100), h: clampFrame(frame.h, 25, 1, 100),
            rotation: clampFrame(frame.rotation, 0, -360, 360),
            bg: hex(frame.bg), border: hex(frame.border || '#a78ab5'),
            style: frameStyles.includes(frame.style) ? frame.style : 'solid',
            borderWidth: clampFrame(frame.borderWidth, 2, 0, 7),
            radius: clampFrame(frame.radius, 10, 0, 32),
            opacity: clampFrame(frame.opacity, 88, 20, 100),
            ornament: ornaments.includes(frame.ornament) ? frame.ornament : 'none',
            ornamentColor: hex(frame.ornamentColor || '#9275a1'),
            ornamentSize: clampFrame(frame.ornamentSize, 15, 9, 25),
            ornamentGap: clampFrame(frame.ornamentGap, 30, 18, 54),
            html: cleanTextHtml(String(frame.html || '').slice(0, 6000))
          };
        }).filter(frame => frame && frame.id) : [], textSize: ({mini:'small',wide:'large'}[item.textSize] || (['small','medium','large'].includes(item.textSize) ? item.textSize : 'medium')), textOrientation: item.textOrientation === 'vertical' ? 'square' : (['square','horizontal'].includes(item.textOrientation) ? item.textOrientation : 'horizontal'), textFontZh: ['zh-serif','zh-sans','zh-hand','zh-round','zh-kai'].includes(item.textFontZh) ? item.textFontZh : 'zh-serif', textFontEn: ['en-serif','en-classic','en-sans','en-type','en-script'].includes(item.textFontEn) ? item.textFontEn : 'en-serif', textScale: ({small:'sm',large:'lg'}[item.textScale] || (['xs','sm','normal','lg','xl','xxl'].includes(item.textScale) ? item.textScale : 'normal')), textWeight: ['normal','medium','bold'].includes(item.textWeight) ? item.textWeight : 'normal', textAlign: ['left','center','right'].includes(item.textAlign) ? item.textAlign : 'left', textTheme: ['none','cream','pink','mint','white','lavender','peach','sky','rose','butter','night','sage','sand','custom'].includes(item.textTheme) ? item.textTheme : 'cream', textMode: item.textMode === 'color' ? 'color' : 'text', textCustomColor: /^#[0-9a-f]{6}$/i.test(String(item.textCustomColor || '')) ? String(item.textCustomColor) : '#f5eee7', textCardBg: /^#[0-9a-f]{6}$/i.test(String(item.textCardBg || '')) ? String(item.textCardBg) : '#e8f2eb', textCardBorder: item.textCardBorder !== false, textCardBorderWidth: Math.max(0, Math.min(8, Number.isFinite(Number(item.textCardBorderWidth)) ? Number(item.textCardBorderWidth) : (item.textCardBorder === false ? 0 : 1))), textCardBorderColor: /^#[0-9a-f]{6}$/i.test(String(item.textCardBorderColor || '')) ? String(item.textCardBorderColor) : '#eadfe5', textCardRadius: Math.max(0, Math.min(32, Number.isFinite(Number(item.textCardRadius)) ? Number(item.textCardRadius) : 18)), textTitleFont: /^[a-z0-9 ,'-]{1,120}$/i.test(String(item.textTitleFont || 'Georgia')) ? String(item.textTitleFont || 'Georgia') : 'Georgia', textTitleSize: Math.max(12, Math.min(48, Number.isFinite(Number(item.textTitleSize)) ? Number(item.textTitleSize) : 18)), textTitleColor: /^#[0-9a-f]{6}$/i.test(String(item.textTitleColor || '')) ? String(item.textTitleColor) : '#806b75', textTitleBold: item.textTitleBold !== false, textTitleOutline: item.textTitleOutline === true, items: ids });
      }
      cfg.collages = cleaned;
      const validCollageIds = new Set(cleaned.map(item => item.id));
      cfg.allOrder = Array.isArray(body.allOrder) ? [...new Set(body.allOrder.filter(id => typeof id === 'string' && validCollageIds.has(id)))].slice(0, 120) : (Array.isArray(cfg.allOrder) ? cfg.allOrder.filter(id => validCollageIds.has(id)) : []);
      const categoryOrders = body.categoryOrders && typeof body.categoryOrders === 'object' && !Array.isArray(body.categoryOrders) ? body.categoryOrders : (cfg.categoryOrders || {});
      cfg.categoryOrders = {};
      for (const category of validCategories) {
        const validIds = new Set(cleaned.filter(item => item.category === category).map(item => item.id));
        const order = Array.isArray(categoryOrders[category]) ? categoryOrders[category] : [];
        cfg.categoryOrders[category] = [...new Set(order.filter(id => typeof id === 'string' && validIds.has(id)))].slice(0, 120);
      }
      await saveSettings(env, cfg);
      return json({ ok: true, count: cleaned.length });
    }
    if (path === 'state' && request.method === 'PUT') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      const body = await request.json();
      const profile = body.profile && typeof body.profile === 'object' ? body.profile : {};
      profile.avatarColor = cleanImageColor(profile.avatarColor);
      if (profile.avatar && !imageUrl(profile.avatar) && !String(profile.avatar).startsWith('/api/image/')) return json({ error: '頭像必須使用有效的 HTTPS 圖片網址。' }, 400);
      const previous = await settings(env); const nextCategories = Array.isArray(body.categories) ? body.categories.slice(0, 80) : []; const privateCategories = Array.isArray(body.privateCategories) ? [...new Set(body.privateCategories.filter(category => typeof category === 'string' && category !== 'All' && nextCategories.includes(category)))].slice(0, 80) : (Array.isArray(previous.privateCategories) ? previous.privateCategories : []); const value = { categories: nextCategories, privateCategories, profile, theme: body.theme || {}, workOrder: Array.isArray(previous.workOrder) ? previous.workOrder : [], collages: Array.isArray(previous.collages) ? previous.collages : [], allOrder: Array.isArray(previous.allOrder) ? previous.allOrder : [], categoryOrders: previous.categoryOrders && typeof previous.categoryOrders === 'object' ? previous.categoryOrders : {}, workVisuals: previous.workVisuals && typeof previous.workVisuals === 'object' ? previous.workVisuals : {}, homeWorkOrder: Array.isArray(previous.homeWorkOrder) ? previous.homeWorkOrder : [], workCategoryOrders: previous.workCategoryOrders && typeof previous.workCategoryOrders === 'object' ? previous.workCategoryOrders : {}, regionImages: Array.isArray(previous.regionImages) ? previous.regionImages : [] };
      await saveSettings(env, value, previous);
      if (Array.isArray(body.works)) { for (const w of body.works.slice(0, 500)) if (w && typeof w.id === 'string' && typeof w.category === 'string') await env.DB.prepare('UPDATE works SET category = ? WHERE id = ?').bind(w.category.slice(0, 60), w.id).run(); }
      return json({ ok: true });
    }
    if (path === 'works/home-order' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '主頁展示清單格式錯誤' }, 400); }
      if (!Array.isArray(body.order) || body.order.length > 500 || body.order.some(id => typeof id !== 'string')) return json({ error: '主頁展示清單無效' }, 400);
      const rows = await env.DB.prepare('SELECT id FROM works').all();
      const existing = new Set((rows.results || []).map(row => row.id));
      const cfg = await settings(env);
      cfg.homeWorkOrder = [...new Set(body.order.filter(id => existing.has(id)))];
      await saveSettings(env, cfg);
      return json({ ok: true, count: cfg.homeWorkOrder.length });
    }
    if (path === 'works/category-order' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '標籤排序資料格式錯誤' }, 400); }
      const category = typeof body.category === 'string' ? body.category.trim().slice(0, 60) : '';
      if (!category || category === 'All' || !Array.isArray(body.order) || body.order.length > 500 || body.order.some(id => typeof id !== 'string')) return json({ error: '標籤排序資料無效' }, 400);
      const rows = await env.DB.prepare('SELECT id FROM works WHERE category = ?').bind(category).all();
      const existing = new Set((rows.results || []).map(row => row.id));
      const cfg = await settings(env);
      cfg.workCategoryOrders = cfg.workCategoryOrders && typeof cfg.workCategoryOrders === 'object' ? cfg.workCategoryOrders : {};
      const valid = [...new Set(body.order.filter(id => existing.has(id)))];
      for (const id of existing) if (!valid.includes(id)) valid.push(id);
      cfg.workCategoryOrders[category] = valid;
      await saveSettings(env, cfg);
      return json({ ok: true, count: valid.length });
    }
    if (path === 'works/reorder' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      let body; try { body = await request.json(); } catch { return json({ error: '排序資料格式錯誤' }, 400); }
      if (!Array.isArray(body.order) || body.order.length > 500 || body.order.some(id => typeof id !== 'string')) return json({ error: '排序資料無效' }, 400);
      const rows = await env.DB.prepare('SELECT id FROM works').all();
      const existing = (rows.results || []).map(row => row.id); const valid = [...new Set(body.order.filter(id => existing.includes(id)))];
      for (const id of existing) if (!valid.includes(id)) valid.push(id);
      const cfg = await settings(env); cfg.workOrder = valid;
      await saveSettings(env, cfg);
      return json({ ok: true });
    }
    if (path === 'works' && request.method === 'POST') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      const form = await request.formData();
      const imageFile = form.get('imageFile'), sourceImageUrl = imageUrl(form.get('imageUrl'));
      if (!(imageFile && typeof imageFile.arrayBuffer === 'function' && imageFile.size) && !sourceImageUrl) return json({ error: '請選擇要上傳的圖片。' }, 400);
      let uploadedImage;
      try { uploadedImage = imageFile && typeof imageFile.arrayBuffer === 'function' && imageFile.size ? await uploadImageFileToGetPronto(imageFile, env) : await uploadImageToGetPronto(sourceImageUrl, env); }
      catch (error) { return json({ error: error.message || '圖片上傳到 Get Pronto 失敗。' }, 502); }
      const img = uploadedImage.url;
      const id = crypto.randomUUID(); const category = String(form.get('category') || 'Unsorted').trim().slice(0, 60) || 'Unsorted';
      const clampVisual = (value, fallback, min, max) => Math.max(min, Math.min(max, Number.isFinite(Number(value)) ? Number(value) : fallback));
      const cropFilter = ['original','cream','soft','pink','vintage','mono','honey','peach','lavender','mint','sky','rosewood','film','dream'].includes(form.get('cropFilter')) ? form.get('cropFilter') : 'original';
      const cropColor = cleanImageColor(form.get('cropColor'));
      const visual = { cropX: clampVisual(form.get('cropX'),50,0,100), cropY: clampVisual(form.get('cropY'),50,0,100), cropScale: clampVisual(form.get('cropScale'),1,1,3), cropFilter, cropColor, description: String(form.get('description') || '').trim().slice(0,1500), credits: String(form.get('credits') || '').trim().slice(0,300) };
      await env.DB.prepare('INSERT INTO works (id, title, category, ratio, image_key, created_at) VALUES (?, ?, ?, ?, ?, ?)').bind(id, String(form.get('title') || '').slice(0, 120), category, ['1 / 1', '4 / 5', '5 / 4', '3 / 4', '4 / 3', '2 / 3', '3 / 2', '16 / 9', '9 / 16'].includes(form.get('ratio')) ? form.get('ratio') : '1 / 1', img, Date.now()).run();
      const cfg = await settings(env); cfg.workVisuals = cfg.workVisuals && typeof cfg.workVisuals === 'object' ? cfg.workVisuals : {}; cfg.workVisuals[id] = visual; cfg.workImageAssets = cfg.workImageAssets && typeof cfg.workImageAssets === 'object' ? cfg.workImageAssets : {}; cfg.workImageAssets[id] = { fileId: uploadedImage.fileId, previewUrl: uploadedImage.previewUrl }; if (!cfg.categories.includes(category)) cfg.categories.push(category); const currentRows = await env.DB.prepare('SELECT id FROM works ORDER BY created_at DESC').all(); const currentIds = (currentRows.results || []).map(row => row.id); const previousOrder = Array.isArray(cfg.workOrder) ? cfg.workOrder : []; cfg.workOrder = [id, ...previousOrder.filter(workId => workId !== id && currentIds.includes(workId)), ...currentIds.filter(workId => workId !== id && !previousOrder.includes(workId))]; await saveSettings(env, cfg);
      return json({ ok: true, id });
    }
    if (path === 'works' && request.method === 'PUT') {
      const denied = await requireAdmin(request, env); if (denied) return denied;
      const id = url.searchParams.get('id'); if (!id) return json({ error: '缺少作品編號' }, 400);
      const row = await env.DB.prepare('SELECT image_key, category FROM works WHERE id = ?').bind(id).first(); if (!row) return json({ error: '找不到這件作品' }, 404);
      const form = await request.formData();
      const title = String(form.get('title') || '').slice(0, 120);
      const category = form.has('category') ? (String(form.get('category') || row.category || 'Unsorted').trim().slice(0, 60) || row.category || 'Unsorted') : row.category;
      const ratio = ['1 / 1', '4 / 5', '5 / 4', '3 / 4', '4 / 3', '2 / 3', '3 / 2', '16 / 9', '9 / 16'].includes(form.get('ratio')) ? form.get('ratio') : '1 / 1';
      const newUrlRaw = String(form.get('imageUrl') || '').trim(), imageFile = form.get('imageFile');
      let uploadedImage = null;
      if (imageFile && typeof imageFile.arrayBuffer === 'function' && imageFile.size) {
        try { uploadedImage = await uploadImageFileToGetPronto(imageFile, env); }
        catch (error) { return json({ error: error.message || '圖片上傳到 Get Pronto 失敗。' }, 502); }
      } else if (newUrlRaw) {
        const sourceImageUrl = imageUrl(newUrlRaw);
        if (!sourceImageUrl) return json({ error: '圖片網址無效。' }, 400);
        try { uploadedImage = await uploadImageToGetPronto(sourceImageUrl, env); }
        catch (error) { return json({ error: error.message || '圖片上傳到 Get Pronto 失敗。' }, 502); }
      }
      const imageKey = uploadedImage ? uploadedImage.url : row.image_key;
      await env.DB.prepare('UPDATE works SET title = ?, category = ?, ratio = ?, image_key = ? WHERE id = ?').bind(title, category, ratio, imageKey, id).run();
      const clampVisual = (value, fallback, min, max) => Math.max(min, Math.min(max, Number.isFinite(Number(value)) ? Number(value) : fallback));
      const filter = ['original','cream','soft','pink','vintage','mono','honey','peach','lavender','mint','sky','rosewood','film','dream'].includes(form.get('cropFilter')) ? form.get('cropFilter') : 'original';
      const cropColor = cleanImageColor(form.get('cropColor'));
      const cfg = await settings(env); cfg.workVisuals = cfg.workVisuals && typeof cfg.workVisuals === 'object' ? cfg.workVisuals : {}; cfg.workVisuals[id] = { cropX: clampVisual(form.get('cropX'),50,0,100), cropY: clampVisual(form.get('cropY'),50,0,100), cropScale: clampVisual(form.get('cropScale'),1,1,3), cropFilter: filter, cropColor, description: String(form.get('description') || '').trim().slice(0,1500), credits: String(form.get('credits') || '').trim().slice(0,300) }; if (uploadedImage) { cfg.workImageAssets = cfg.workImageAssets && typeof cfg.workImageAssets === 'object' ? cfg.workImageAssets : {}; const previousAsset = cfg.workImageAssets[id]; cfg.workImageAssets[id] = { fileId: uploadedImage.fileId, previewUrl: uploadedImage.previewUrl }; if (previousAsset?.fileId) await deleteGetProntoFile(previousAsset.fileId, env); } if (!cfg.categories.includes(category)) cfg.categories.push(category); await saveSettings(env, cfg);
      return json({ ok: true });
    }
    if (path === 'works' && request.method === 'DELETE') {
      const denied = await requireAdmin(request, env);
      if (denied) return denied;

      const id = url.searchParams.get('id');
      if (!id) return json({ error: '缺少作品編號' }, 400);

      const row = await env.DB.prepare('SELECT id FROM works WHERE id = ?').bind(id).first();
      if (row) {
        const cfg = await settings(env);
        const imageAsset = cfg.workImageAssets && cfg.workImageAssets[id];
        if (imageAsset?.fileId) {
          try { await deleteGetProntoFile(imageAsset.fileId, env); }
          catch (error) { return json({ error: error.message || 'Get Pronto 圖片刪除失敗，作品尚未刪除。' }, 502); }
        }
        await env.DB.prepare('DELETE FROM work_likes WHERE work_id = ?').bind(id).run();
        await env.DB.prepare('DELETE FROM works WHERE id = ?').bind(id).run();

        cfg.workOrder = (Array.isArray(cfg.workOrder) ? cfg.workOrder : [])
          .filter(workId => workId !== id);
        cfg.homeWorkOrder = (Array.isArray(cfg.homeWorkOrder) ? cfg.homeWorkOrder : []).filter(workId => workId !== id);

        if (cfg.workVisuals && typeof cfg.workVisuals === 'object') delete cfg.workVisuals[id];
        if (cfg.workImageAssets && typeof cfg.workImageAssets === 'object') delete cfg.workImageAssets[id];

        await saveSettings(env, cfg);
      }

      return json({ ok: true });
    }
    // Compatibility endpoint for old R2-based image records only. New images use direct HTTPS URLs.
    if (path.startsWith('image/') && request.method === 'GET') {
      const key = decodeURIComponent(path.slice(6));
      if (!/^(works|avatars)\/[a-f0-9-]+$/.test(key)) return new Response('Not found', { status: 404 });
      if (!env.ARCHIVE_BUCKET) return new Response('此為舊版 R2 圖片，尚未連接舊圖片空間。', { status: 503 });
      const obj = await env.ARCHIVE_BUCKET.get(key); if (!obj) return new Response('Not found', { status: 404 });
      return new Response(obj.body, { headers: { 'content-type': obj.httpMetadata?.contentType || 'application/octet-stream', 'cache-control': 'public, max-age=86400', 'x-content-type-options': 'nosniff' } });
    }
    return json({ error: '找不到這個 API' }, 404);
  } catch (error) {
    // Keep internal exception details out of public responses. Check Pages Functions logs for diagnostics.
    return json({ error: '伺服器暫時忙碌，請稍後再試。' }, 500);
  }
}