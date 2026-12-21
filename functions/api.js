/*
 * Daily Report — Cloudflare Pages Function  (/api)
 * نسخة من api.php v1.7 شغالة على Workers + D1 + KV.
 *
 * قاعدة بيانات منفصلة لكل مدرسة: الـbinding (env.DB) هو اللي بيحدد المدرسة،
 * مش أي بارامتر في الطلب — فالتداخل بين المدارس مستحيل بالتصميم.
 *
 * الأكشنز: public_report, asset, ping, init, login, register, me, logout,
 *          state (GET/POST), change_password, public_link, staff_*
 */

const JSON_CT = 'application/json; charset=utf-8';
const SESSION_DAYS = 60;

function j(obj, status = 200, headers = {}) {
  return new Response(JSON.stringify(obj), {
    status,
    headers: {
      'content-type': JSON_CT,
      'cache-control': 'no-store',
      'x-content-type-options': 'nosniff',
      ...headers
    }
  });
}
const ok = (o = {}) => j({ ok: true, ...o });
const fail = (error, status = 200, extra = {}) => j({ ok: false, error, ...extra }, status);

/* ---------- أدوات عامة ---------- */
const now = () => Math.floor(Date.now() / 1000);
const enc = new TextEncoder();

function randHex(n) {
  const b = crypto.getRandomValues(new Uint8Array(n));
  return Array.from(b, x => x.toString(16).padStart(2, '0')).join('');
}
function b64(bytes) {
  let s = '';
  const u = new Uint8Array(bytes);
  for (let i = 0; i < u.length; i++) s += String.fromCharCode(u[i]);
  return btoa(s);
}
function ub64(str) {
  const bin = atob(str);
  const u = new Uint8Array(bin.length);
  for (let i = 0; i < bin.length; i++) u[i] = bin.charCodeAt(i);
  return u;
}
async function pbkdf2(pw, salt, iterations) {
  const key = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations, hash: 'SHA-256' }, key, 256);
  return new Uint8Array(bits);
}
async function hashPassword(pw) {
  const salt = crypto.getRandomValues(new Uint8Array(16));
  const bits = await pbkdf2(pw, salt, 150000);
  return 'pbkdf2$150000$' + b64(salt) + '$' + b64(bits);
}
async function verifyPassword(pw, stored) {
  const parts = String(stored || '').split('$');
  if (parts.length !== 4 || parts[0] !== 'pbkdf2') return false; // bcrypt القديم مش مدعوم
  const iter = parseInt(parts[1], 10) || 150000;
  const bits = await pbkdf2(pw, ub64(parts[2]), iter);
  return b64(bits) === parts[3];
}
function todayISO() {
  return new Date().toLocaleDateString('en-CA', { timeZone: 'Africa/Cairo' });
}
function getCookie(req, name) {
  const raw = req.headers.get('cookie') || '';
  for (const part of raw.split(';')) {
    const i = part.indexOf('=');
    if (i < 0) continue;
    if (part.slice(0, i).trim() === name) return decodeURIComponent(part.slice(i + 1).trim());
  }
  return '';
}
function sessionCookie(sid, maxAge) {
  let v = 'drsid=' + (sid ? encodeURIComponent(sid) : '') + '; Path=/; HttpOnly; SameSite=Lax';
  if (maxAge > 0) v += '; Max-Age=' + maxAge;
  else v += '; Max-Age=0; Expires=Thu, 01 Jan 1970 00:00:00 GMT';
  return v + '; Secure';
}
async function readBody(req) {
  try {
    const t = await req.text();
    const v = JSON.parse(t || '{}');
    return v && typeof v === 'object' ? v : {};
  } catch (e) {
    return {};
  }
}

/* ---------- الصلاحيات (نفس منطق api.php) ---------- */
const teacherPerms = () => ({ editor: true, archive: false, manage: false, settings: false });
const managerPerms = () => ({ editor: true, archive: true, manage: true, settings: true });
const adminPerms = () => ({ editor: true, archive: true, manage: true, settings: true, users: true });
function parsePerms(u) {
  try {
    const p = JSON.parse(u.perms || '{}');
    return p && typeof p === 'object' ? p : {};
  } catch (e) {
    return {};
  }
}
function userLevel(u) {
  if (u.role === 'owner') return 'owner';
  const p = parsePerms(u);
  if (p.users) return 'admin';
  if (p.archive || p.manage || p.settings) return 'manager';
  return 'teacher';
}
function levelPerms(l) {
  return l === 'admin' ? adminPerms() : l === 'manager' ? managerPerms() : teacherPerms();
}
function effPerms(u) {
  return userLevel(u) === 'owner' ? managerPerms() : levelPerms(userLevel(u));
}
function cleanLevel(v) {
  return v === 'admin' || v === 'manager' ? v : 'teacher';
}
const ownerIdOf = u => (u.role === 'owner' ? Number(u.id) : Number(u.owner_id));
const validUsername = s => /^[A-Za-z0-9._-]{3,32}$/.test(String(s || ''));
const pwOk = p => typeof p === 'string' && p.length >= 6;

function userPayload(u) {
  const lvl = userLevel(u);
  return {
    ok: true,
    role: u.role,
    is_owner: u.role === 'owner',
    perms: effPerms(u),
    level: lvl,
    display: u.role === 'owner' ? u.email : u.username,
    email: u.email || '',
    username: u.username || null
  };
}

/* ---------- الجلسات ---------- */
const USER_COLS = 'u.id, u.role, u.email, u.username, u.owner_id, u.hash, u.perms, u.active, s.exp AS exp';
async function currentUser(env, req) {
  const sid = getCookie(req, 'drsid');
  if (!sid || !/^[a-f0-9]{48}$/.test(sid)) return null;
  const row = await env.DB.prepare(
    'SELECT ' + USER_COLS + ' FROM sessions s JOIN users u ON u.id = s.uid WHERE s.sid = ?'
  ).bind(sid).first();
  if (!row) return null;
  if (Number(row.exp) < now()) return null;
  if (row.role !== 'owner' && !Number(row.active)) return null;
  return row;
}
async function newSession(env, uid) {
  const sid = randHex(24);
  const t = now();
  await env.DB.prepare('DELETE FROM sessions WHERE exp < ?').bind(t).run();
  await env.DB.prepare('INSERT INTO sessions (sid, uid, exp) VALUES (?, ?, ?)')
    .bind(sid, Number(uid), t + SESSION_DAYS * 86400).run();
  return sid;
}
async function findUserByIdent(env, ident) {
  const v = String(ident || '').trim().toLowerCase();
  if (!v) return null;
  return env.DB.prepare(
    'SELECT id, role, email, username, owner_id, hash, perms, active FROM users WHERE lower(email) = ? OR lower(username) = ? LIMIT 1'
  ).bind(v, v).first();
}
async function findUserById(env, id) {
  return env.DB.prepare(
    'SELECT id, role, email, username, owner_id, hash, perms, active FROM users WHERE id = ?'
  ).bind(Number(id)).first();
}

/* ---------- الصور (اللوجو + شعار المطوّر) خارج صفوف D1 ---------- */
const IMAGE_FIELDS = { logo: 'logo', creditLogo: 'credit' };

async function externalizeImages(env, settings) {
  if (!settings || typeof settings !== 'object') return settings;
  for (const field of Object.keys(IMAGE_FIELDS)) {
    const v = settings[field];
    if (typeof v !== 'string' || v.indexOf('data:image/') !== 0) continue;
    const m = v.match(/^data:(image\/[a-z0-9.+-]+);base64,(.+)$/i);
    if (!m) continue;
    if (!env.MEDIA) {
      throw new Error('KV_ASSETS_MISSING');
    }
    let bytes;
    try {
      const bin = atob(m[2]);
      bytes = new Uint8Array(bin.length);
      for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    } catch (e) {
      continue;
    }
    await env.MEDIA.put('img:' + IMAGE_FIELDS[field], bytes, { metadata: { mime: m[1] } });
    settings[field] = '/api?action=asset&name=' + IMAGE_FIELDS[field] + '&v=' + Date.now();
  }
  return settings;
}

async function serveAsset(env, name, url) {
  const key = 'img:' + (name === 'credit' ? 'credit' : 'logo');
  if (env.MEDIA) {
    const got = await env.MEDIA.getWithMetadata(key, 'arrayBuffer');
    if (got && got.value) {
      const mime = (got.metadata && got.metadata.mime) || 'image/png';
      return new Response(got.value, {
        headers: {
          'content-type': mime,
          'cache-control': 'public, max-age=300',
          'x-content-type-options': 'nosniff'
        }
      });
    }
  }
  // بديل: الملف الستاتيك اللي جنب الصفحة
  const fallback = new URL(url.origin + '/' + (key === 'img:credit' ? 'credit.png' : 'logo.png'));
  return Response.redirect(fallback.toString(), 302);
}

/* ---------- البحث عن تقرير ---------- */
function findReport(reports, cls, grade, date) {
  if (!Array.isArray(reports)) return null;
  let best = null;
  for (const r of reports) {
    if (!r || typeof r !== 'object' || r.className !== cls) continue;
    if (grade && r.gradeName && r.gradeName !== grade) continue;
    if (date) {
      if (r.date === date) return r;
      continue;
    }
    if (best === null || (r.date || '') > (best.date || '')) best = r;
  }
  return best;
}

/* ---------- صفحة التهيئة الأولى ---------- */
function initPage(msg) {
  const html = '<!doctype html><html lang="ar" dir="rtl"><meta charset="utf-8">'
    + '<meta name="viewport" content="width=device-width,initial-scale=1">'
    + '<title>تهيئة Daily Report</title>'
    + '<style>body{font:16px system-ui,Segoe UI,Tahoma,sans-serif;background:#f2f5fa;margin:0;padding:24px;color:#16294d}'
    + '.card{max-width:420px;margin:40px auto;background:#fff;border-radius:16px;padding:22px;box-shadow:0 10px 30px rgba(20,40,80,.12);border-top:5px solid #b8912f}'
    + 'h1{font-size:20px;margin:0 0 6px}p{color:#555;font-size:14px;line-height:1.7}'
    + 'label{display:block;margin:12px 0 4px;font-weight:600;font-size:14px}'
    + 'input{width:100%;padding:10px 12px;border:1.5px solid #cdd6e4;border-radius:10px;font:inherit;box-sizing:border-box}'
    + 'button{margin-top:16px;width:100%;padding:12px;border:0;border-radius:10px;background:#16294d;color:#fff;font:inherit;font-weight:700;cursor:pointer}'
    + '.err{color:#a11;font-size:14px;margin-top:10px}</style>'
    + '<div class="card"><h1>تهيئة حساب المالك</h1>'
    + '<p>اكتب كلمة سر جديدة لحساب المالك على النسخة الجديدة. الحساب: <b>mr.oct.1987@gmail.com</b></p>'
    + (msg ? '<div class="err">' + msg + '</div>' : '')
    + '<form method="post" action="/api?action=init">'
    + '<label for="p1">كلمة السر</label><input id="p1" name="password" type="password" minlength="6" required>'
    + '<label for="p2">تأكيد كلمة السر</label><input id="p2" name="password2" type="password" minlength="6" required>'
    + '<button type="submit">حفظ ودخول</button></form></div></html>';
  return new Response(html, { headers: { 'content-type': 'text/html; charset=utf-8', 'cache-control': 'no-store' } });
}

/* ---------- الراوتر ---------- */
export async function onRequest(context) {
  const { request, env } = context;
  const url = new URL(request.url);
  const action = url.searchParams.get('action') || '';
  const method = request.method;

  if (!env.DB) return fail('DB_MISSING', 500);

  /* -------- عام: قراءة فقط بدون دخول -------- */
  if (action === 'public_report') {
    const token = url.searchParams.get('token') || '';
    let date = url.searchParams.get('date') || '';
    if (!/^[a-f0-9]{16,64}$/.test(token)) return fail('INVALID_LINK');
    if (date && !/^\d{4}-\d{2}-\d{2}$/.test(date)) date = '';
    const link = await env.DB.prepare('SELECT token, owner_id, grade, class FROM links WHERE token = ?').bind(token).first();
    if (!link) return fail('INVALID_LINK');
    const st = await env.DB.prepare('SELECT settings, reports FROM states WHERE owner_id = ?').bind(Number(link.owner_id)).first();
    let settings = {};
    let reports = [];
    if (st) {
      try { settings = JSON.parse(st.settings || '{}') || {}; } catch (e) { settings = {}; }
      try { reports = JSON.parse(st.reports || '[]') || []; } catch (e) { reports = []; }
    }
    const pub = {};
    for (const k of ['school', 'admin', 'title', 'footer', 'creditText', 'creditLogo', 'creditPhone', 'headerStyle', 'theme', 'logo']) {
      if (settings[k] !== undefined) pub[k] = settings[k];
    }
    const rep = findReport(reports, link.class, link.grade, date);
    return ok({ today: todayISO(), link: { grade: link.grade, class: link.class }, settings: pub, report: rep || null });
  }

  if (action === 'asset') {
    return serveAsset(env, url.searchParams.get('name') || 'logo', url);
  }

  if (action === 'ping') {
    const r = await env.DB.prepare('SELECT count(*) AS users FROM users').first();
    return ok({ v: '2.0', runtime: 'workers', users: r ? r.users : 0 });
  }

  if (action === 'init') {
    const has = await env.DB.prepare("SELECT count(*) AS n FROM users WHERE hash LIKE 'pbkdf2$%'").first();
    if (has && Number(has.n) > 0) return fail('ALREADY_INITIALIZED', 403);
    if (method !== 'POST') return initPage('');
    let pw = '';
    let pw2 = '';
    const ctype = request.headers.get('content-type') || '';
    if (ctype.indexOf('application/json') >= 0) {
      const b = await readBody(request);
      pw = b.password || '';
      pw2 = b.password2 || '';
    } else {
      const fd = await request.formData();
      pw = String(fd.get('password') || '');
      pw2 = String(fd.get('password2') || '');
    }
    if (!pwOk(pw)) return initPage('كلمة السر ٦ أحرف على الأقل.');
    if (pw !== pw2) return initPage('كلمتا السر مش متطابقتين.');
    const owner = await env.DB.prepare("SELECT id FROM users WHERE role = 'owner' ORDER BY id LIMIT 1").first();
    if (!owner) return initPage('مفيش حساب مالك في القاعدة — استورد البيانات الأول.');
    const hash = await hashPassword(pw);
    await env.DB.prepare('UPDATE users SET hash = ? WHERE id = ?').bind(hash, Number(owner.id)).run();
    const sid = await newSession(env, owner.id);
    return new Response(null, {
      status: 303,
      headers: { location: '/', 'set-cookie': sessionCookie(sid, SESSION_DAYS * 86400) }
    });
  }

  if (action === 'register' || action === 'login') {
    if (method !== 'POST') return fail('METHOD', 405);
    const b = await readBody(request);
    if (action === 'register') {
      const email = String(b.email || '').trim().toLowerCase();
      const pass = b.password || '';
      if (!/^[^@\s]+@[^@\s]+\.[^@\s]+$/.test(email)) return fail('BAD_EMAIL');
      if (!pwOk(pass)) return fail('SHORT_PASSWORD');
      if (await findUserByIdent(env, email)) return fail('EMAIL_EXISTS');
      const cnt = await env.DB.prepare('SELECT count(*) AS n FROM users').first();
      if (cnt && Number(cnt.n) > 0) return fail('REGISTER_CLOSED');
      const id = now();
      const hash = await hashPassword(pass);
      await env.DB.prepare(
        "INSERT INTO users (id, role, email, username, owner_id, hash, perms, active, created) VALUES (?, 'owner', ?, NULL, ?, ?, ?, 1, ?)"
      ).bind(id, email, id, hash, JSON.stringify(teacherPerms()), now()).run();
      const sid = await newSession(env, id);
      const u = await findUserById(env, id);
      return j(userPayload(u), 200, { 'set-cookie': sessionCookie(sid, SESSION_DAYS * 86400) });
    }
    const ident = b.identifier || '';
    const pass = b.password || '';
    const u = await findUserByIdent(env, ident);
    if (!u) return fail('WRONG_PASSWORD');
    if (!(await verifyPassword(String(pass), u.hash))) return fail('WRONG_PASSWORD');
    if (u.role !== 'owner' && !Number(u.active)) return fail('SUSPENDED');
    const sid = await newSession(env, u.id);
    return j(userPayload(u), 200, { 'set-cookie': sessionCookie(sid, SESSION_DAYS * 86400) });
  }

  /* -------- كل اللي تحت محتاج دخول -------- */
  const u = await currentUser(env, request);
  if (!u) return fail('NOT_LOGGED_IN', 401);
  const perms = effPerms(u);
  const oid = ownerIdOf(u);
  const isOwner = u.role === 'owner';
  const lvl = userLevel(u);
  const canUsers = isOwner || lvl === 'admin';

  if (action === 'me') return j(userPayload(u));

  if (action === 'logout') {
    const sid = getCookie(request, 'drsid');
    if (sid) await env.DB.prepare('DELETE FROM sessions WHERE sid = ?').bind(sid).run();
    return j({ ok: true }, 200, { 'set-cookie': sessionCookie('', 0) });
  }

  if (action === 'state') {
    if (method === 'POST') {
      const b = await readBody(request);
      const need = { settings: 'settings', structure: 'manage', reports: 'editor', drafts: 'editor' };
      for (const sec of Object.keys(need)) {
        if (Object.prototype.hasOwnProperty.call(b, sec) && !perms[need[sec]]) {
          return fail('FORBIDDEN', 403, { section: sec });
        }
      }
      let settings = b.settings;
      if (Object.prototype.hasOwnProperty.call(b, 'settings')) {
        try {
          settings = await externalizeImages(env, settings);
        } catch (e) {
          return fail(e.message || 'SETTINGS_ERROR', 413);
        }
        const size = JSON.stringify(settings || {}).length;
        if (size > 900000) return fail('SETTINGS_TOO_LARGE', 413, { bytes: size });
      }
      const cur = await env.DB.prepare('SELECT settings, structure, reports, drafts FROM states WHERE owner_id = ?').bind(oid).first();
      const has = k => Object.prototype.hasOwnProperty.call(b, k);
      const arr = v => { try { const x = JSON.parse(v); return Array.isArray(x) ? x : []; } catch (e) { return []; } };
      const obj = v => { try { const x = JSON.parse(v); return x && typeof x === 'object' && !Array.isArray(x) ? x : {}; } catch (e) { return {}; } };

      const next = {
        settings: has('settings') ? JSON.stringify(settings || {}) : (cur ? cur.settings : null),
        structure: has('structure') ? JSON.stringify(b.structure || []) : (cur ? cur.structure : null),
        reports: cur ? cur.reports : null,
        drafts: cur ? cur.drafts : null
      };

      /* التقارير بتتدمج مفتاح-مفتاح (فصل|تاريخ) بالأحدث: مدرس على جهاز
         بقاله شوية مفتوح مش بيمسح شغل مدرس تاني. الحذف صريح عبر deleted. */
      if (has('reports')) {
        const stored = arr(cur && cur.reports);
        const incoming = Array.isArray(b.reports) ? b.reports : [];
        const removed = Array.isArray(b.deleted) ? b.deleted : [];
        const map = new Map();
        for (const r of stored) if (r && r.className) map.set(r.className + '|' + r.date, r);
        for (const d of removed) if (d && d.className) map.delete(d.className + '|' + d.date);
        for (const r of incoming) {
          if (!r || !r.className) continue;
          const k = r.className + '|' + r.date;
          const old = map.get(k);
          if (!old || (Number(r.savedAt) || 0) >= (Number(old.savedAt) || 0)) map.set(k, r);
        }
        next.reports = JSON.stringify(Array.from(map.values()));
      }

      /* المسودات: اتحاد — مسودة مدرس على جهاز مش بتتمسح بمزامنة جهاز تاني */
      if (has('drafts')) {
        const storedD = obj(cur && cur.drafts);
        const incomingD = b.drafts && typeof b.drafts === 'object' && !Array.isArray(b.drafts) ? b.drafts : {};
        next.drafts = JSON.stringify(Object.assign({}, storedD, incomingD));
      }

      const t = now();
      await env.DB.prepare(
        'INSERT INTO states (owner_id, settings, structure, reports, drafts, updated_at) VALUES (?, ?, ?, ?, ?, ?) '
        + 'ON CONFLICT(owner_id) DO UPDATE SET settings = excluded.settings, structure = excluded.structure, '
        + 'reports = excluded.reports, drafts = excluded.drafts, updated_at = excluded.updated_at'
      ).bind(oid, next.settings, next.structure, next.reports, next.drafts, t).run();
      return ok({ updated_at: t });
    }
    const st = await env.DB.prepare('SELECT settings, structure, reports, drafts, updated_at FROM states WHERE owner_id = ?').bind(oid).first();
    if (!st) return ok({ empty: true });
    const parse = (v, fb) => {
      try { const x = JSON.parse(v); return x == null ? fb : x; } catch (e) { return fb; }
    };
    return ok({
      empty: false,
      updated_at: Number(st.updated_at || 0),
      settings: parse(st.settings, null),
      structure: parse(st.structure, null),
      reports: parse(st.reports, null),
      drafts: parse(st.drafts, null)
    });
  }

  if (action === 'change_password') {
    const b = await readBody(request);
    const cur = b.current_password || '';
    const nw = b.password || '';
    if (!pwOk(nw)) return fail('SHORT_PASSWORD');
    const fresh = await findUserById(env, u.id);
    if (!fresh || !(await verifyPassword(String(cur), fresh.hash))) return fail('WRONG_PASSWORD');
    const hash = await hashPassword(nw);
    await env.DB.prepare('UPDATE users SET hash = ? WHERE id = ?').bind(hash, Number(u.id)).run();
    return ok();
  }

  if (action === 'public_link') {
    if (lvl === 'teacher') return fail('FORBIDDEN', 403);
    if (method !== 'POST') return fail('METHOD', 405);
    const b = await readBody(request);
    const grade = String(b.grade || '').trim();
    const cls = String(b.class || '').trim();
    if (!cls) return fail('BAD_INPUT');
    const ex = await env.DB.prepare(
      'SELECT token FROM links WHERE owner_id = ? AND class = ? AND grade = ?'
    ).bind(oid, cls, grade).first();
    if (ex) return ok({ token: ex.token });
    const token = randHex(12);
    await env.DB.prepare(
      'INSERT INTO links (token, owner_id, grade, class, created) VALUES (?, ?, ?, ?, ?)'
    ).bind(token, oid, grade, cls, now()).run();
    return ok({ token });
  }

  /* -------- إدارة الموظفين -------- */
  if (action.indexOf('staff_') === 0) {
    if (!canUsers) return fail('FORBIDDEN', 403);
    const b = await readBody(request);

    if (action === 'staff_list') {
      const rows = await env.DB.prepare(
        "SELECT id, username, perms, active FROM users WHERE role = 'staff' AND owner_id = ? ORDER BY id"
      ).bind(oid).all();
      const list = (rows.results || []).map(x => {
        const row = { id: Number(x.id), username: x.username, perms: parsePerms(x), active: Number(x.active) };
        return { ...row, level: userLevel({ role: 'staff', perms: x.perms }) };
      });
      return ok({ staff: list });
    }

    if (action === 'staff_add') {
      const un = String(b.username || '').trim().toLowerCase();
      const pw = b.password || '';
      if (!validUsername(un)) return fail('BAD_USERNAME');
      if (!pwOk(pw)) return fail('SHORT_PASSWORD');
      if (await findUserByIdent(env, un)) return fail('USER_EXISTS');
      const newLvl = cleanLevel(b.level || '');
      if (newLvl === 'admin' && !isOwner) return fail('FORBIDDEN', 403);
      const max = await env.DB.prepare('SELECT coalesce(max(id), 0) AS m FROM users').first();
      const id = Number(max.m) + 1;
      const hash = await hashPassword(pw);
      await env.DB.prepare(
        "INSERT INTO users (id, role, email, username, owner_id, hash, perms, active, created) VALUES (?, 'staff', NULL, ?, ?, ?, ?, 1, ?)"
      ).bind(id, un, oid, hash, JSON.stringify(levelPerms(newLvl)), now()).run();
      return ok({ id });
    }

    const target = await findUserById(env, b.id || 0);
    if (!target || target.role !== 'staff' || Number(target.owner_id) !== oid) return fail('NOT_FOUND', 404);
    if (!isOwner && (userLevel(target) === 'admin' || Number(target.id) === Number(u.id))) return fail('FORBIDDEN', 403);

    if (action === 'staff_toggle') {
      const active = b.active ? 1 : 0;
      await env.DB.prepare('UPDATE users SET active = ? WHERE id = ?').bind(active, Number(target.id)).run();
      if (!active) await env.DB.prepare('DELETE FROM sessions WHERE uid = ?').bind(Number(target.id)).run();
      return ok();
    }
    if (action === 'staff_perms') {
      const nl = cleanLevel(b.level || '');
      if (nl === 'admin' && !isOwner) return fail('FORBIDDEN', 403);
      await env.DB.prepare('UPDATE users SET perms = ? WHERE id = ?')
        .bind(JSON.stringify(levelPerms(nl)), Number(target.id)).run();
      return ok();
    }
    if (action === 'staff_password') {
      const pw = b.password || '';
      if (!pwOk(pw)) return fail('SHORT_PASSWORD');
      const hash = await hashPassword(pw);
      await env.DB.prepare('UPDATE users SET hash = ? WHERE id = ?').bind(hash, Number(target.id)).run();
      return ok();
    }
    if (action === 'staff_delete') {
      await env.DB.prepare('DELETE FROM sessions WHERE uid = ?').bind(Number(target.id)).run();
      await env.DB.prepare('DELETE FROM users WHERE id = ?').bind(Number(target.id)).run();
      return ok();
    }
    return fail('UNKNOWN_ACTION', 404);
  }

  return fail('UNKNOWN_ACTION', 404);
}
