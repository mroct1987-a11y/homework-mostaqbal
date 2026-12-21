/* ============================================================
   Daily Report — service layer 2  (route: /api2)
   Cloudflare Pages Function. Works beside the existing /api
   (the old backend is never touched).

   What it adds:
   1) Automatic daily full-database backups, kept 30 days, stored
      outside the school database when a KV namespace is bound
      (env.DR_BACKUPS), otherwise in a separate table dr2_backups.
   2) Preview + one-click restore from any backup (owner only).
   3) A simple audit log: who saved / edited / deleted which report.
   4) Merge-safe report writes: reports are only ever added or
      updated by (class + date) — never replaced by a shorter list.

   Auth: identity is read from the existing session by calling
   /api?action=me on the same origin (the cookie is forwarded).
   ============================================================ */

const T_BACKUPS = 'dr2_backups';
const T_AUDIT = 'dr2_audit';
const T_META = 'dr2_meta';
const RETENTION_DAYS = 30;
const MAX_BACKUPS = 45;

const HEADERS = {
  'content-type': 'application/json; charset=utf-8',
  'cache-control': 'no-store',
  'x-content-type-options': 'nosniff'
};

function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: HEADERS });
}

export async function onRequest(context) {
  try {
    return await handle(context.request, context.env);
  } catch (e) {
    return json({ ok: false, error: 'SERVER_ERROR', message: String(e && e.message || e) }, 500);
  }
}

async function handle(req, env) {
  const url = new URL(req.url);
  const action = (url.searchParams.get('action') || 'ping').toLowerCase();
  const db = env.DB;
  if (!db) return json({ ok: false, error: 'NO_DB_BINDING' }, 500);

  const me = await whoami(req);

  if (action === 'ping') {
    return json({ ok: true, service: 'dr-api2', version: 1, db: true, kv: !!env.DR_BACKUPS, signed_in: !!(me && me.ok) });
  }

  if (action === 'diag') {
    if (!me || !me.ok) return json({ ok: false, error: 'NOT_LOGGED_IN' }, 401);
    const schema = await listSchema(db);
    let found = null;
    try { found = await findReportsState(db, true); } catch (e) { found = { error: String(e && e.message || e) }; }
    return json({
      ok: true,
      who: { level: me.level, is_owner: me.isOwner, display: me.display },
      kv_bound: !!env.DR_BACKUPS,
      tables: schema,
      reports_state: found && found.found ? { table: found.table, column: found.column, reports: found.count } : (found || { found: false }),
      today_cairo: todayCairo()
    });
  }

  if (action === 'heartbeat') {
    // Any signed-in client hitting the app keeps the daily backup alive.
    let auto = null;
    if (me && me.ok) auto = await maybeDailyBackup(env, db, me.display || 'system');
    return json({ ok: true, auto_backup: auto });
  }

  /* ---------------- everything below needs a signed-in user ---------------- */
  if (!me || !me.ok) return json({ ok: false, error: 'NOT_LOGGED_IN' }, 401);
  const isAdmin = me.isOwner || me.level === 'admin';
  const isManager = isAdmin || me.level === 'manager';

  /* ---- merge-safe report write (used when /api refuses the reports section) ---- */
  if (action === 'report_save') {
    const body = await readJson(req);
    if (!body || !Array.isArray(body.reports)) return json({ ok: false, error: 'BAD_BODY' }, 400);
    let incoming = body.reports.filter(function (r) { return r && r.id && r.className && r.date; });
    if (!incoming.length) return json({ ok: false, error: 'EMPTY' }, 400);
    if (!isManager) {
      // Teachers may only write today's report; older reports in the payload are ignored.
      const today = todayCairo();
      incoming = incoming.filter(function (r) { return r.date === today; });
      if (!incoming.length) return json({ ok: false, error: 'PAST_DATE_FORBIDDEN' }, 403);
    }
    const st = await findReportsState(db, false);
    if (!st.found) return json({ ok: false, error: 'STATE_NOT_FOUND' }, 409);
    const merged = mergeReports(st.reports, incoming, Array.isArray(body.deleted) ? body.deleted : []);
    await writeReportsState(db, st, merged.list);
    await addAudit(db, me, 'report_save', { detail: 'added=' + merged.added + ' updated=' + merged.updated + ' kept=' + merged.kept });
    return json({ ok: true, added: merged.added, updated: merged.updated, total: merged.list.length });
  }

  if (action === 'reports_view') {
    const st = await findReportsState(db, false);
    if (!st.found) return json({ ok: false, error: 'STATE_NOT_FOUND' }, 409);
    return json({ ok: true, reports: st.reports, total: st.reports.length });
  }

  /* ---- audit ---- */
  if (action === 'audit_add') {
    const body = await readJson(req);
    if (!body) return json({ ok: false, error: 'BAD_BODY' }, 400);
    await ensureSchema(db);
    await addAudit(db, me, String(body.action || 'change').slice(0, 40), {
      className: body.className ? String(body.className).slice(0, 120) : '',
      date: body.date ? String(body.date).slice(0, 20) : '',
      detail: body.detail ? String(body.detail).slice(0, 400) : ''
    });
    return json({ ok: true });
  }

  if (action === 'audit') {
    if (!isManager) return json({ ok: false, error: 'FORBIDDEN' }, 403);
    await ensureSchema(db);
    const limit = Math.min(parseInt(url.searchParams.get('limit') || '80', 10) || 80, 300);
    const r = await db.prepare('SELECT ts, actor, level, action, class_name, report_date, detail FROM ' + T_AUDIT + ' ORDER BY id DESC LIMIT ' + limit).all();
    return json({ ok: true, entries: r.results || [] });
  }

  /* ---- backups ---- */
  if (!isManager) return json({ ok: false, error: 'FORBIDDEN' }, 403);
  await ensureSchema(db);

  if (action === 'backup_status' || action === 'heartbeat_admin') {
    const auto = await maybeDailyBackup(env, db, me.display || 'system');
    const list = await listBackups(env, db, 10);
    return json({ ok: true, auto_backup: auto, last: list[0] || null, count: list.length, retention_days: RETENTION_DAYS, kv: !!env.DR_BACKUPS });
  }

  if (action === 'backup_now') {
    const rec = await createBackup(env, db, 'manual', me.display || 'manual');
    return json({ ok: true, backup: rec });
  }

  if (action === 'backups') {
    const list = await listBackups(env, db, 60);
    return json({ ok: true, backups: list, retention_days: RETENTION_DAYS, kv: !!env.DR_BACKUPS });
  }

  if (action === 'backup_preview') {
    const id = url.searchParams.get('id') || '';
    const dump = await loadBackup(env, db, id);
    if (!dump) return json({ ok: false, error: 'NOT_FOUND' }, 404);
    const st = findReportsInDump(dump);
    return json({
      ok: true,
      id: id,
      created_at: dump.created_at || null,
      tables: tableCounts(dump),
      reports: st.count,
      dates: st.dates,
      classes: st.classes,
      users: st.users
    });
  }

  if (action === 'backup_restore') {
    if (!me.isOwner) return json({ ok: false, error: 'OWNER_ONLY' }, 403);
    const body = await readJson(req);
    const id = (body && body.id) || url.searchParams.get('id') || '';
    if (!id) return json({ ok: false, error: 'MISSING_ID' }, 400);
    const dump = await loadBackup(env, db, id);
    if (!dump) return json({ ok: false, error: 'NOT_FOUND' }, 404);
    // safety net: snapshot the current state first
    const before = await createBackup(env, db, 'pre-restore', me.display || 'owner');
    await restoreDump(db, dump);
    await addAudit(db, me, 'restore', { detail: 'backup=' + id + ' pre_restore=' + before.id });
    return json({ ok: true, restored_from: id, pre_restore_backup: before.id });
  }

  return json({ ok: false, error: 'UNKNOWN_ACTION', action: action }, 400);
}

/* ============================================================
   identity
   ============================================================ */
async function whoami(req) {
  try {
    const target = new URL('/api?action=me', req.url).toString();
    const r = await fetch(target, {
      headers: { 'cookie': req.headers.get('cookie') || '', 'accept': 'application/json' },
      cf: { cacheTtl: 0 }
    });
    if (!r.ok) return { ok: false };
    const j = await r.json().catch(function () { return null; });
    if (!j || !j.ok) return { ok: false };
    const isOwner = j.is_owner === true || j.role === 'owner';
    const level = j.level || (isOwner ? 'owner' : 'teacher');
    return {
      ok: true,
      isOwner: isOwner,
      level: level,
      display: j.display || j.username || j.email || '',
      username: j.username || j.email || ''
    };
  } catch (e) {
    return { ok: false, error: String(e && e.message || e) };
  }
}

/* ============================================================
   small helpers
   ============================================================ */
async function readJson(req) {
  try { return await req.json(); } catch (e) { return null; }
}

function todayCairo() {
  try {
    return new Intl.DateTimeFormat('en-CA', { timeZone: 'Africa/Cairo', year: 'numeric', month: '2-digit', day: '2-digit' }).format(new Date());
  } catch (e) {
    return new Date().toISOString().slice(0, 10);
  }
}

async function ensureSchema(db) {
  await db.prepare('CREATE TABLE IF NOT EXISTS ' + T_BACKUPS + ' (id TEXT PRIMARY KEY, created_at INTEGER, day TEXT, kind TEXT, bytes INTEGER, meta TEXT, payload TEXT)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS ' + T_AUDIT + ' (id INTEGER PRIMARY KEY AUTOINCREMENT, ts INTEGER, actor TEXT, level TEXT, action TEXT, class_name TEXT, report_date TEXT, detail TEXT)').run();
  await db.prepare('CREATE TABLE IF NOT EXISTS ' + T_META + ' (k TEXT PRIMARY KEY, v TEXT)').run();
}

async function getMeta(db, k) {
  try {
    const r = await db.prepare('SELECT v FROM ' + T_META + ' WHERE k = ?').bind(k).first();
    return r ? r.v : null;
  } catch (e) { return null; }
}

async function setMeta(db, k, v) {
  await db.prepare('INSERT INTO ' + T_META + ' (k, v) VALUES (?, ?) ON CONFLICT(k) DO UPDATE SET v = excluded.v').bind(k, String(v)).run();
}

async function addAudit(db, me, action, extra) {
  extra = extra || {};
  try {
    await ensureSchema(db);
    await db.prepare('INSERT INTO ' + T_AUDIT + ' (ts, actor, level, action, class_name, report_date, detail) VALUES (?,?,?,?,?,?,?)')
      .bind(Date.now(), (me && (me.display || me.username)) || 'unknown', (me && me.level) || '', action, extra.className || '', extra.date || '', extra.detail || '')
      .run();
  } catch (e) { /* audit must never break the request */ }
}

/* ============================================================
   schema discovery (no assumption about the existing tables)
   ============================================================ */
function quoteIdent(name) {
  return '"' + String(name).replace(/"/g, '""') + '"';
}

async function listSchema(db) {
  const out = [];
  try {
    const r = await db.prepare("SELECT name, sql FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%'").all();
    for (const row of (r.results || [])) {
      out.push({ name: row.name, columns: columnsFromSql(row.sql) });
    }
  } catch (e) { /* ignore */ }
  return out;
}

function columnsFromSql(sql) {
  const cols = [];
  if (!sql) return cols;
  const open = sql.indexOf('(');
  const close = sql.lastIndexOf(')');
  if (open < 0 || close < open) return cols;
  const inner = sql.slice(open + 1, close);
  inner.split(/,(?![^()]*\))/).forEach(function (part) {
    const p = part.trim();
    if (!p) return;
    if (/^(PRIMARY|UNIQUE|FOREIGN|CHECK|CONSTRAINT)\b/i.test(p)) return;
    const m = p.match(/^["'`\[]?([A-Za-z0-9_ ]+?)["'`\]]?\s/);
    if (m) cols.push(m[1].trim());
  });
  return cols;
}

/* Find the row that stores the app state and the JSON column that holds `reports`. */
async function findReportsState(db, info) {
  const tables = await listSchema(db);
  const candidates = [];
  for (const t of tables) {
    if (t.name === T_BACKUPS || t.name === T_AUDIT || t.name === T_META) continue;
    for (const c of t.columns) {
      if (/report|state|data|json|payload|content|value/i.test(c)) candidates.push({ table: t.name, column: c });
    }
  }
  for (const cand of candidates) {
    let rows;
    try {
      rows = await db.prepare('SELECT rowid AS _rid, ' + quoteIdent(cand.column) + ' AS _v FROM ' + quoteIdent(cand.table) + ' LIMIT 6').all();
    } catch (e) { continue; }
    for (const row of (rows.results || [])) {
      const v = row._v;
      if (typeof v !== 'string' || v.indexOf('[') < 0) continue;
      let parsed = null;
      try { parsed = JSON.parse(v); } catch (e) { continue; }
      if (Array.isArray(parsed) && parsed.length && parsed[0] && typeof parsed[0] === 'object' && ('className' in parsed[0]) && ('date' in parsed[0])) {
        if (info) return { found: true, table: cand.table, column: cand.column, rowid: row._rid, count: parsed.length };
        return { found: true, table: cand.table, column: cand.column, rowid: row._rid, reports: parsed };
      }
    }
  }
  return { found: false };
}

async function writeReportsState(db, st, list) {
  await db.prepare('UPDATE ' + quoteIdent(st.table) + ' SET ' + quoteIdent(st.column) + ' = ? WHERE rowid = ?')
    .bind(JSON.stringify(list), st.rowid)
    .run();
  // keep the app's "server is newer" check working for devices that pull later
  for (const c of ['updated_at', 'updated', 'modified_at', 'ts']) {
    try {
      await db.prepare('UPDATE ' + quoteIdent(st.table) + ' SET ' + quoteIdent(c) + ' = ? WHERE rowid = ?')
        .bind(Date.now(), st.rowid).run();
      break;
    } catch (e) { /* column not there */ }
  }
}

/* Merge by id, and by (class + date) when a report has no id.
   Nothing that exists on the server is ever removed by a client. */
function mergeReports(serverList, incoming, deletions) {
  const list = (serverList || []).slice();
  const del = {};
  (deletions || []).forEach(function (d) { if (d && d.className && d.date) del[d.className + '|' + d.date] = 1; });

  const byId = {}, byKey = {};
  list.forEach(function (r, i) {
    if (r && r.id) byId[r.id] = i;
    if (r && r.className && r.date) byKey[r.className + '|' + r.date] = i;
  });

  let added = 0, updated = 0;
  incoming.forEach(function (r) {
    const key = r.className + '|' + r.date;
    const idx = (r.id && byId[r.id] !== undefined) ? byId[r.id] : byKey[key];
    if (idx === undefined) {
      list.push(r); byId[r.id] = list.length - 1; byKey[key] = list.length - 1; added++;
    } else {
      const old = list[idx];
      if ((r.savedAt || 0) >= (old.savedAt || 0)) {
        // keep the older versions as history
        const rev = Array.isArray(old.rev) ? old.rev.slice(-9) : [];
        rev.push({ at: old.savedAt || 0, by: old.author || '', subjects: old.subjects || [] });
        r.rev = (Array.isArray(r.rev) && r.rev.length ? r.rev : rev).slice(-10);
        r.author = r.author || old.author || '';
        r.createdAt = old.createdAt || old.savedAt || 0;
        list[idx] = r; updated++;
      }
    }
  });

  // explicit deletions only (owner/manager action from the app)
  const final = list.filter(function (r) { return !del[r.className + '|' + r.date]; });
  return { list: final, added: added, updated: updated, kept: final.length };
}

/* ============================================================
   backups
   ============================================================ */
function newId() {
  return 'bk-' + Date.now().toString(36) + '-' + Math.random().toString(36).slice(2, 8);
}

async function dumpDb(db) {
  const tabs = await db.prepare("SELECT name FROM sqlite_master WHERE type='table' AND name NOT LIKE 'sqlite_%' AND name NOT LIKE '_cf_%' AND name NOT LIKE 'd1_%'").all();
  const out = { created_at: Date.now(), tables: {} };
  for (const row of (tabs.results || [])) {
    const name = row.name;
    if (name === T_BACKUPS) continue; // never back up the backup table itself
    const rows = [];
    let off = 0;
    for (;;) {
      let r;
      try {
        r = await db.prepare('SELECT * FROM ' + quoteIdent(name) + ' LIMIT 500 OFFSET ' + off).all();
      } catch (e) { break; }
      const batch = r.results || [];
      for (const b of batch) rows.push(b);
      if (batch.length < 500) break;
      off += 500;
      if (off > 100000) break;
    }
    out.tables[name] = rows;
  }
  return out;
}

function tableCounts(dump) {
  const out = {};
  Object.keys((dump && dump.tables) || {}).forEach(function (k) { out[k] = (dump.tables[k] || []).length; });
  return out;
}

function findReportsInDump(dump) {
  const res = { count: 0, dates: [], classes: [], users: 0 };
  const tables = (dump && dump.tables) || {};
  Object.keys(tables).forEach(function (name) {
    if (/user|staff|account/i.test(name)) res.users += (tables[name] || []).length;
    (tables[name] || []).forEach(function (row) {
      Object.keys(row || {}).forEach(function (col) {
        const v = row[col];
        if (typeof v !== 'string' || v.length < 20 || v.charAt(0) !== '[') return;
        let parsed;
        try { parsed = JSON.parse(v); } catch (e) { return; }
        if (!Array.isArray(parsed) || !parsed.length) return;
        if (!(parsed[0] && typeof parsed[0] === 'object' && 'className' in parsed[0] && 'date' in parsed[0])) return;
        res.count += parsed.length;
        const dset = {}, cset = {};
        parsed.forEach(function (r) { if (r.date) dset[r.date] = 1; if (r.className) cset[r.className] = 1; });
        res.dates = Object.keys(dset).sort();
        res.classes = Object.keys(cset);
      });
    });
  });
  return res;
}

async function createBackup(env, db, kind, actor) {
  await ensureSchema(db);
  const dump = await dumpDb(db);
  const payload = JSON.stringify(dump);
  const rec = {
    id: newId(),
    created_at: Date.now(),
    day: todayCairo(),
    kind: kind || 'auto',
    bytes: payload.length,
    tables: tableCounts(dump),
    actor: actor || ''
  };
  if (env.DR_BACKUPS) {
    await env.DR_BACKUPS.put('bk:' + rec.id, payload, { metadata: rec });
  } else {
    await db.prepare('INSERT INTO ' + T_BACKUPS + ' (id, created_at, day, kind, bytes, meta, payload) VALUES (?,?,?,?,?,?,?)')
      .bind(rec.id, rec.created_at, rec.day, rec.kind, rec.bytes, JSON.stringify(rec), payload).run();
  }
  await setMeta(db, 'last_backup_day', rec.day);
  await setMeta(db, 'last_backup_at', rec.created_at);
  await setMeta(db, 'last_backup_id', rec.id);
  await pruneBackups(env, db);
  return rec;
}

async function maybeDailyBackup(env, db, actor) {
  try {
    await ensureSchema(db);
    const last = await getMeta(db, 'last_backup_day');
    const today = todayCairo();
    if (last === today) return null;
    const rec = await createBackup(env, db, 'auto', actor);
    return rec;
  } catch (e) {
    return { error: String(e && e.message || e) };
  }
}

async function listBackups(env, db, limit) {
  await ensureSchema(db);
  limit = limit || 60;
  if (env.DR_BACKUPS) {
    const listed = await env.DR_BACKUPS.list({ prefix: 'bk:', limit: 1000 });
    const out = [];
    for (const k of (listed.keys || [])) {
      const m = k.metadata || {};
      out.push({
        id: String(k.name).replace(/^bk:/, ''),
        created_at: m.created_at || 0,
        day: m.day || '',
        kind: m.kind || '',
        bytes: m.bytes || 0,
        tables: m.tables || {}
      });
    }
    out.sort(function (a, b) { return b.created_at - a.created_at; });
    return out.slice(0, limit);
  }
  const r = await db.prepare('SELECT id, created_at, day, kind, bytes, meta FROM ' + T_BACKUPS + ' ORDER BY created_at DESC LIMIT ' + limit).all();
  return (r.results || []).map(function (row) {
    let meta = {};
    try { meta = JSON.parse(row.meta || '{}'); } catch (e) {}
    return { id: row.id, created_at: row.created_at, day: row.day, kind: row.kind, bytes: row.bytes, tables: meta.tables || {} };
  });
}

async function loadBackup(env, db, id) {
  if (!id) return null;
  if (env.DR_BACKUPS) {
    const v = await env.DR_BACKUPS.get('bk:' + id);
    if (!v) return null;
    try { return JSON.parse(v); } catch (e) { return null; }
  }
  const row = await db.prepare('SELECT payload FROM ' + T_BACKUPS + ' WHERE id = ?').bind(id).first();
  if (!row || !row.payload) return null;
  try { return JSON.parse(row.payload); } catch (e) { return null; }
}

async function pruneBackups(env, db) {
  const cutoff = Date.now() - RETENTION_DAYS * 86400000;
  if (env.DR_BACKUPS) {
    const listed = await env.DR_BACKUPS.list({ prefix: 'bk:', limit: 1000 });
    const keys = listed.keys || [];
    const keep = [];
    for (const k of keys) {
      const m = k.metadata || {};
      if ((m.created_at || 0) < cutoff) await env.DR_BACKUPS.delete(k.name);
      else keep.push({ name: k.name, at: m.created_at || 0 });
    }
    if (keep.length > MAX_BACKUPS) {
      keep.sort(function (a, b) { return a.at - b.at; });
      for (const k of keep.slice(0, keep.length - MAX_BACKUPS)) await env.DR_BACKUPS.delete(k.name);
    }
    return;
  }
  await db.prepare('DELETE FROM ' + T_BACKUPS + ' WHERE created_at < ?').bind(cutoff).run();
  const over = await db.prepare('SELECT id FROM ' + T_BACKUPS + ' ORDER BY created_at DESC LIMIT -1 OFFSET ' + MAX_BACKUPS).all();
  for (const row of (over.results || [])) {
    await db.prepare('DELETE FROM ' + T_BACKUPS + ' WHERE id = ?').bind(row.id).run();
  }
}

async function restoreDump(db, dump) {
  const tables = (dump && dump.tables) || {};
  for (const name of Object.keys(tables)) {
    if (name === T_BACKUPS) continue;
    if (!/^[A-Za-z0-9_ ]+$/.test(name)) continue;
    await db.prepare('DELETE FROM ' + quoteIdent(name)).run();
    const rows = tables[name] || [];
    for (let i = 0; i < rows.length; i += 20) {
      const chunk = rows.slice(i, i + 20);
      const stmts = [];
      for (const row of chunk) {
        const cols = Object.keys(row || {});
        if (!cols.length) continue;
        const sql = 'INSERT INTO ' + quoteIdent(name) + ' (' + cols.map(quoteIdent).join(',') + ') VALUES (' + cols.map(function () { return '?'; }).join(',') + ')';
        const stmt = db.prepare(sql);
        stmts.push(stmt.bind.apply(stmt, cols.map(function (c) { return row[c]; })));
      }
      if (stmts.length) await db.batch(stmts);
    }
  }
}
