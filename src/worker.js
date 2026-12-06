// Cloudflare Worker: serveert de app (map public) en slaat de gegevens van het team op in D1.
// Vereist: een D1-koppeling met de naam DB (staat in wrangler.jsonc)
// en een geheim met de naam USERS, bijvoorbeeld:  Maichel:wachtwoord1;Tim:wachtwoord2
// Nieuw: elke nacht wordt een kopie van alle gegevens bewaard (laatste 30 dagen).
// Hiervoor staat in wrangler.jsonc:  "triggers": { "crons": ["0 3 * * *"] }

const H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: H });
const BACKUP_DAGEN = 30;

function sameText(a, b) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] || 0) ^ (y[i] || 0);
  return d === 0;
}

function loginOk(request, env) {
  let user = '', pass = '';
  try {
    user = decodeURIComponent(request.headers.get('x-user') || '').trim().toLowerCase();
    pass = decodeURIComponent(request.headers.get('x-pass') || '');
  } catch (e) { return false; }
  if (!user || !pass) return false;
  let ok = false;
  String(env.USERS || '').split(';').forEach((entry) => {
    const i = entry.indexOf(':');
    if (i < 1) return;
    const u = entry.slice(0, i).trim().toLowerCase();
    const p = entry.slice(i + 1).trim();
    if (u && p && sameText(u, user) && sameText(p, pass)) ok = true;
  });
  return ok;
}

let ready = false;
async function ensureTable(env) {
  if (ready) return;
  await env.DB.prepare('create table if not exists state (id text primary key, json text not null, rev integer not null default 1)').run();
  await env.DB.prepare('create table if not exists backup (day text primary key, json text not null, rev integer not null default 0, made text not null)').run();
  ready = true;
}

// Bewaart een kopie van de huidige gegevens onder de datum van vandaag (Nederlandse tijd)
// en ruimt kopieen ouder dan BACKUP_DAGEN dagen op. De gegevens zelf blijven ongemoeid.
async function maakBackup(env) {
  await ensureTable(env);
  const row = await env.DB.prepare('select json, rev from state where id = ?').bind('main').first();
  if (!row) return { gemaakt: false, reden: 'geen-gegevens' };
  const day = new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' });
  await env.DB.prepare('insert or replace into backup (day, json, rev, made) values (?, ?, ?, ?)')
    .bind(day, row.json, row.rev, new Date().toISOString()).run();
  const grens = new Date(Date.now() - BACKUP_DAGEN * 86400000).toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' });
  await env.DB.prepare('delete from backup where day < ?').bind(grens).run();
  return { gemaakt: true, day, rev: row.rev };
}

async function handleBackups(request, env) {
  try {
    if (!env.DB || !env.USERS) return reply({ error: 'niet-ingesteld' }, 500);
    if (!loginOk(request, env)) return reply({ error: 'inloggen' }, 401);
    await ensureTable(env);
    if (request.method === 'GET') {
      const day = new URL(request.url).searchParams.get('day');
      if (day) {
        const row = await env.DB.prepare('select day, json, rev, made from backup where day = ?').bind(day).first();
        return reply(row || null, row ? 200 : 404);
      }
      const rs = await env.DB.prepare('select day, rev, made, length(json) as bytes from backup order by day desc').all();
      return reply({ backups: rs.results || [] });
    }
    if (request.method === 'POST') return reply(await maakBackup(env));
    return reply({ error: 'methode' }, 405);
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

async function handleState(request, env) {
  try {
    if (!env.DB || !env.USERS) return reply({ error: 'niet-ingesteld' }, 500);
    if (!loginOk(request, env)) return reply({ error: 'inloggen' }, 401);
    await ensureTable(env);

    const id = 'main';
    if (request.method === 'GET') {
      const row = await env.DB.prepare('select json, rev from state where id = ?').bind(id).first();
      return reply(row || null);
    }
    if (request.method === 'PUT') {
      const b = await request.json();
      const base = Number(b.rev) || 0;
      if (typeof b.json !== 'string' || b.json.length > 1500000) return reply({ error: 'ongeldig' }, 400);
      if (base === 0) {
        try {
          await env.DB.prepare('insert into state (id, json, rev) values (?, ?, 1)').bind(id, b.json).run();
          return reply({ rev: 1 });
        } catch (e) {
          return reply({ conflict: true }, 409);
        }
      }
      const r = await env.DB.prepare('update state set json = ?, rev = rev + 1 where id = ? and rev = ?').bind(b.json, id, base).run();
      if (r.meta && r.meta.changes === 1) return reply({ rev: base + 1 });
      return reply({ conflict: true }, 409);
    }
    return reply({ error: 'methode' }, 405);
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    if (url.pathname === '/api/state') return handleState(request, env);
    if (url.pathname === '/api/backups') return handleBackups(request, env);
    if (url.pathname.startsWith('/api/')) return reply({ error: 'onbekend' }, 404);
    return env.ASSETS.fetch(request);
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(maakBackup(env));
  },
};
