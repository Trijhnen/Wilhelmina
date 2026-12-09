// Cloudflare Worker: serveert de app (map public) en slaat de gegevens per team op in D1.
// Vereist: een D1-koppeling met de naam DB (staat in wrangler.jsonc)
// en een geheim met de naam USERS voor het eerste team (JO10-2), bijvoorbeeld:  Maichel:wachtwoord1;Tim:wachtwoord2
// Nieuw: elk ander team krijgt een eigen geheim met de naam USERS_<TEAM>, bijvoorbeeld
//   USERS_JO10_1  met de waarde  naam1:wachtwoord1;naam2:wachtwoord2
// Elk team heeft een eigen opslag. Teams zien elkaars gegevens niet.
// Elke nacht wordt een kopie van alle gegevens bewaard (laatste 30 dagen).
// Hiervoor staat in wrangler.jsonc:  "triggers": { "crons": ["0 3 * * *"] }

const H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: H });
const BACKUP_DAGEN = 30;
const HOOFDTEAM = 'main'; // de gegevens van JO10-2 blijven onder deze naam staan

function sameText(a, b) {
  const x = new TextEncoder().encode(a), y = new TextEncoder().encode(b);
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] || 0) ^ (y[i] || 0);
  return d === 0;
}

function inLijst(lijst, user, pass) {
  let ok = false;
  String(lijst || '').split(';').forEach((entry) => {
    const i = entry.indexOf(':');
    if (i < 1) return;
    const u = entry.slice(0, i).trim().toLowerCase();
    const p = entry.slice(i + 1).trim();
    if (u && p && sameText(u, user) && sameText(p, pass)) ok = true;
  });
  return ok;
}

// Geeft het team van de ingelogde gebruiker terug, of null als het inloggen niet klopt.
function loginTeam(request, env) {
  let user = '', pass = '';
  try {
    user = decodeURIComponent(request.headers.get('x-user') || '').trim().toLowerCase();
    pass = decodeURIComponent(request.headers.get('x-pass') || '');
  } catch (e) { return null; }
  if (!user || !pass) return null;
  if (inLijst(env.USERS, user, pass)) return HOOFDTEAM;
  const sleutels = Object.keys(env).filter((k) => /^USERS_[A-Za-z0-9_]{1,30}$/.test(k)).sort();
  for (const k of sleutels) {
    if (inLijst(env[k], user, pass)) return k.slice(6).toLowerCase();
  }
  return null;
}

const teamLabel = (team) => (team === HOOFDTEAM ? 'JO10-2' : team.toUpperCase().replace(/_/g, '-'));
const rijId = (team) => (team === HOOFDTEAM ? HOOFDTEAM : 'team:' + team);

let ready = false;
async function ensureTable(env) {
  if (ready) return;
  await env.DB.prepare('create table if not exists state (id text primary key, json text not null, rev integer not null default 1)').run();
  await env.DB.prepare('create table if not exists backup (day text primary key, json text not null, rev integer not null default 0, made text not null)').run();
  await env.DB.prepare('create table if not exists backup_team (team text not null, day text not null, json text not null, rev integer not null default 0, made text not null, primary key (team, day))').run();
  ready = true;
}

const vandaag = () => new Date().toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' });
const grens = () => new Date(Date.now() - BACKUP_DAGEN * 86400000).toLocaleDateString('sv-SE', { timeZone: 'Europe/Amsterdam' });

// Bewaart een kopie van de huidige gegevens onder de datum van vandaag (Nederlandse tijd)
// en ruimt kopieen ouder dan BACKUP_DAGEN dagen op. De gegevens zelf blijven ongemoeid.
// Zonder team: alle teams (de nachtelijke kopie). Met team: alleen dat team.
async function maakBackup(env, team) {
  await ensureTable(env);
  const day = vandaag();
  const made = new Date().toISOString();
  let gemaakt = 0;
  let rev = 0;
  if (!team || team === HOOFDTEAM) {
    const row = await env.DB.prepare('select json, rev from state where id = ?').bind(HOOFDTEAM).first();
    if (row) {
      await env.DB.prepare('insert or replace into backup (day, json, rev, made) values (?, ?, ?, ?)').bind(day, row.json, row.rev, made).run();
      gemaakt++; rev = row.rev;
    }
    await env.DB.prepare('delete from backup where day < ?').bind(grens()).run();
  }
  if (!team || team !== HOOFDTEAM) {
    const rs = team
      ? await env.DB.prepare('select id, json, rev from state where id = ?').bind(rijId(team)).all()
      : await env.DB.prepare("select id, json, rev from state where id like 'team:%'").all();
    for (const row of rs.results || []) {
      await env.DB.prepare('insert or replace into backup_team (team, day, json, rev, made) values (?, ?, ?, ?, ?)')
        .bind(row.id.slice(5), day, row.json, row.rev, made).run();
      gemaakt++; rev = row.rev;
    }
    await env.DB.prepare('delete from backup_team where day < ?').bind(grens()).run();
  }
  return gemaakt ? { gemaakt: true, day, rev } : { gemaakt: false, reden: 'geen-gegevens' };
}

async function handleBackups(request, env) {
  try {
    if (!env.DB || !env.USERS) return reply({ error: 'niet-ingesteld' }, 500);
    const team = loginTeam(request, env);
    if (!team) return reply({ error: 'inloggen' }, 401);
    await ensureTable(env);
    const hoofd = team === HOOFDTEAM;
    if (request.method === 'GET') {
      const day = new URL(request.url).searchParams.get('day');
      if (day) {
        const row = hoofd
          ? await env.DB.prepare('select day, json, rev, made from backup where day = ?').bind(day).first()
          : await env.DB.prepare('select day, json, rev, made from backup_team where team = ? and day = ?').bind(team, day).first();
        return reply(row || null, row ? 200 : 404);
      }
      const rs = hoofd
        ? await env.DB.prepare('select day, rev, made, length(json) as bytes from backup order by day desc').all()
        : await env.DB.prepare('select day, rev, made, length(json) as bytes from backup_team where team = ? order by day desc').bind(team).all();
      return reply({ backups: rs.results || [] });
    }
    if (request.method === 'POST') return reply(await maakBackup(env, team));
    return reply({ error: 'methode' }, 405);
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

async function handleState(request, env) {
  try {
    if (!env.DB || !env.USERS) return reply({ error: 'niet-ingesteld' }, 500);
    const team = loginTeam(request, env);
    if (!team) return reply({ error: 'inloggen' }, 401);
    await ensureTable(env);

    const id = rijId(team);
    if (request.method === 'GET') {
      const row = await env.DB.prepare('select json, rev from state where id = ?').bind(id).first();
      return reply(row ? { json: row.json, rev: row.rev, team, label: teamLabel(team) } : { team, label: teamLabel(team) });
    }
    if (request.method === 'PUT') {
      // Een ander team dan JO10-2 mag alleen opslaan met een app die het team kent (voorkomt dat een oude app gegevens van een ander team meeneemt)
      if (team !== HOOFDTEAM && request.headers.get('x-team') !== team) return reply({ error: 'app-update' }, 426);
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
