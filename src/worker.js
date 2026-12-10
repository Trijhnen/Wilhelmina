// Cloudflare Worker (versie 1.5): serveert de app (map public) en slaat de gegevens per team op in D1.
// Vereist: een D1-koppeling met de naam DB (staat in wrangler.jsonc).
//
// INLOGGEN
//  - Oude logins blijven werken: geheim USERS (team JO10-2) en USERS_<TEAM> (andere teams),
//    bijvoorbeeld  USERS_JO10_1  met de waarde  naam1:wachtwoord1;naam2:wachtwoord2
//  - NIEUW: geheim ADMIN met de waarde  naam:wachtwoord  voor de beheerder (jij).
//    De beheerder kan in de app teams en logins beheren (tabel in de database).
//  - Logins uit de database worden bewaard als hash (PBKDF2), nooit als leesbare tekst.
// Elk team heeft een eigen opslag. Teams zien elkaars gegevens niet.
// Elke nacht wordt een kopie van alle gegevens bewaard (laatste 30 dagen).
// Hiervoor staat in wrangler.jsonc:  "triggers": { "crons": ["0 3 * * *"] }

const H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: H });
const BACKUP_DAGEN = 30;
const HOOFDTEAM = 'main'; // de gegevens van JO10-2 blijven onder deze naam staan
const SESSIE_DAGEN = 90;
const ITER = 15000; // PBKDF2-rondes; staat per login opgeslagen, dus later te verhogen
const MAX_FOUT = 8; // foute pogingen per login
const BLOK_MIN = 15; // minuten geblokkeerd na te veel foute pogingen
const TEAM_RE = /^[a-z0-9_]{2,30}$/;
const NAAM_RE = /^[a-z0-9._-]{2,30}$/;

/* ---------- hulpjes ---------- */
function sameText(a, b) {
  const x = new TextEncoder().encode(String(a)), y = new TextEncoder().encode(String(b));
  let d = x.length ^ y.length;
  for (let i = 0; i < Math.max(x.length, y.length); i++) d |= (x[i] || 0) ^ (y[i] || 0);
  return d === 0;
}
const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, '0')).join('');
const fromHex = (s) => new Uint8Array((s.match(/../g) || []).map((h) => parseInt(h, 16)));
const nu = () => new Date().toISOString();

async function hashWachtwoord(pass, saltHex, iter) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', hash: 'SHA-256', salt: fromHex(saltHex), iterations: iter }, key, 256);
  return hex(bits);
}
async function sha256(tekst) {
  return hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode(tekst)));
}
function willekeurigHex(bytes) {
  return hex(crypto.getRandomValues(new Uint8Array(bytes)));
}
// Tijdelijk wachtwoord zonder lijkende tekens (geen 0/O, 1/l/I)
function tijdelijkWachtwoord() {
  const abc = 'abcdefghjkmnpqrstuvwxyz23456789';
  const r = crypto.getRandomValues(new Uint8Array(8));
  return [...r].map((n) => abc[n % abc.length]).join('');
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
function namenInLijst(lijst) {
  const out = [];
  String(lijst || '').split(';').forEach((entry) => {
    const i = entry.indexOf(':');
    if (i < 1) return;
    const u = entry.slice(0, i).trim();
    if (u) out.push(u);
  });
  return out;
}
function legacySleutels(env) {
  return Object.keys(env).filter((k) => /^USERS_[A-Za-z0-9_]{1,30}$/.test(k)).sort();
}
// Oude logins: geeft het team terug, of null
function legacyTeam(env, user, pass) {
  if (inLijst(env.USERS, user, pass)) return HOOFDTEAM;
  for (const k of legacySleutels(env)) {
    if (inLijst(env[k], user, pass)) return k.slice(6).toLowerCase();
  }
  return null;
}
function adminOk(env, user, pass) {
  const s = String(env.ADMIN || '');
  const i = s.indexOf(':');
  if (i < 1) return false;
  const u = s.slice(0, i).trim().toLowerCase();
  const p = s.slice(i + 1).trim();
  return !!(u && p && sameText(u, user) && sameText(p, pass));
}
const teamLabelFallback = (team) => (team === HOOFDTEAM ? 'JO10-2' : team.toUpperCase().replace(/_/g, '-'));
const rijId = (team) => (team === HOOFDTEAM ? HOOFDTEAM : 'team:' + team);

/* ---------- database ---------- */
let ready = false;
async function ensureTable(env) {
  if (ready) return;
  const q = (s) => env.DB.prepare(s).run();
  await q('create table if not exists state (id text primary key, json text not null, rev integer not null default 1)');
  await q('create table if not exists backup (day text primary key, json text not null, rev integer not null default 0, made text not null)');
  await q('create table if not exists backup_team (team text not null, day text not null, json text not null, rev integer not null default 0, made text not null, primary key (team, day))');
  await q('create table if not exists teams (id text primary key, label text not null, active integer not null default 1, created text not null)');
  await q('create table if not exists users (name text primary key, display text not null, team text not null, role text not null default \'trainer\', hash text not null, salt text not null, iter integer not null, active integer not null default 1, temp integer not null default 0, created text not null, last_login text)');
  await q('create table if not exists sessions (token_hash text primary key, name text not null, source text not null, team text not null, role text not null, exp text not null)');
  await q('create table if not exists login_fail (name text primary key, n integer not null, until text)');
  ready = true;
}
async function teamLabel(env, team) {
  const r = await env.DB.prepare('select label from teams where id = ?').bind(team).first();
  return r ? r.label : teamLabelFallback(team);
}

/* ---------- inloggen en sessies ---------- */
async function geblokkeerd(env, naam) {
  const r = await env.DB.prepare('select n, until from login_fail where name = ?').bind(naam).first();
  return !!(r && r.until && r.until > nu());
}
async function foutLogin(env, naam) {
  const r = await env.DB.prepare('select n from login_fail where name = ?').bind(naam).first();
  const n = (r ? r.n : 0) + 1;
  const until = n >= MAX_FOUT ? new Date(Date.now() + BLOK_MIN * 60000).toISOString() : null;
  await env.DB.prepare('insert or replace into login_fail (name, n, until) values (?, ?, ?)').bind(naam, until ? 0 : n, until).run();
}
async function goedLogin(env, naam) {
  await env.DB.prepare('delete from login_fail where name = ?').bind(naam).run();
}

// Controleert gebruikersnaam en wachtwoord. Geeft { name, display, team, role, source, temp } of null.
// Volgorde: beheerder (geheim ADMIN) > tabel (users) > oude lijst (USERS, USERS_*).
// Staat een naam in de tabel, dan beslist de tabel (ook als de login daar uitstaat).
async function controleerLogin(env, user, pass) {
  if (adminOk(env, user, pass)) return { name: user, display: user, team: HOOFDTEAM, role: 'admin', source: 'admin', temp: 0 };
  const row = await env.DB.prepare('select * from users where name = ?').bind(user).first();
  if (row) {
    if (!row.active) return null;
    const h = await hashWachtwoord(pass, row.salt, row.iter);
    if (!sameText(h, row.hash)) return null;
    await env.DB.prepare('update users set last_login = ? where name = ?').bind(nu(), user).run();
    return { name: row.name, display: row.display, team: row.team, role: row.role, source: 'tabel', temp: row.temp ? 1 : 0 };
  }
  const t = legacyTeam(env, user, pass);
  if (t) return { name: user, display: user, team: t, role: 'trainer', source: 'oud', temp: 0 };
  return null;
}

async function maakSessie(env, u) {
  const token = willekeurigHex(32);
  const exp = new Date(Date.now() + SESSIE_DAGEN * 86400000).toISOString();
  await env.DB.prepare('insert into sessions (token_hash, name, source, team, role, exp) values (?, ?, ?, ?, ?, ?)')
    .bind(await sha256(token), u.name, u.source, u.team, u.role, exp).run();
  await env.DB.prepare('delete from sessions where exp < ?').bind(nu()).run();
  return token;
}

// Wie is dit? Eerst de sessie (x-token), anders de oude kopregels x-user en x-pass (oude app).
async function wie(request, env) {
  await ensureTable(env);
  const token = request.headers.get('x-token');
  if (token) {
    const s = await env.DB.prepare('select * from sessions where token_hash = ?').bind(await sha256(token)).first();
    if (!s || s.exp < nu()) return null;
    if (s.source === 'tabel') {
      const r = await env.DB.prepare('select team, role, active, display, temp from users where name = ?').bind(s.name).first();
      if (!r || !r.active) return null;
      return { name: s.name, display: r.display, team: r.team, role: r.role, source: 'tabel', temp: r.temp ? 1 : 0 };
    }
    if (s.source === 'oud') {
      // een oude login die in de tabel is gezet of uitgezet, volgt de tabel
      const r = await env.DB.prepare('select active from users where name = ?').bind(s.name).first();
      if (r && !r.active) return null;
    }
    return { name: s.name, display: s.name, team: s.team, role: s.role, source: s.source, temp: 0 };
  }
  let user = '', pass = '';
  try {
    user = decodeURIComponent(request.headers.get('x-user') || '').trim().toLowerCase();
    pass = decodeURIComponent(request.headers.get('x-pass') || '');
  } catch (e) { return null; }
  if (!user || !pass) return null;
  // oude app: alleen de goedkope controles (geen hash per verzoek)
  if (adminOk(env, user, pass)) return { name: user, display: user, team: HOOFDTEAM, role: 'admin', source: 'admin', temp: 0 };
  const r = await env.DB.prepare('select active from users where name = ?').bind(user).first();
  if (r && !r.active) return null;
  const t = legacyTeam(env, user, pass);
  return t ? { name: user, display: user, team: t, role: 'trainer', source: 'oud', temp: 0 } : null;
}

async function handleLogin(request, env) {
  try {
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    if (request.method !== 'POST') return reply({ error: 'methode' }, 405);
    await ensureTable(env);
    const b = await request.json();
    const user = String(b.user || '').trim().toLowerCase();
    const pass = String(b.pass || '');
    if (!user || !pass) return reply({ error: 'inloggen' }, 401);
    if (await geblokkeerd(env, user)) return reply({ error: 'geblokkeerd', minuten: BLOK_MIN }, 429);
    const u = await controleerLogin(env, user, pass);
    if (!u) { await foutLogin(env, user); return reply({ error: 'inloggen' }, 401); }
    await goedLogin(env, user);
    const token = await maakSessie(env, u);
    return reply({ token, name: u.display, role: u.role, team: u.team, label: await teamLabel(env, u.team), temp: u.temp });
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

async function handleMe(request, env) {
  try {
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    const u = await wie(request, env);
    if (!u) return reply({ error: 'inloggen' }, 401);
    return reply({ name: u.display, role: u.role, team: u.team, label: await teamLabel(env, u.team), temp: u.temp });
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

async function handleUitloggen(request, env) {
  try {
    await ensureTable(env);
    const token = request.headers.get('x-token');
    if (token) await env.DB.prepare('delete from sessions where token_hash = ?').bind(await sha256(token)).run();
    return reply({ ok: true });
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

// Eigen wachtwoord wijzigen (alleen voor logins uit de tabel)
async function handleWachtwoord(request, env) {
  try {
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    if (request.method !== 'POST') return reply({ error: 'methode' }, 405);
    const u = await wie(request, env);
    if (!u) return reply({ error: 'inloggen' }, 401);
    if (u.source !== 'tabel') return reply({ error: 'niet-mogelijk', reden: 'Dit wachtwoord staat in Cloudflare. De beheerder kan je login naar de tabel overzetten.' }, 400);
    const b = await request.json();
    const oud = String(b.oud || ''), nieuw = String(b.nieuw || '');
    if (nieuw.length < 6 || nieuw.length > 100) return reply({ error: 'kort' }, 400);
    const row = await env.DB.prepare('select * from users where name = ?').bind(u.name).first();
    if (!row || !sameText(await hashWachtwoord(oud, row.salt, row.iter), row.hash)) return reply({ error: 'oud-fout' }, 403);
    const salt = willekeurigHex(16);
    await env.DB.prepare('update users set hash = ?, salt = ?, iter = ?, temp = 0 where name = ?').bind(await hashWachtwoord(nieuw, salt, ITER), salt, ITER, u.name).run();
    return reply({ ok: true });
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

/* ---------- beheer (alleen de beheerder) ---------- */
async function zorgTeams(env) {
  // Zorg dat bestaande teams (uit de oude geheimen) in de tabel staan, zonder iets te wijzigen
  const bekend = [[HOOFDTEAM, 'JO10-2']].concat(legacySleutels(env).map((k) => [k.slice(6).toLowerCase(), teamLabelFallback(k.slice(6).toLowerCase())]));
  for (const [id, label] of bekend) {
    await env.DB.prepare('insert or ignore into teams (id, label, active, created) values (?, ?, 1, ?)').bind(id, label, nu()).run();
  }
}
async function handleBeheer(request, env, pad) {
  try {
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    const u = await wie(request, env);
    if (!u) return reply({ error: 'inloggen' }, 401);
    if (u.role !== 'admin') return reply({ error: 'geen-rechten' }, 403);
    await zorgTeams(env);
    const sub = pad.replace(/^\/api\/beheer\/?/, '');
    const body = request.method === 'POST' ? await request.json().catch(() => ({})) : {};

    if (sub === 'overzicht' && request.method === 'GET') {
      const teams = (await env.DB.prepare('select id, label, active, created from teams order by label').all()).results || [];
      const rows = (await env.DB.prepare('select name, display, team, role, active, temp, created, last_login from users order by team, name').all()).results || [];
      const staten = (await env.DB.prepare('select id, rev, length(json) as bytes from state').all()).results || [];
      const rev = {};
      staten.forEach((s) => { rev[s.id === HOOFDTEAM ? HOOFDTEAM : s.id.replace(/^team:/, '')] = { rev: s.rev, bytes: s.bytes }; });
      const inTabel = new Set(rows.map((r) => r.name));
      const oud = [];
      namenInLijst(env.USERS).forEach((n) => { const k = n.toLowerCase(); if (!inTabel.has(k)) oud.push({ name: k, team: HOOFDTEAM }); });
      legacySleutels(env).forEach((sl) => namenInLijst(env[sl]).forEach((n) => { const k = n.toLowerCase(); if (!inTabel.has(k)) oud.push({ name: k, team: sl.slice(6).toLowerCase() }); }));
      const bk = (await env.DB.prepare('select team, count(*) as n, max(day) as laatste from backup_team group by team').all()).results || [];
      const bm = (await env.DB.prepare('select count(*) as n, max(day) as laatste from backup').first()) || {};
      const backups = {};
      bk.forEach((b) => { backups[b.team] = { n: b.n, laatste: b.laatste }; });
      backups[HOOFDTEAM] = { n: bm.n || 0, laatste: bm.laatste || null };
      return reply({ admin: { name: u.display }, teams, users: rows.map((r) => ({ ...r, source: 'tabel' })), oud, stand: rev, backups, adminIngesteld: !!env.ADMIN });
    }

    if (request.method !== 'POST') return reply({ error: 'methode' }, 405);

    if (sub === 'team') {
      const id = String(body.id || '').trim().toLowerCase().replace(/-/g, '_');
      const label = String(body.label || '').trim().slice(0, 30);
      if (!TEAM_RE.test(id) || !label) return reply({ error: 'ongeldig', reden: 'Gebruik een korte teamcode met letters, cijfers of _ (bijvoorbeeld jo10_3) en vul een naam in.' }, 400);
      const bestaat = await env.DB.prepare('select id from teams where id = ?').bind(id).first();
      if (bestaat) return reply({ error: 'bestaat', reden: 'Dit team bestaat al.' }, 409);
      await env.DB.prepare('insert into teams (id, label, active, created) values (?, ?, 1, ?)').bind(id, label, nu()).run();
      return reply({ ok: true, id, label });
    }
    if (sub === 'team/naam') {
      const id = String(body.id || ''); const label = String(body.label || '').trim().slice(0, 30);
      if (!label) return reply({ error: 'ongeldig' }, 400);
      await env.DB.prepare('update teams set label = ? where id = ?').bind(label, id).run();
      return reply({ ok: true });
    }
    if (sub === 'team/actief') {
      // Zet een team uit of aan. De gegevens van het team worden NOOIT verwijderd.
      const id = String(body.id || '');
      if (id === HOOFDTEAM) return reply({ error: 'ongeldig', reden: 'JO10-2 kan niet worden uitgezet.' }, 400);
      await env.DB.prepare('update teams set active = ? where id = ?').bind(body.actief ? 1 : 0, id).run();
      await env.DB.prepare('update users set active = ? where team = ? and role != \'admin\'').bind(body.actief ? 1 : 0, id).run();
      return reply({ ok: true });
    }
    if (sub === 'login') {
      const naam = String(body.name || '').trim().toLowerCase();
      const team = String(body.team || '');
      if (!NAAM_RE.test(naam)) return reply({ error: 'ongeldig', reden: 'Gebruik 2 tot 30 tekens: letters, cijfers, punt, min of underscore.' }, 400);
      const t = await env.DB.prepare('select id, active from teams where id = ?').bind(team).first();
      if (!t) return reply({ error: 'ongeldig', reden: 'Dit team bestaat niet.' }, 400);
      // naam moet overal uniek zijn (tabel, oude lijsten, beheerder)
      const alAanwezig = await env.DB.prepare('select name from users where name = ?').bind(naam).first();
      const inOud = namenInLijst(env.USERS).concat(...legacySleutels(env).map((k) => namenInLijst(env[k]))).some((n) => n.toLowerCase() === naam);
      const isAdmin = String(env.ADMIN || '').split(':')[0].trim().toLowerCase() === naam;
      if (alAanwezig || inOud || isAdmin) return reply({ error: 'bestaat', reden: 'Deze naam is al in gebruik.' }, 409);
      const pass = tijdelijkWachtwoord();
      const salt = willekeurigHex(16);
      await env.DB.prepare('insert into users (name, display, team, role, hash, salt, iter, active, temp, created) values (?, ?, ?, \'trainer\', ?, ?, ?, 1, 1, ?)')
        .bind(naam, String(body.display || naam).trim().slice(0, 30) || naam, team, await hashWachtwoord(pass, salt, ITER), salt, ITER, nu()).run();
      return reply({ ok: true, name: naam, tijdelijk: pass });
    }
    if (sub === 'login/reset') {
      const naam = String(body.name || '').trim().toLowerCase();
      const r = await env.DB.prepare('select name from users where name = ?').bind(naam).first();
      if (!r) return reply({ error: 'onbekend' }, 404);
      const pass = tijdelijkWachtwoord();
      const salt = willekeurigHex(16);
      await env.DB.prepare('update users set hash = ?, salt = ?, iter = ?, temp = 1 where name = ?').bind(await hashWachtwoord(pass, salt, ITER), salt, ITER, naam).run();
      await env.DB.prepare('delete from sessions where name = ?').bind(naam).run();
      return reply({ ok: true, tijdelijk: pass });
    }
    if (sub === 'login/actief') {
      const naam = String(body.name || '').trim().toLowerCase();
      const r = await env.DB.prepare('select name from users where name = ?').bind(naam).first();
      if (r) {
        await env.DB.prepare('update users set active = ? where name = ?').bind(body.actief ? 1 : 0, naam).run();
      } else {
        // een oude login uitzetten: zet een uitgeschakelde regel in de tabel (de oude lijst blijft ongemoeid)
        let team = null;
        if (namenInLijst(env.USERS).some((n) => n.toLowerCase() === naam)) team = HOOFDTEAM;
        for (const k of legacySleutels(env)) if (namenInLijst(env[k]).some((n) => n.toLowerCase() === naam)) team = k.slice(6).toLowerCase();
        if (!team) return reply({ error: 'onbekend' }, 404);
        const salt = willekeurigHex(16);
        await env.DB.prepare('insert into users (name, display, team, role, hash, salt, iter, active, temp, created) values (?, ?, ?, \'trainer\', ?, ?, ?, ?, 0, ?)')
          .bind(naam, naam, team, 'x', salt, ITER, body.actief ? 1 : 0, nu()).run();
      }
      if (!body.actief) await env.DB.prepare('delete from sessions where name = ?').bind(naam).run();
      return reply({ ok: true });
    }
    if (sub === 'login/overzetten') {
      // Zet een oude login (uit de geheimen van Cloudflare) over naar de tabel, met hetzelfde wachtwoord.
      const naam = String(body.name || '').trim().toLowerCase();
      if (await env.DB.prepare('select name from users where name = ?').bind(naam).first()) return reply({ error: 'bestaat', reden: 'Deze login staat al in de tabel.' }, 409);
      let team = null, pass = null;
      const zoek = (lijst, t) => String(lijst || '').split(';').forEach((e) => { const i = e.indexOf(':'); if (i < 1) return; if (e.slice(0, i).trim().toLowerCase() === naam) { team = t; pass = e.slice(i + 1).trim(); } });
      zoek(env.USERS, HOOFDTEAM);
      legacySleutels(env).forEach((k) => zoek(env[k], k.slice(6).toLowerCase()));
      if (!team || !pass) return reply({ error: 'onbekend' }, 404);
      const salt = willekeurigHex(16);
      await env.DB.prepare('insert into users (name, display, team, role, hash, salt, iter, active, temp, created) values (?, ?, ?, \'trainer\', ?, ?, ?, 1, 0, ?)')
        .bind(naam, naam, team, await hashWachtwoord(pass, salt, ITER), salt, ITER, nu()).run();
      return reply({ ok: true });
    }
    return reply({ error: 'onbekend' }, 404);
  } catch (e) {
    return reply({ error: 'server' }, 500);
  }
}

/* ---------- back-ups ---------- */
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
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    const u = await wie(request, env);
    if (!u) return reply({ error: 'inloggen' }, 401);
    const team = u.team;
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

/* ---------- gegevens van het team ---------- */
async function handleState(request, env) {
  try {
    if (!env.DB) return reply({ error: 'niet-ingesteld' }, 500);
    const u = await wie(request, env);
    if (!u) return reply({ error: 'inloggen' }, 401);
    const team = u.team;
    const id = rijId(team);
    if (request.method === 'GET') {
      const row = await env.DB.prepare('select json, rev from state where id = ?').bind(id).first();
      const label = await teamLabel(env, team);
      return reply(row ? { json: row.json, rev: row.rev, team, label, role: u.role, name: u.display } : { team, label, role: u.role, name: u.display });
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
    const p = url.pathname;
    if (p === '/api/state') return handleState(request, env);
    if (p === '/api/backups') return handleBackups(request, env);
    if (p === '/api/login') return handleLogin(request, env);
    if (p === '/api/me') return handleMe(request, env);
    if (p === '/api/uitloggen') return handleUitloggen(request, env);
    if (p === '/api/wachtwoord') return handleWachtwoord(request, env);
    if (p.startsWith('/api/beheer/')) return handleBeheer(request, env, p);
    if (p.startsWith('/api/')) return reply({ error: 'onbekend' }, 404);
    return env.ASSETS.fetch(request);
  },
  async scheduled(controller, env, ctx) {
    ctx.waitUntil(maakBackup(env));
  },
};
