// Cloudflare Pages Function: slaat de gegevens van het team op in een D1-database.
// Vereist: een D1-koppeling met de naam DB en een geheim met de naam USERS,
// bijvoorbeeld:  Maichel:wachtwoord1;Tim:wachtwoord2

const H = { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' };
const reply = (body, status = 200) => new Response(JSON.stringify(body), { status, headers: H });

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

export async function onRequest({ request, env }) {
  try {
    if (!env.DB || !env.USERS) return reply({ error: 'niet-ingesteld' }, 500);
    if (!loginOk(request, env)) return reply({ error: 'inloggen' }, 401);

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
