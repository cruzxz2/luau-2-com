const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const { snowflake, steam } = require('./lib');

const PORT = Number(process.env.PORT) || 8722;
const UA = 'death2com-osint/1.0';
const enc = encodeURIComponent;

async function get(url, init = {}) {
  const r = await fetch(url, {
    ...init,
    headers: { 'user-agent': UA, accept: 'application/json', ...init.headers },
    signal: AbortSignal.timeout(10000),
  });
  if (r.status === 404 || r.status === 204) return null;
  if (!r.ok) throw new Error(`${new URL(url).host} returned HTTP ${r.status}`);
  return r.json();
}

const must = (value, re, what) => {
  if (!re.test(value)) throw new Error(`Invalid ${what}`);
  return value;
};
const found = v => v ?? { result: 'not found' };
const NAME = /^[A-Za-z0-9_.-]{2,40}$/;
const DOMAIN = /^(?=.{4,253}$)([a-z0-9-]{1,63}\.)+[a-z]{2,63}$/i;

async function robloxId(name) {
  const r = await get('https://users.roblox.com/v1/usernames/users', {
    method: 'POST',
    headers: { 'content-type': 'application/json' },
    body: JSON.stringify({ usernames: [name], excludeBannedUsers: false }),
  });
  return r?.data?.[0]?.id;
}

const tools = {
  snowflake: q => snowflake(q),
  gap: q => {
    const [a, b] = q.split(/[\s,]+/).map(snowflake);
    if (!b) throw new Error('Enter two IDs');
    return { a: a.created, b: b.created, hoursApart: Math.abs(Date.parse(a.created) - Date.parse(b.created)) / 36e5 };
  },
  invite: async q => {
    const code = must(q.replace(/^(https?:\/\/)?(discord\.gg|discord\.com\/invite)\//, ''), /^[A-Za-z0-9-]{2,32}$/, 'invite');
    const r = await get(`https://discord.com/api/v10/invites/${code}?with_counts=true&with_expiration=true`);
    if (r?.guild) r.guildCreated = snowflake(r.guild.id).created;
    return found(r);
  },
  widget: async q => found(await get(`https://discord.com/api/guilds/${must(q, /^\d{15,20}$/, 'server ID')}/widget.json`)),
  steam: q => steam(q),
  roblox: async q => {
    const id = await robloxId(must(q, NAME, 'username'));
    if (!id) return found();
    const [profile, history, groups] = await Promise.allSettled([
      get(`https://users.roblox.com/v1/users/${id}`),
      get(`https://users.roblox.com/v1/users/${id}/username-history?limit=50`),
      get(`https://groups.roblox.com/v2/users/${id}/groups/roles`),
    ]).then(all => all.map(s => (s.status === 'fulfilled' ? s.value : { error: s.reason.message })));
    return { profile, history, groups };
  },
  minecraft: async q => found(await get(`https://api.mojang.com/users/profiles/minecraft/${must(q, /^\w{2,16}$/, 'name')}`)),
  github: async q => found(await get(`https://api.github.com/users/${must(q, /^[A-Za-z0-9-]{1,39}$/, 'username')}`)),
  bluesky: async q => {
    const handle = must(q.replace(/^@/, ''), DOMAIN, 'handle (name.bsky.social)');
    const r = await get(`https://public.api.bsky.app/xrpc/com.atproto.identity.resolveHandle?handle=${enc(handle)}`);
    if (!r) return found();
    const log = r.did.startsWith('did:plc:') ? await get(`https://plc.directory/${r.did}/log/audit`) : null;
    return {
      did: r.did,
      handleHistory: (log ?? []).map(e => ({ at: e.createdAt, handle: e.operation.alsoKnownAs?.[0] ?? e.operation.handle })),
    };
  },
  sweep: async q => {
    const u = must(q, /^[A-Za-z0-9_-]{3,20}$/, 'username');
    const sites = {
      GitHub: [`https://api.github.com/users/${u}`, `https://github.com/${u}`],
      HackerNews: [`https://hacker-news.firebaseio.com/v0/user/${u}.json`, `https://news.ycombinator.com/user?id=${u}`],
      Lichess: [`https://lichess.org/api/user/${u}`, `https://lichess.org/@/${u}`],
      Chess: [`https://api.chess.com/pub/player/${u.toLowerCase()}`, `https://www.chess.com/member/${u}`],
      Minecraft: [`https://api.mojang.com/users/profiles/minecraft/${u}`, `https://namemc.com/profile/${u}`],
      DevTo: [`https://dev.to/api/users/by_username?url=${u}`, `https://dev.to/${u}`],
    };
    const rows = Object.entries(sites).map(async ([site, [api, url]]) => {
      try { return { site, status: (await get(api)) ? 'found' : 'not found', url }; }
      catch (e) { return { site, status: 'unknown', reason: e.message }; }
    });
    rows.push(robloxId(u).then(
      id => ({ site: 'Roblox', status: id ? 'found' : 'not found', url: id && `https://www.roblox.com/users/${id}/profile` }),
      e => ({ site: 'Roblox', status: 'unknown', reason: e.message })));
    return Promise.all(rows);
  },
  dns: async q => {
    const d = must(q, DOMAIN, 'domain');
    const types = ['A', 'AAAA', 'MX', 'NS', 'TXT'];
    const res = await Promise.all(types.map(t => get(`https://dns.google/resolve?name=${d}&type=${t}`)));
    return Object.fromEntries(types.map((t, i) => [t, (res[i]?.Answer ?? []).map(a => a.data)]));
  },
  rdap: async q => found(await get(`https://rdap.org/domain/${must(q, DOMAIN, 'domain')}`)),
  certs: async q => {
    const r = await get(`https://crt.sh/?q=${enc('%.' + must(q, DOMAIN, 'domain'))}&output=json`);
    return [...new Set((r ?? []).flatMap(c => c.name_value.split('\n')))].sort().slice(0, 500);
  },
  wayback: async q => {
    if (q.length > 500) throw new Error('URL too long');
    const r = await get(`https://web.archive.org/cdx/search/cdx?url=${enc(q)}&output=json&limit=-30&collapse=digest`);
    return (r ?? []).slice(1).map(x => ({ time: x[1], status: x[4], url: `https://web.archive.org/web/${x[1]}/${x[2]}` }));
  },
};

function send(res, code, body, type = 'application/json') {
  res.writeHead(code, { 'content-type': `${type}; charset=utf-8`, 'x-content-type-options': 'nosniff' });
  res.end(body);
}

http.createServer(async (req, res) => {
  // Host check blocks DNS rebinding against the local server.
  if (![`127.0.0.1:${PORT}`, `localhost:${PORT}`].includes(req.headers.host)) return send(res, 403, '{}');
  const url = new URL(req.url, 'http://localhost');
  if (url.pathname === '/') {
    return send(res, 200, fs.readFileSync(path.join(__dirname, 'public', 'index.html')), 'text/html');
  }
  const name = url.pathname.slice(5);
  if (!url.pathname.startsWith('/api/') || !Object.hasOwn(tools, name)) return send(res, 404, '{}');
  try {
    const data = await tools[name]((url.searchParams.get('q') ?? '').trim());
    send(res, 200, JSON.stringify({ data }));
  } catch (e) {
    send(res, 400, JSON.stringify({ error: e.message }));
  }
}).listen(PORT, '127.0.0.1', () => console.log(`death 2 com on http://127.0.0.1:${PORT}`));
