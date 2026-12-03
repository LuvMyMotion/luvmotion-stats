// Collects LuvMyMotion stats and saves them encrypted in data.enc.
// Runs on GitHub Actions every hour (see .github/workflows/collect.yml).
// Needs two repo secrets: STATS_PASSPHRASE (unlocks the dashboard) and GOATCOUNTER_TOKEN (read-only API token).
import { readFile, writeFile } from 'node:fs/promises';

const PASS = process.env.STATS_PASSPHRASE;
const GC_TOKEN = process.env.GOATCOUNTER_TOKEN;
const GC = 'https://luvmotion.goatcounter.com/api/v0';
const FILE = process.env.STATS_FILE || 'data.enc';
if (!PASS) { console.error('STATS_PASSPHRASE secret is missing'); process.exit(1); }

const UA = 'Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/131.0 Safari/537.36';
const get = async (url, opt = {}) => {
  const r = await fetch(url, { ...opt, headers: { 'user-agent': UA, 'accept-language': 'en-US,en;q=0.9', ...(opt.headers || {}) }, signal: AbortSignal.timeout(20000) });
  if (!r.ok) throw new Error(`${r.status} ${url} ${(await r.text().catch(() => '')).slice(0, 200)}`);
  return r;
};
// "1.2K" / "3,456" / "12" -> number
const num = s => { const m = String(s).replace(/,/g, '').match(/([\d.]+)\s*([KMB])?/i); if (!m) return null; return Math.round(parseFloat(m[1]) * ({ K: 1e3, M: 1e6, B: 1e9 }[(m[2] || '').toUpperCase()] || 1)); };
const safe = async (name, fn) => { try { return await fn(); } catch (e) { console.warn(`${name} failed:`, e.message); return null; } };

// ---- follower counts ----
const tiktok = () => safe('tiktok', async () => {
  const html = await (await get('https://www.tiktok.com/@luvmymotion')).text();
  const f = html.match(/"followerCount":(\d+)/), l = html.match(/"heartCount":(\d+)/), v = html.match(/"videoCount":(\d+)/);
  if (!f) throw new Error('followerCount not in page');
  return { followers: +f[1], likes: l ? +l[1] : null, videos: v ? +v[1] : null };
});
const youtube = () => safe('youtube', async () => {
  const html = await (await get('https://www.youtube.com/@LuvMyMotion', { headers: { cookie: 'SOCS=CAI; CONSENT=YES+1' } })).text();
  const m = html.match(/([\d.,]+[KMB]?) subscribers?/i);
  if (!m) throw new Error('subscriber text not in page');
  const v = html.match(/([\d,]+) videos?"/i);
  return { followers: num(m[1]), videos: v ? num(v[1]) : null };
});
const twitch = () => safe('twitch', async () => {
  const t = (await (await get('https://decapi.me/twitch/followcount/luvmymotion')).text()).trim();
  if (!/^\d+$/.test(t)) throw new Error('unexpected: ' + t.slice(0, 60));
  return { followers: +t };
});
const discord = () => safe('discord', async () => {
  const d = await (await get('https://discord.com/api/v9/invites/wPw4FQTvC9?with_counts=true')).json();
  return { followers: d.approximate_member_count, online: d.approximate_presence_count };
});

// ---- website visits and clicks (GoatCounter) ----
// GoatCounter rate-limits back-to-back API calls (429), so wait a second before each one
const gc = (path, q) => new Promise(s => setTimeout(s, 1100)).then(() => get(`${GC}${path}?${new URLSearchParams(q)}`, { headers: { authorization: `Bearer ${GC_TOKEN}`, 'content-type': 'application/json' } })).then(r => r.json());
const goat = () => !GC_TOKEN ? null : safe('goatcounter', async () => {
  const end = new Date(); end.setUTCMinutes(0, 0, 0); end.setUTCHours(end.getUTCHours() + 1);
  const start = new Date(end - 365 * 864e5); start.setUTCHours(0);
  const q = { start: start.toISOString().replace('.000', ''), end: end.toISOString().replace('.000', '') };
  const pages = []; let exclude = [];
  for (let i = 0; i < 10; i++) {                                     // pages of up to 100 paths
    const r = await gc('/stats/hits', { ...q, limit: 100, group: 'day', ...(exclude.length ? { exclude_paths: exclude.join(',') } : {}) });
    pages.push(...r.hits); if (!r.more) break; exclude = pages.map(h => h.path_id);
  }
  const days = h => Object.fromEntries((h.stats || []).filter(s => s.daily).map(s => [s.day, s.daily]));
  const list = async page => ((await safe(page, () => gc(`/stats/${page}`, { ...q, limit: 15 }))) || {}).stats?.map(s => ({ name: s.name || '(unknown)', count: s.count })) || [];
  return {
    paths: pages.map(h => ({ path: h.path, title: h.title, event: h.event, days: days(h) })),
    refs: await list('toprefs'), locations: await list('locations'), sizes: await list('sizes'), systems: await list('systems'),
  };
});

// ---- encryption (AES-256-GCM, key from passphrase via PBKDF2; same code runs in the dashboard) ----
const { subtle } = globalThis.crypto;
const b64 = b => Buffer.from(b).toString('base64'), unb64 = s => Buffer.from(s, 'base64');
const key = (salt, use) => subtle.importKey('raw', new TextEncoder().encode(PASS), 'PBKDF2', false, ['deriveKey'])
  .then(k => subtle.deriveKey({ name: 'PBKDF2', salt, iterations: 250000, hash: 'SHA-256' }, k, { name: 'AES-GCM', length: 256 }, false, [use]));
async function encrypt(obj) {
  const salt = crypto.getRandomValues(new Uint8Array(16)), iv = crypto.getRandomValues(new Uint8Array(12));
  const ct = await subtle.encrypt({ name: 'AES-GCM', iv }, await key(salt, 'encrypt'), new TextEncoder().encode(JSON.stringify(obj)));
  return JSON.stringify({ v: 1, salt: b64(salt), iv: b64(iv), ct: b64(ct) });
}
async function decrypt(txt) {
  const e = JSON.parse(txt), salt = unb64(e.salt);
  return JSON.parse(new TextDecoder().decode(await subtle.decrypt({ name: 'AES-GCM', iv: unb64(e.iv) }, await key(salt, 'decrypt'), unb64(e.ct))));
}

// ---- run ----
let data = { snapshots: [] };
const prev = await readFile(FILE, 'utf8').catch(() => null);
if (prev) data = await decrypt(prev);   // a wrong passphrase throws here, so old history is never overwritten

const [tt, yt, tw, dc] = await Promise.all([tiktok(), youtube(), twitch(), discord()]);
const snap = { t: new Date().toISOString(), tiktok: tt, youtube: yt, twitch: tw, discord: dc };
// Runs hourly but only saves when a count changed or 6 hours passed, so the repo doesn't grow every hour.
const lastKnown = id => data.snapshots.findLast(s => s[id]?.followers != null)?.[id].followers;
const changed = ['tiktok', 'youtube', 'twitch', 'discord'].some(id => snap[id]?.followers != null && snap[id].followers !== lastKnown(id));
const last = data.snapshots.at(-1);
// hourlySince marks when hourly checks began. After that, a change seen now happened since the previous check, about an hour ago.
const hourlySince = data.hourlySince && new Date(data.hourlySince);
if (!hourlySince) data.hourlySince = snap.t;
if (changed && hourlySince && Date.now() - 65 * 6e4 >= hourlySince) snap.since = new Date(Date.now() - 36e5).toISOString();
if (!changed && hourlySince && last && Date.now() - new Date(last.t) < 6 * 36e5 - 5 * 6e4) {
  console.log('no change, nothing saved', JSON.stringify({ tiktok: tt?.followers, youtube: yt?.followers, twitch: tw?.followers, discord: dc?.followers }));
  process.exit(0);
}
const site = await goat();
data.snapshots.push(snap);
if (site) data.site = site;
data.updated = snap.t;
await writeFile(FILE, await encrypt(data));
console.log('saved', JSON.stringify({ tiktok: tt?.followers, youtube: yt?.followers, twitch: tw?.followers, discord: dc?.followers, paths: site?.paths.length ?? 'no token' }));
