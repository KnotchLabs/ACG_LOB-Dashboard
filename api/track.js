import { createHash } from 'node:crypto';
import { redis } from './_redis.js';

// Accepts usage events from the dashboard page and records them in Redis.
// The endpoint is public, so every field is checked, sizes are capped and each
// visitor is rate-limited. Raw IP addresses are never stored.
const TYPES = new Set(['view', 'click', 'time']);
const VIEW = /^[a-z0-9:._-]{1,80}$/i;
const ID = /^[a-z0-9._-]{1,120}$/i;
const REF = /^[a-z0-9-]{0,24}$/i;
const SID = /^[a-z0-9]{6,16}$/;
const PER_MINUTE = 120;
const LOG_MAX = 5000;

export default async function handler(req, res) {
  if (req.method !== 'POST') return res.status(405).end();

  // Only accept events sent from this site.
  const origin = req.headers.origin;
  if (origin) {
    try { if (new URL(origin).host !== req.headers.host) return res.status(403).end(); }
    catch { return res.status(403).end(); }
  }

  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch { return res.status(400).end(); } }
  if (!b || typeof b !== 'object' || JSON.stringify(b).length > 1000) return res.status(400).end();

  const t = String(b.t || '');
  const v = String(b.v || '');
  const sid = String(b.sid || '');
  const ref = String(b.ref || '') || 'none';
  if (!TYPES.has(t) || !VIEW.test(v) || !SID.test(sid) || !REF.test(ref)) return res.status(400).end();
  const id = t === 'click' ? String(b.id || '') : '';
  if (t === 'click' && !ID.test(id)) return res.status(400).end();
  const s = t === 'time' ? Math.round(Number(b.s)) : 0;
  if (t === 'time' && !(s >= 1 && s <= 3600)) return res.status(400).end();

  try {
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
    const who = createHash('sha256').update(ip + (process.env.HASH_SALT || '')).digest('hex').slice(0, 16);
    const minute = Math.floor(Date.now() / 60000);
    const [count] = await redis([['INCR', `acg:rl:${who}:${minute}`], ['EXPIRE', `acg:rl:${who}:${minute}`, '120']]);
    if (count > PER_MINUTE) return res.status(429).end();

    const ts = new Date().toISOString();
    const P = `acg:ref:${ref}`;
    const cmds = [['SADD', 'acg:refs', ref], ['HSET', `${P}:meta`, 'last', ts], ['HSETNX', `${P}:meta`, 'first', ts], ['SADD', `${P}:sessions`, sid]];
    if (t === 'view') cmds.push(['HINCRBY', 'acg:views', v, '1'], ['HINCRBY', `${P}:views`, v, '1']);
    if (t === 'click') cmds.push(['HINCRBY', 'acg:clicks', id, '1'], ['HINCRBY', `${P}:clicks`, id, '1']);
    if (t === 'time') cmds.push(['HINCRBY', 'acg:time', v, String(s)], ['HINCRBY', `${P}:time`, v, String(s)]);
    cmds.push(['LPUSH', 'acg:log', JSON.stringify({ ts, t, v, id: id || undefined, s: s || undefined, ref, sid })], ['LTRIM', 'acg:log', '0', String(LOG_MAX - 1)]);
    await redis(cmds);
    return res.status(204).end();
  } catch (e) {
    return res.status(500).end();
  }
}
