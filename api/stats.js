import { timingSafeEqual } from 'node:crypto';
import { redis, toObj } from './_redis.js';

// Returns usage totals for the private admin page. Requires the ADMIN_KEY
// environment variable to be sent in the x-admin-key header.
function allowed(given) {
  const want = process.env.ADMIN_KEY || '';
  if (want.length < 12 || typeof given !== 'string') return false;
  const a = Buffer.from(given), b = Buffer.from(want);
  return a.length === b.length && timingSafeEqual(a, b);
}

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'GET') return res.status(405).end();
  if (!allowed(req.headers['x-admin-key'])) return res.status(401).json({ error: 'Not authorized' });

  try {
    const [views, clicks, time, refs, log] = await redis([
      ['HGETALL', 'acg:views'], ['HGETALL', 'acg:clicks'], ['HGETALL', 'acg:time'],
      ['SMEMBERS', 'acg:refs'], ['LRANGE', 'acg:log', '0', '199'],
    ]);
    const people = {};
    if (refs && refs.length) {
      const cmds = [];
      for (const r of refs) cmds.push(['HGETALL', `acg:ref:${r}:meta`], ['HGETALL', `acg:ref:${r}:views`], ['HGETALL', `acg:ref:${r}:clicks`], ['HGETALL', `acg:ref:${r}:time`], ['SCARD', `acg:ref:${r}:sessions`]);
      const out = await redis(cmds);
      refs.forEach((r, i) => {
        const [meta, v, c, t, sessions] = out.slice(i * 5, i * 5 + 5);
        people[r] = { meta: toObj(meta), views: toObj(v), clicks: toObj(c), time: toObj(t), sessions };
      });
    }
    return res.status(200).json({
      views: toObj(views), clicks: toObj(clicks), time: toObj(time), people,
      log: (log || []).map((x) => { try { return JSON.parse(x); } catch { return null; } }).filter(Boolean),
    });
  } catch (e) {
    return res.status(500).json({ error: 'Could not read usage data' });
  }
}
