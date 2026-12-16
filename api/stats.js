import { timingSafeEqual } from 'node:crypto';
import { rpc } from './_db.js';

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
    return res.status(200).json(await rpc('acg_stats'));
  } catch (e) {
    console.error('stats: database call failed:', e.message);
    return res.status(500).json({ error: 'Could not read usage data: ' + e.message });
  }
}
