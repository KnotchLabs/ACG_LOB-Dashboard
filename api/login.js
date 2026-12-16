import { createHash, timingSafeEqual } from 'node:crypto';
import { rpc } from './_db.js';
import { EMAIL_RE, configured, makeCookie } from './_auth.js';

// One step: the visitor sends their work email and the shared password.
// On success a signed cookie is set and the page then serves the dashboard.
const sha = (s) => createHash('sha256').update(s).digest();

export default async function handler(req, res) {
  res.setHeader('Cache-Control', 'no-store');
  if (req.method !== 'POST') return res.status(405).end();
  const origin = req.headers.origin;
  if (origin) {
    try { if (new URL(origin).host !== req.headers.host) return res.status(403).end(); }
    catch { return res.status(403).end(); }
  }
  if (!configured()) return res.status(500).json({ error: 'Login is not configured' });

  let b = req.body;
  if (typeof b === 'string') { try { b = JSON.parse(b); } catch { return res.status(400).end(); } }
  const email = String((b && b.email) || '').trim().toLowerCase();
  const pw = String((b && b.password) || '');
  if (!EMAIL_RE.test(email) || email.length > 120 || !pw || pw.length > 200) return res.status(400).json({ error: 'Enter a valid email and the password' });

  try {
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
    const who = createHash('sha256').update(ip + (process.env.HASH_SALT || '')).digest('hex').slice(0, 16);
    const bucket = Math.floor(Date.now() / 600000);
    const n = await rpc('acg_hit', { p_key: `login:${who}:${bucket}`, p_ttl: 700 });
    if (n > 10) return res.status(429).json({ error: 'Too many attempts. Try again in a few minutes.' });
  } catch (e) {
    console.error('login: database call failed:', e.message);
    return res.status(500).json({ error: 'Database problem (' + e.message + '). Check the Supabase settings in Vercel.' });
  }

  if (!timingSafeEqual(sha(pw), sha(process.env.SITE_PASSWORD))) return res.status(401).json({ error: 'That password is not right' });
  res.setHeader('Set-Cookie', makeCookie(email));
  return res.status(204).end();
}
