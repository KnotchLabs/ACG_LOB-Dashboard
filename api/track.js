import { createHash } from 'node:crypto';
import { rpc, insert } from './_db.js';
import { emailFrom } from './_auth.js';

// Accepts usage events from the dashboard page and records them in Supabase.
// The endpoint is public, so every field is checked, sizes are capped and each
// visitor is rate-limited. Raw IP addresses are never stored.
const TYPES = new Set(['view', 'click', 'time', 'section']);
const TEXT = /^[^\x00-\x1f]{1,100}$/;
const VIEW = /^[a-z0-9:._-]{1,80}$/i;
const ID = /^[a-z0-9._-]{1,120}$/i;
const REF = /^[a-z0-9-]{0,24}$/i;
const SID = /^[a-z0-9]{6,16}$/;
const PER_MINUTE = 120;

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
  // Who is taken from the signed login cookie, never from the request body.
  const em = emailFrom(req);
  if (!em) return res.status(401).end();
  const who = em;
  if (!TYPES.has(t) || !VIEW.test(v) || !SID.test(sid) || !REF.test(ref)) return res.status(400).end();
  const id = t === 'click' ? String(b.id || '') : '';
  if (t === 'click' && !ID.test(id)) return res.status(400).end();
  const s = t === 'time' || t === 'section' ? Math.round(Number(b.s)) : 0;
  if ((t === 'time' || t === 'section') && !(s >= 1 && s <= 3600)) return res.status(400).end();
  const label = t === 'click' ? String(b.l || '').replace(/[\x00-\x1f]/g, ' ').trim().slice(0, 80) : '';
  const sec = t === 'section' ? String(b.sec || '').trim() : '';
  if (t === 'section' && !TEXT.test(sec)) return res.status(400).end();

  try {
    const ip = String(req.headers['x-forwarded-for'] || '').split(',')[0].trim() || 'unknown';
    const ipHash = createHash('sha256').update(ip + (process.env.HASH_SALT || '')).digest('hex').slice(0, 16);
    const minute = Math.floor(Date.now() / 60000);
    const count = await rpc('acg_hit', { p_key: `rl:${ipHash}:${minute}`, p_ttl: 120 });
    if (count > PER_MINUTE) return res.status(429).end();

    await insert('acg_events', { email: em, ref, sid, kind: t, view_key: v, element: id || null, label: label || null, section: sec || null, seconds: s || null });
    return res.status(204).end();
  } catch (e) {
    console.error('track: database call failed:', e.message);
    return res.status(500).end();
  }
}
