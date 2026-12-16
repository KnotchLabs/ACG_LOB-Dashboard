import { createHmac, timingSafeEqual } from 'node:crypto';

// Signed login cookie shared by the page, login and tracking functions.
// Needs the AUTH_SECRET environment variable (16+ characters).
export const EMAIL_RE = /^[^\s@]{1,64}@[^\s@]{1,80}\.[^\s@]{2,20}$/;

const mac = (p) => createHmac('sha256', process.env.AUTH_SECRET || '').update(p).digest('base64url');
export const configured = () => (process.env.AUTH_SECRET || '').length >= 16 && (process.env.SITE_PASSWORD || '').length >= 8;

export function makeCookie(email) {
  const p = Buffer.from(email).toString('base64url');
  return `acg_auth=${p}.${mac(p)}; Path=/; Max-Age=2592000; HttpOnly; Secure; SameSite=Lax`;
}

// Returns the signed-in email, or null.
export function emailFrom(req) {
  if ((process.env.AUTH_SECRET || '').length < 16) return null;
  const m = /(?:^|;\s*)acg_auth=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  const [p, sig] = m[1].split('.');
  if (!p || !sig) return null;
  const a = Buffer.from(sig), b = Buffer.from(mac(p));
  if (a.length !== b.length || !timingSafeEqual(a, b)) return null;
  const email = Buffer.from(p, 'base64url').toString();
  return EMAIL_RE.test(email) ? email : null;
}
