import { readFileSync } from 'node:fs';
import { join } from 'node:path';
import { emailFrom } from './_auth.js';

// Serves the dashboard only to signed-in visitors; everyone else gets the login page.
const dashboard = readFileSync(join(process.cwd(), 'private', 'dashboard.html'), 'utf8');
const login = readFileSync(join(process.cwd(), 'private', 'login.html'), 'utf8');

export default function handler(req, res) {
  if (req.method !== 'GET' && req.method !== 'HEAD') return res.status(405).end();
  res.setHeader('Content-Type', 'text/html; charset=utf-8');
  res.setHeader('Cache-Control', 'private, no-store');
  res.setHeader('X-Robots-Tag', 'noindex, nofollow');
  return res.status(200).send(emailFrom(req) ? dashboard : login);
}
