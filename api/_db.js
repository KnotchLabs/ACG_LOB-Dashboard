// Supabase helper (REST). Credentials come from Vercel environment variables
// and never reach the browser. Uses the server-side service key.
const URL_ = (process.env.SUPABASE_URL || '').replace(/\/$/, '');
const KEY = process.env.SUPABASE_SERVICE_ROLE_KEY || '';

async function call(path, body, extra = {}) {
  if (!URL_ || !KEY) throw new Error('Supabase is not configured');
  const headers = { apikey: KEY, 'Content-Type': 'application/json', ...extra };
  if (KEY.startsWith('eyJ')) headers.Authorization = 'Bearer ' + KEY; // legacy JWT-style keys
  const r = await fetch(URL_ + '/rest/v1/' + path, { method: 'POST', headers, body: JSON.stringify(body) });
  if (!r.ok) throw new Error('Supabase error ' + r.status);
  return r.status === 204 ? null : r.json();
}

// Call a database function and return its result.
export const rpc = (fn, args = {}) => call('rpc/' + fn, args);

// Add one row to a table.
export const insert = (table, row) => call(table, row, { Prefer: 'return=minimal' });
