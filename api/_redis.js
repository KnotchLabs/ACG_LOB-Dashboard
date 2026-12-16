// Shared Upstash Redis helper. Credentials come from Vercel environment variables
// and never reach the browser.
const URL_ = process.env.KV_REST_API_URL || process.env.UPSTASH_REDIS_REST_URL;
const TOKEN = process.env.KV_REST_API_TOKEN || process.env.UPSTASH_REDIS_REST_TOKEN;

export async function redis(commands) {
  if (!URL_ || !TOKEN) throw new Error('Redis is not configured');
  const r = await fetch(URL_.replace(/\/$/, '') + '/pipeline', {
    method: 'POST',
    headers: { Authorization: 'Bearer ' + TOKEN, 'Content-Type': 'application/json' },
    body: JSON.stringify(commands),
  });
  if (!r.ok) throw new Error('Redis error ' + r.status);
  const out = await r.json();
  return out.map((x) => x.result);
}

// HGETALL comes back as a flat [field, value, ...] list.
export function toObj(list) {
  const o = {};
  for (let i = 0; list && i < list.length; i += 2) o[list[i]] = Number(list[i + 1]) || list[i + 1];
  return o;
}
