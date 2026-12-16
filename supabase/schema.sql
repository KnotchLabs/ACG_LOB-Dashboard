-- Run this once in Supabase: SQL Editor -> New query -> paste -> Run.
-- Tables are locked down (row level security on, no public policies), so only
-- the server-side service key used by the Vercel functions can touch them.

create table if not exists acg_events (
  id        bigint generated always as identity primary key,
  ts        timestamptz not null default now(),
  email     text not null,
  ref       text not null default 'none',
  sid       text not null,
  kind      text not null,
  view_key  text not null,
  element   text,
  label     text,
  section   text,
  seconds   int
);
-- Upgrades for a table created by an earlier version of this file (safe to re-run).
alter table acg_events add column if not exists label text;
alter table acg_events add column if not exists section text;
alter table acg_events drop constraint if exists acg_events_kind_check;
alter table acg_events add constraint acg_events_kind_check check (kind in ('view', 'click', 'time', 'section'));
create index if not exists acg_events_ts_idx on acg_events (ts desc);
create index if not exists acg_events_email_idx on acg_events (email);
alter table acg_events enable row level security;

create table if not exists acg_rate (
  key     text primary key,
  n       int not null default 0,
  expires timestamptz not null
);
alter table acg_rate enable row level security;

-- Atomic counter used for rate limiting (tracking events and login attempts).
create or replace function acg_hit(p_key text, p_ttl int) returns int
language plpgsql security definer set search_path = public as $$
declare c int;
begin
  if random() < 0.05 then delete from acg_rate where expires < now(); end if;
  insert into acg_rate (key, n, expires) values (p_key, 1, now() + make_interval(secs => p_ttl))
  on conflict (key) do update set n = acg_rate.n + 1
  returning n into c;
  return c;
end $$;

-- Everything the private usage page shows, in one call.
create or replace function acg_stats() returns jsonb
language sql security definer stable set search_path = public as $$
  with pv as (select email, view_key k, count(*) n from acg_events where kind = 'view' group by 1, 2),
       pc as (select email, element k, count(*) n from acg_events where kind = 'click' group by 1, 2),
       pt as (select email, view_key k, sum(seconds) n from acg_events where kind = 'time' group by 1, 2),
       ps as (select email, section k, sum(seconds) n from acg_events where kind = 'section' group by 1, 2),
       pp as (select email, min(ts) first_seen, max(ts) last_seen, count(distinct sid) sessions,
                     (array_agg(ref order by ts desc))[1] ref
              from acg_events group by email)
  select jsonb_build_object(
    'views',  coalesce((select jsonb_object_agg(k, n) from (select view_key k, count(*) n from acg_events where kind = 'view' group by 1) x), '{}'::jsonb),
    'time',   coalesce((select jsonb_object_agg(k, n) from (select view_key k, sum(seconds) n from acg_events where kind = 'time' group by 1) x), '{}'::jsonb),
    'clicks', coalesce((select jsonb_agg(x) from (select element k, max(label) label, count(*) n from acg_events where kind = 'click' group by element order by count(*) desc) x), '[]'::jsonb),
    'sections', coalesce((select jsonb_agg(x) from (select section k, count(distinct email) people, sum(seconds) seconds from acg_events where kind = 'section' group by section order by sum(seconds) desc) x), '[]'::jsonb),
    'people', coalesce((select jsonb_object_agg(pp.email, jsonb_build_object(
                'meta', jsonb_build_object('first', pp.first_seen, 'last', pp.last_seen, 'ref', pp.ref),
                'sessions', pp.sessions,
                'views',    coalesce((select jsonb_object_agg(k, n) from pv where pv.email = pp.email), '{}'::jsonb),
                'clicks',   coalesce((select jsonb_object_agg(k, n) from pc where pc.email = pp.email), '{}'::jsonb),
                'time',     coalesce((select jsonb_object_agg(k, n) from pt where pt.email = pp.email), '{}'::jsonb),
                'sections', coalesce((select jsonb_object_agg(k, n) from ps where ps.email = pp.email), '{}'::jsonb)))
              from pp), '{}'::jsonb),
    'log',    coalesce((select jsonb_agg(l) from (
                select ts, kind as t, view_key as v, element as id, label, section as sec, seconds as s, ref, email as em, sid
                from acg_events order by ts desc, id desc limit 2000) l), '[]'::jsonb)
  );
$$;

-- Keep these callable only by the server-side service key.
revoke all on function acg_hit(text, int) from public, anon, authenticated;
revoke all on function acg_stats() from public, anon, authenticated;
grant execute on function acg_hit(text, int) to service_role;
grant execute on function acg_stats() to service_role;
