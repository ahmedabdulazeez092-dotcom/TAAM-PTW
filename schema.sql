-- =====================================================================
-- TAAM PTW Board — Supabase schema
-- Paste this whole file in: Supabase > SQL Editor > New query > Run
-- Security model: tables are locked (RLS on, no policies). The browser can
-- only call the functions below, and every function checks the session token.
-- PINs are stored hashed (bcrypt) and are never returned to the browser.
-- =====================================================================

create extension if not exists pgcrypto with schema extensions;

-- ---------- tables ----------
create table if not exists public.users (
  id         uuid primary key default gen_random_uuid(),
  phone      text unique not null,
  name       text not null,
  role       text not null check (role in ('pa','coordinator','viewer')),
  company    text not null default '',
  pin_hash   text not null,
  status     text not null default 'active' check (status in ('active','pending','rejected')),
  created_at timestamptz not null default now()
);

create table if not exists public.sessions (
  token      uuid primary key default gen_random_uuid(),
  user_id    uuid not null references public.users(id) on delete cascade,
  expires_at timestamptz not null
);

create table if not exists public.login_attempts (
  phone text not null,
  at    timestamptz not null default now(),
  ok    boolean not null
);
create index if not exists login_attempts_idx on public.login_attempts (phone, at desc);

create table if not exists public.areas (
  id    text primary key,
  name  text not null,
  x     int  not null default 100,
  y     int  not null default 100,
  sort  int  not null default 0
);

create table if not exists public.permits (
  id           uuid primary key default gen_random_uuid(),
  ptw_no       text not null,
  area_id      text references public.areas(id) on delete set null,
  sub_location text not null default '',
  description  text not null default '',
  type         text not null check (type in ('naked','nonNaked','cwp')),
  project      text not null default '',
  shift        text not null default 'Day',
  manpower     int  not null default 0,
  pob          int  not null default 0,
  status       text not null default 'planned' check (status in ('planned','active','closed')),
  pa_id        uuid references public.users(id) on delete set null,
  pa_name      text,
  pa_phone     text,
  planned_date date not null default current_date,
  created_at   timestamptz not null default now(),
  activated_at timestamptz,
  closed_at    timestamptz
);
create index if not exists permits_status_idx on public.permits (status);
create index if not exists permits_ptw_idx on public.permits (ptw_no);

alter table public.users          enable row level security;
alter table public.sessions       enable row level security;
alter table public.login_attempts enable row level security;
alter table public.areas          enable row level security;
alter table public.permits        enable row level security;
revoke all on public.users, public.sessions, public.login_attempts, public.areas, public.permits from anon, authenticated;

-- ---------- helpers (not callable from the browser) ----------
create or replace function public._norm_phone(p text) returns text
language sql immutable as $$
  select case
    when regexp_replace(coalesce(p,''), '\D', '', 'g') like '964%'
      then '0' || substr(regexp_replace(p, '\D', '', 'g'), 4)
    else regexp_replace(coalesce(p,''), '\D', '', 'g') end
$$;

create or replace function public._auth(p_token uuid, p_roles text[] default null)
returns public.users
language plpgsql security definer set search_path = public, extensions as $$
declare u public.users;
begin
  select us.* into u
  from sessions s join users us on us.id = s.user_id
  where s.token = p_token and s.expires_at > now() and us.status = 'active';
  if not found then raise exception 'unauthorized'; end if;
  if p_roles is not null and not (u.role = any(p_roles)) then raise exception 'forbidden'; end if;
  return u;
end $$;

create or replace function public._permit_json(p public.permits) returns jsonb
language sql immutable as $$
  select jsonb_build_object(
    'id',p.id,'ptw_no',p.ptw_no,'area_id',p.area_id,'sub_location',p.sub_location,'description',p.description,
    'type',p.type,'project',p.project,'shift',p.shift,'manpower',p.manpower,'pob',p.pob,'status',p.status,
    'pa_id',p.pa_id,'pa_name',p.pa_name,'pa_phone',p.pa_phone,'planned_date',p.planned_date,
    'activated_at',p.activated_at,'closed_at',p.closed_at,'created_at',p.created_at)
$$;

revoke execute on function public._auth(uuid, text[])   from public, anon, authenticated;
revoke execute on function public._permit_json(public.permits) from public, anon, authenticated;

-- ---------- login / session ----------
create or replace function public.login(p_phone text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare ph text := _norm_phone(p_phone); u users; fails int; t uuid;
begin
  delete from login_attempts where at < now() - interval '1 day';
  delete from sessions where expires_at < now();
  select count(*) into fails from login_attempts where phone = ph and ok = false and at > now() - interval '10 minutes';
  if fails >= 5 then return jsonb_build_object('error','locked'); end if;
  select * into u from users where phone = ph;
  if not found or u.pin_hash <> crypt(coalesce(p_pin,''), u.pin_hash) then
    insert into login_attempts(phone, ok) values (ph, false);
    return jsonb_build_object('error','invalid');
  end if;
  if u.status = 'pending' then return jsonb_build_object('error','pending'); end if;
  if u.status <> 'active' then return jsonb_build_object('error','invalid'); end if;
  delete from login_attempts where phone = ph;
  insert into sessions(user_id, expires_at) values (u.id, now() + interval '12 hours') returning token into t;
  return jsonb_build_object('token', t, 'user', jsonb_build_object('id',u.id,'name',u.name,'role',u.role,'phone',u.phone,'company',u.company));
end $$;

create or replace function public.logout(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
begin delete from sessions where token = p_token; return jsonb_build_object('ok',true); end $$;

create or replace function public.change_pin(p_token uuid, p_old text, p_new text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token);
begin
  if p_new !~ '^\d{4,8}$' then return jsonb_build_object('error','bad_pin'); end if;
  if u.pin_hash <> crypt(coalesce(p_old,''), u.pin_hash) then return jsonb_build_object('error','invalid'); end if;
  update users set pin_hash = crypt(p_new, gen_salt('bf')) where id = u.id;
  return jsonb_build_object('ok',true);
end $$;

-- public: a new PA asks for access, the coordinator approves
create or replace function public.request_access(p_name text, p_phone text, p_company text, p_pin text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare ph text := _norm_phone(p_phone);
begin
  if length(trim(coalesce(p_name,''))) < 3 or length(ph) < 8 then return jsonb_build_object('error','bad_input'); end if;
  if p_pin !~ '^\d{4,8}$' then return jsonb_build_object('error','bad_pin'); end if;
  if (select count(*) from users where status='pending') >= 30 then return jsonb_build_object('error','busy'); end if;
  if exists (select 1 from users where phone = ph) then return jsonb_build_object('error','exists'); end if;
  insert into users(phone,name,role,company,pin_hash,status)
  values (ph, trim(p_name), 'pa', trim(coalesce(p_company,'')), crypt(p_pin, gen_salt('bf')), 'pending');
  return jsonb_build_object('ok',true);
end $$;

-- ---------- board (everyone logged in) ----------
create or replace function public.board(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token); res jsonb;
begin
  select jsonb_build_object(
    'now', now(),
    'areas', (select coalesce(jsonb_agg(to_jsonb(a) order by a.sort, a.name),'[]') from areas a),
    'permits', (select coalesce(jsonb_agg(_permit_json(p) order by coalesce(p.activated_at,p.created_at) desc),'[]')
                from permits p
                where (p.status = 'active')
                   or (p.status = 'closed' and p.closed_at > now() - interval '24 hours')
                   or (p.status = 'planned' and u.role <> 'viewer' and p.planned_date >= current_date - 1))
  ) into res;
  return res;
end $$;

-- ---------- permits ----------
create or replace function public.activate_permit(p_token uuid, p_id uuid, p_area text, p_pob int, p_pa uuid default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['pa','coordinator']); pa users; p permits;
begin
  if not exists (select 1 from areas where id = p_area) then return jsonb_build_object('error','area'); end if;
  if u.role = 'coordinator' and p_pa is not null then select * into pa from users where id = p_pa; else pa := u; end if;
  update permits set status='active', area_id=p_area, pob=greatest(coalesce(p_pob,0),0),
         pa_id=pa.id, pa_name=pa.name, pa_phone=pa.phone, activated_at=now(), closed_at=null
   where id = p_id and status = 'planned' returning * into p;
  if not found then return jsonb_build_object('error','not_planned'); end if;
  return jsonb_build_object('ok',true,'permit',_permit_json(p));
end $$;

create or replace function public.create_permit(p_token uuid, p jsonb, p_activate boolean default false) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['pa','coordinator']); r permits; no text := trim(coalesce(p->>'ptw_no',''));
begin
  if no = '' then return jsonb_build_object('error','ptw_no'); end if;
  if (p->>'type') not in ('naked','nonNaked','cwp') then return jsonb_build_object('error','type'); end if;
  if exists (select 1 from permits where ptw_no = no and status <> 'closed') then return jsonb_build_object('error','duplicate'); end if;
  if p_activate and not exists (select 1 from areas where id = p->>'area_id') then return jsonb_build_object('error','area'); end if;
  insert into permits(ptw_no, area_id, sub_location, description, type, project, shift, manpower, pob, status, pa_id, pa_name, pa_phone, activated_at)
  values (no, nullif(p->>'area_id',''), left(coalesce(p->>'sub_location',''),200), left(coalesce(p->>'description',''),1500),
          p->>'type', left(coalesce(p->>'project',''),80), coalesce(nullif(p->>'shift',''),'Day'),
          greatest(coalesce((p->>'manpower')::int,0),0), greatest(coalesce((p->>'pob')::int,0),0),
          case when p_activate then 'active' else 'planned' end,
          case when p_activate then u.id end, case when p_activate then u.name end, case when p_activate then u.phone end,
          case when p_activate then now() end)
  returning * into r;
  return jsonb_build_object('ok',true,'permit',_permit_json(r));
end $$;

create or replace function public.close_permit(p_token uuid, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['pa','coordinator']); p permits;
begin
  update permits set status='closed', closed_at=now()
   where id = p_id and status = 'active' and (u.role = 'coordinator' or pa_id = u.id) returning * into p;
  if not found then return jsonb_build_object('error','not_allowed'); end if;
  return jsonb_build_object('ok',true);
end $$;

-- coordinator: edit fields, send back to planned, delete
create or replace function public.update_permit(p_token uuid, p_id uuid, p jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']); r permits;
begin
  update permits set
    ptw_no       = coalesce(nullif(trim(p->>'ptw_no'),''), ptw_no),
    area_id      = case when p ? 'area_id' then nullif(p->>'area_id','') else area_id end,
    sub_location = coalesce(left(p->>'sub_location',200), sub_location),
    description  = coalesce(left(p->>'description',1500), description),
    type         = coalesce(nullif(p->>'type',''), type),
    project      = coalesce(left(p->>'project',80), project),
    shift        = coalesce(nullif(p->>'shift',''), shift),
    manpower     = coalesce((p->>'manpower')::int, manpower),
    pob          = coalesce((p->>'pob')::int, pob),
    status       = coalesce(nullif(p->>'status',''), status),
    activated_at = case when p->>'status' = 'planned' then null else activated_at end,
    pa_id        = case when p->>'status' = 'planned' then null else pa_id end,
    pa_name      = case when p->>'status' = 'planned' then null else pa_name end,
    pa_phone     = case when p->>'status' = 'planned' then null else pa_phone end,
    closed_at    = case when p->>'status' = 'closed' and closed_at is null then now()
                        when p->>'status' in ('planned','active') then null else closed_at end
  where id = p_id returning * into r;
  if not found then return jsonb_build_object('error','not_found'); end if;
  return jsonb_build_object('ok',true,'permit',_permit_json(r));
end $$;

create or replace function public.delete_permit(p_token uuid, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin delete from permits where id = p_id; return jsonb_build_object('ok',true); end $$;

-- coordinator: daily import of the PTW request register (array of rows)
create or replace function public.import_permits(p_token uuid, p_rows jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']); r jsonb; added int := 0; skipped int := 0; no text;
begin
  for r in select * from jsonb_array_elements(p_rows) loop
    no := trim(coalesce(r->>'ptw_no',''));
    if no = '' or (r->>'type') not in ('naked','nonNaked','cwp')
       or exists (select 1 from permits where ptw_no = no and status <> 'closed') then
      skipped := skipped + 1; continue;
    end if;
    insert into permits(ptw_no, area_id, sub_location, description, type, project, shift, manpower)
    values (no, case when exists (select 1 from areas where id = r->>'area_id') then r->>'area_id' end,
            left(coalesce(r->>'sub_location',''),200), left(coalesce(r->>'description',''),1500), r->>'type',
            left(coalesce(r->>'project',''),80), coalesce(nullif(r->>'shift',''),'Day'), greatest(coalesce((r->>'manpower')::int,0),0));
    added := added + 1;
  end loop;
  return jsonb_build_object('ok',true,'added',added,'skipped',skipped);
end $$;

-- ---------- coordinator: users ----------
create or replace function public.list_users(p_token uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin
  return (select coalesce(jsonb_agg(jsonb_build_object('id',x.id,'name',x.name,'phone',x.phone,'role',x.role,'company',x.company,'status',x.status,'created_at',x.created_at)
          order by (x.status='pending') desc, x.role, x.name),'[]') from users x where x.status <> 'rejected');
end $$;

create or replace function public.save_user(p_token uuid, p_id uuid, p_name text, p_phone text, p_role text, p_company text, p_pin text default null) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']); ph text := _norm_phone(p_phone);
begin
  if p_role not in ('pa','coordinator','viewer') or length(trim(coalesce(p_name,''))) < 2 or length(ph) < 8 then
    return jsonb_build_object('error','bad_input'); end if;
  if p_pin is not null and p_pin <> '' and p_pin !~ '^\d{4,8}$' then return jsonb_build_object('error','bad_pin'); end if;
  if p_id is null then
    if coalesce(p_pin,'') = '' then return jsonb_build_object('error','bad_pin'); end if;
    if exists (select 1 from users where phone = ph) then return jsonb_build_object('error','exists'); end if;
    insert into users(phone,name,role,company,pin_hash) values (ph, trim(p_name), p_role, trim(coalesce(p_company,'')), crypt(p_pin, gen_salt('bf')));
  else
    if exists (select 1 from users where phone = ph and id <> p_id) then return jsonb_build_object('error','exists'); end if;
    if p_id = u.id and p_role <> 'coordinator' then return jsonb_build_object('error','self_role'); end if;
    update users set name=trim(p_name), phone=ph, role=p_role, company=trim(coalesce(p_company,'')),
           pin_hash = case when coalesce(p_pin,'') <> '' then crypt(p_pin, gen_salt('bf')) else pin_hash end
     where id = p_id;
    if coalesce(p_pin,'') <> '' then delete from sessions where user_id = p_id and p_id <> u.id; end if;
  end if;
  return jsonb_build_object('ok',true);
end $$;

create or replace function public.delete_user(p_token uuid, p_id uuid) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin
  if p_id = u.id then return jsonb_build_object('error','self'); end if;
  delete from users where id = p_id; return jsonb_build_object('ok',true);
end $$;

create or replace function public.resolve_request(p_token uuid, p_id uuid, p_approve boolean) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin
  if p_approve then update users set status='active' where id = p_id and status='pending';
  else delete from users where id = p_id and status='pending'; end if;
  return jsonb_build_object('ok',true);
end $$;

-- ---------- coordinator: areas / map pins ----------
create or replace function public.save_area(p_token uuid, p_id text, p_name text, p_x int, p_y int, p_sort int default 0) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin
  if coalesce(trim(p_id),'') = '' or coalesce(trim(p_name),'') = '' then return jsonb_build_object('error','bad_input'); end if;
  insert into areas(id,name,x,y,sort) values (trim(p_id), trim(p_name), p_x, p_y, coalesce(p_sort,0))
  on conflict (id) do update set name=excluded.name, x=excluded.x, y=excluded.y, sort=excluded.sort;
  return jsonb_build_object('ok',true);
end $$;

create or replace function public.delete_area(p_token uuid, p_id text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']);
begin delete from areas where id = p_id; return jsonb_build_object('ok',true); end $$;

-- ---------- expose only the public entry points ----------
revoke execute on all functions in schema public from public;
grant execute on function public.login(text,text)                        to anon, authenticated;
grant execute on function public.request_access(text,text,text,text)     to anon, authenticated;
grant execute on function public.logout(uuid)                            to anon, authenticated;
grant execute on function public.change_pin(uuid,text,text)              to anon, authenticated;
grant execute on function public.board(uuid)                             to anon, authenticated;
grant execute on function public.activate_permit(uuid,uuid,text,int,uuid) to anon, authenticated;
grant execute on function public.create_permit(uuid,jsonb,boolean)       to anon, authenticated;
grant execute on function public.close_permit(uuid,uuid)                 to anon, authenticated;
grant execute on function public.update_permit(uuid,uuid,jsonb)          to anon, authenticated;
grant execute on function public.delete_permit(uuid,uuid)                to anon, authenticated;
grant execute on function public.import_permits(uuid,jsonb)              to anon, authenticated;
grant execute on function public.list_users(uuid)                        to anon, authenticated;
grant execute on function public.save_user(uuid,uuid,text,text,text,text,text) to anon, authenticated;
grant execute on function public.delete_user(uuid,uuid)                  to anon, authenticated;
grant execute on function public.resolve_request(uuid,uuid,boolean)      to anon, authenticated;
grant execute on function public.save_area(uuid,text,text,int,int,int)   to anon, authenticated;
grant execute on function public.delete_area(uuid,text)                  to anon, authenticated;
