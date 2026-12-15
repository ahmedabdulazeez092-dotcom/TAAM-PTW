-- =====================================================================
-- TAAM PTW Board — update 2 (run ONCE on the database you already created)
-- Supabase > SQL Editor > New query > paste all > Run
-- Adds: free-text area for PAs, "create area from text" for the office,
--       and the missing map areas (ABS legend + your Active PTW sheet).
-- =====================================================================
alter table public.permits add column if not exists area_text text not null default '';

create or replace function public._permit_json(p public.permits) returns jsonb
language sql immutable as $$
  select jsonb_build_object(
    'id',p.id,'ptw_no',p.ptw_no,'area_id',p.area_id,'area_text',p.area_text,'sub_location',p.sub_location,'description',p.description,
    'type',p.type,'project',p.project,'shift',p.shift,'manpower',p.manpower,'pob',p.pob,'status',p.status,
    'pa_id',p.pa_id,'pa_name',p.pa_name,'pa_phone',p.pa_phone,'planned_date',p.planned_date,
    'activated_at',p.activated_at,'closed_at',p.closed_at,'created_at',p.created_at)
$$;
revoke execute on function public._permit_json(public.permits) from public, anon, authenticated;

drop function if exists public.activate_permit(uuid,uuid,text,int,uuid);
create or replace function public.activate_permit(p_token uuid, p_id uuid, p_area text, p_pob int, p_pa uuid default null, p_area_text text default '') returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['pa','coordinator']); pa users; p permits;
        aid text := nullif(trim(coalesce(p_area,'')),''); atx text := left(trim(coalesce(p_area_text,'')),80);
begin
  if aid is not null then
    if not exists (select 1 from areas where id = aid) then return jsonb_build_object('error','area'); end if;
    atx := '';
  elsif atx = '' then return jsonb_build_object('error','area');
  end if;
  if u.role = 'coordinator' and p_pa is not null then select * into pa from users where id = p_pa; else pa := u; end if;
  update permits set status='active', area_id=aid, area_text=atx, pob=greatest(coalesce(p_pob,0),0),
         pa_id=pa.id, pa_name=pa.name, pa_phone=pa.phone, activated_at=now(), closed_at=null
   where id = p_id and status = 'planned' returning * into p;
  if not found then return jsonb_build_object('error','not_planned'); end if;
  return jsonb_build_object('ok',true,'permit',_permit_json(p));
end $$;

create or replace function public.create_permit(p_token uuid, p jsonb, p_activate boolean default false) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['pa','coordinator']); r permits; no text := trim(coalesce(p->>'ptw_no',''));
        aid text := nullif(trim(coalesce(p->>'area_id','')),''); atx text := left(trim(coalesce(p->>'area_text','')),80);
begin
  if no = '' then return jsonb_build_object('error','ptw_no'); end if;
  if (p->>'type') not in ('naked','nonNaked','cwp') then return jsonb_build_object('error','type'); end if;
  if exists (select 1 from permits where ptw_no = no and status <> 'closed') then return jsonb_build_object('error','duplicate'); end if;
  if aid is not null then
    if not exists (select 1 from areas where id = aid) then return jsonb_build_object('error','area'); end if;
    atx := '';
  elsif p_activate and atx = '' then return jsonb_build_object('error','area');
  end if;
  insert into permits(ptw_no, area_id, area_text, sub_location, description, type, project, shift, manpower, pob, status, pa_id, pa_name, pa_phone, activated_at)
  values (no, aid, atx, left(coalesce(p->>'sub_location',''),200), left(coalesce(p->>'description',''),1500),
          p->>'type', left(coalesce(p->>'project',''),80), coalesce(nullif(p->>'shift',''),'Day'),
          greatest(coalesce((p->>'manpower')::int,0),0), greatest(coalesce((p->>'pob')::int,0),0),
          case when p_activate then 'active' else 'planned' end,
          case when p_activate then u.id end, case when p_activate then u.name end, case when p_activate then u.phone end,
          case when p_activate then now() end)
  returning * into r;
  return jsonb_build_object('ok',true,'permit',_permit_json(r));
end $$;

create or replace function public.update_permit(p_token uuid, p_id uuid, p jsonb) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']); r permits;
begin
  update permits set
    ptw_no       = coalesce(nullif(trim(p->>'ptw_no'),''), ptw_no),
    area_id      = case when p ? 'area_id' then nullif(p->>'area_id','') else area_id end,
    area_text    = case when p ? 'area_text' then left(trim(coalesce(p->>'area_text','')),80)
                        when nullif(p->>'area_id','') is not null then '' else area_text end,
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

-- coordinator: turn a free-text area written by PAs into a real map area
create or replace function public.add_area_from_text(p_token uuid, p_text text, p_id text) returns jsonb
language plpgsql security definer set search_path = public, extensions as $$
declare u users := _auth(p_token, array['coordinator']); n int; aid text := trim(coalesce(p_id,'')); nm text := trim(coalesce(p_text,''));
begin
  if aid = '' or nm = '' then return jsonb_build_object('error','bad_input'); end if;
  if exists (select 1 from areas where id = aid) then return jsonb_build_object('error','exists'); end if;
  insert into areas(id,name,x,y,sort) values (aid, nm, 811, 458, (select coalesce(max(sort),0)+1 from areas));
  update permits set area_id = aid, area_text = '' where area_id is null and area_text = nm;
  get diagnostics n = row_count;
  return jsonb_build_object('ok',true,'moved',n);
end $$;
revoke execute on function public.add_area_from_text(uuid,text,text) from public;
grant execute on function public.add_area_from_text(uuid,text,text) to anon, authenticated;
revoke execute on function public.activate_permit(uuid,uuid,text,int,uuid,text) from public;
grant execute on function public.activate_permit(uuid,uuid,text,int,uuid,text) to anon, authenticated;

-- the ABS legend calls it BR-MAB (not GR-MAB): rename safely
insert into public.areas(id,name,x,y,sort) values ('BR-MAB','BR-MAB · MAB Area',443,613,16) on conflict (id) do nothing;
update public.permits set area_id='BR-MAB' where area_id='GR-MAB';
delete from public.areas where id='GR-MAB';

-- Areas from the ABS legend and from the TAAM "Active PTW" sheet that were missing (x,y = pin on the 1623x917 map; drag them from the board > "تعديل مواضع الخريطة")
insert into public.areas(id,name,x,y,sort) values
 ('BR-W-B','BR-W-B · Berm West',641,430,100),
 ('BR-TK1-VENT','TK01 · New Ventline',770,415,101),
 ('BR-TK2-VENT','TK02 · New Ventline',940,415,102),
 ('PIPE-RACK-1','Pipe Rack 1',720,560,103),
 ('PIPE-RACK-2','Pipe Rack 2',770,548,104),
 ('PIPE-RACK-3','Pipe Rack 3',820,560,105),
 ('LP-MAN','LP-MAN · Manifold',800,722,106),
 ('KOD-101','KOD 101',990,690,107),
 ('D-D','D&D',1010,610,108),
 ('STRIP-COL','Stripping Column',740,640,109),
 ('OIL-RECIRC','Oil Recirculation Pump',760,690,110),
 ('CAC','CAC',520,745,111)
on conflict (id) do nothing;
