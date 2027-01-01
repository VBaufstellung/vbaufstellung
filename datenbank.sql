-- U18-Lernplattform VC Smash: Datenbank für Login und Traineransicht.
-- Die Tabellen liegen im Schema "u18", das von aussen nicht erreichbar ist.
-- Die Website darf nur die Funktionen public.u18_* aufrufen, und jede prüft zuerst die Anmeldung.
create schema if not exists extensions;
create extension if not exists pgcrypto with schema extensions;
create schema if not exists u18;
revoke all on schema u18 from public;

create table if not exists u18.person (
  id uuid primary key default gen_random_uuid(),
  name text not null check (length(name) between 2 and 24),
  pw text not null,
  rolle text not null default 'spielerin' check (rolle in ('spielerin','trainer')),
  neu boolean not null default true,          -- muss beim nächsten Login ein eigenes Passwort wählen
  fehl int not null default 0,
  gesperrt_bis timestamptz,
  erstellt timestamptz not null default now()
);
create unique index if not exists person_name on u18.person (lower(name));
create table if not exists u18.sitzung (
  hash bytea primary key,
  person uuid not null references u18.person on delete cascade,
  bis timestamptz not null
);
create table if not exists u18.arbeit (
  person uuid not null references u18.person on delete cascade,
  aufgabe text not null check (aufgabe ~ '^[a-z]{2,20}$'),
  punkte text check (length(punkte) <= 20),
  geteilt boolean not null default false,
  gedanken text check (length(gedanken) <= 3000),
  vorhaben text check (length(vorhaben) <= 500),
  feedback text check (length(feedback) <= 1000),
  fertig timestamptz not null default now(),
  primary key (person, aufgabe),
  check (geteilt or (gedanken is null and vorhaben is null))   -- Privates wird nie gespeichert
);
create table if not exists u18.video (
  eins boolean primary key default true check (eins),
  url text not null default '', loesung text not null default ''
);
insert into u18.video default values on conflict do nothing;
-- Punkte pro Satz, z. B. {"uebung":[3,4]}
alter table u18.arbeit add column if not exists details jsonb check (length(details::text) <= 2000);
-- Videosätze für die Rotationsaufgabe. clips: pro Zeile Startzeit und Position der Passeuse, z. B. "0:43 6"
create table if not exists u18.satz (
  id uuid primary key default gen_random_uuid(),
  titel text not null check (length(titel) between 2 and 80),
  url text not null check (url ~ '^https://(www\.|m\.)?(youtube\.com|youtu\.be)/' and length(url) <= 300),
  info text not null default '' check (length(info) <= 400),
  dia text not null default '' check (dia ~ '^[0-9]{0,2}$'),
  clips text not null check (length(clips) between 4 and 1000),
  erstellt timestamptz not null default now()
);
alter table u18.person enable row level security;
alter table u18.sitzung enable row level security;
alter table u18.arbeit enable row level security;
alter table u18.video enable row level security;
alter table u18.satz enable row level security;
revoke all on all tables in schema u18 from public;

-- Hilfsfunktionen (nicht von aussen aufrufbar)
create or replace function u18.startpasswort() returns text language sql volatile set search_path = '' as $$
  -- zwei Wörter und drei Ziffern, zum Beispiel netz-sonne-482; gilt nur bis zum ersten Login
  select w[get_byte(b, 0) % 32 + 1] || '-' || w[get_byte(b, 1) % 32 + 1] || '-' || (100 + (get_byte(b, 2) * 256 + get_byte(b, 3)) % 900)
  from (select extensions.gen_random_bytes(4) b, array['ball','netz','block','pass','feld','punkt','satz','halle','sonne','wolke','berg','wald','fluss','stern','mond','regen',
    'tiger','adler','fuchs','panda','delfin','igel','biene','koala','apfel','mango','birne','melone','kiwi','brot','suppe','pizza'] w) x $$;
create or replace function u18.wer(p_token text, p_trainer boolean default false) returns u18.person
language plpgsql stable set search_path = '' as $$
declare p u18.person;
begin
  select q.* into p from u18.sitzung s join u18.person q on q.id = s.person
   where s.hash = extensions.digest(coalesce(p_token, ''), 'sha256') and s.bis > now();
  if p.id is null then raise exception 'SITZUNG'; end if;
  if p_trainer and (p.rolle <> 'trainer' or p.neu) then raise exception 'VERBOTEN'; end if;
  return p;
end $$;
create or replace function u18.anlegen(p_name text, p_rolle text) returns text
language plpgsql volatile set search_path = '' as $$
declare s text := u18.startpasswort(); n text := btrim(p_name);
begin
  if n is null or length(n) not between 2 and 24 then raise exception 'NAME'; end if;
  if exists (select 1 from u18.person where lower(name) = lower(n)) then raise exception 'NAME_BESETZT'; end if;
  insert into u18.person (name, pw, rolle) values (n, extensions.crypt(s, extensions.gen_salt('bf', 10)), p_rolle);
  return s;
end $$;

-- Anmelden: nach 5 falschen Versuchen 5 Minuten Pause
create or replace function public.u18_anmelden(p_name text, p_pw text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p u18.person; t text;
begin
  select * into p from u18.person where lower(name) = lower(btrim(p_name)) for update;
  if p.id is null then
    perform extensions.crypt(coalesce(p_pw, ''), extensions.gen_salt('bf', 10));
    return jsonb_build_object('fehler', 'FALSCH');
  end if;
  if p.gesperrt_bis > now() then return jsonb_build_object('fehler', 'GESPERRT'); end if;
  if p.pw <> extensions.crypt(coalesce(p_pw, ''), p.pw) then
    update u18.person set fehl = case when fehl >= 4 then 0 else fehl + 1 end,
      gesperrt_bis = case when fehl >= 4 then now() + interval '5 minutes' end where id = p.id;
    return jsonb_build_object('fehler', 'FALSCH');
  end if;
  update u18.person set fehl = 0, gesperrt_bis = null where id = p.id;
  delete from u18.sitzung where bis < now();
  t := encode(extensions.gen_random_bytes(32), 'hex');
  insert into u18.sitzung values (extensions.digest(t, 'sha256'), p.id, now() + interval '30 days');
  return jsonb_build_object('token', t, 'id', p.id, 'name', p.name, 'rolle', p.rolle, 'neu', p.neu);
end $$;
create or replace function public.u18_abmelden(p_token text) returns void
language sql security definer set search_path = '' as $$
  delete from u18.sitzung where hash = extensions.digest(coalesce(p_token, ''), 'sha256') $$;
create or replace function public.u18_passwort(p_token text, p_alt text, p_neu text) returns void
language plpgsql security definer set search_path = '' as $$
declare p u18.person := u18.wer(p_token);
begin
  if p.pw <> extensions.crypt(coalesce(p_alt, ''), p.pw) then raise exception 'FALSCH'; end if;
  if p_neu is null or length(p_neu) < 8 or octet_length(p_neu) > 72 or p_neu = p_alt or lower(p_neu) = lower(p.name) then raise exception 'PW_KURZ'; end if;
  update u18.person set pw = extensions.crypt(p_neu, extensions.gen_salt('bf', 10)), neu = false where id = p.id;
  delete from u18.sitzung where person = p.id and hash <> extensions.digest(p_token, 'sha256');
end $$;

-- Spielerin
create or replace function public.u18_stand(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
declare p u18.person := u18.wer(p_token);
begin
  return jsonb_build_object(
    'arbeiten', coalesce((select jsonb_agg(to_jsonb(a) - 'person') from u18.arbeit a where a.person = p.id), '[]'),
    'saetze', coalesce((select jsonb_agg(to_jsonb(z) order by z.erstellt) from u18.satz z), '[]'),
    'video', (select jsonb_build_object('url', url, 'loesung', loesung) from u18.video));
end $$;
drop function if exists public.u18_speichern(text, text, text, boolean, text, text);
create or replace function public.u18_speichern(p_token text, p_aufgabe text, p_punkte text, p_geteilt boolean, p_gedanken text, p_vorhaben text, p_details jsonb default null) returns void
language plpgsql security definer set search_path = '' as $$
declare p u18.person := u18.wer(p_token); g boolean := coalesce(p_geteilt, false);
begin
  if p.neu then raise exception 'VERBOTEN'; end if;
  if p_aufgabe not in ('rotationen','schlaf','beobachten','mental','ernaehrung','zyklus') then raise exception 'AUFGABE'; end if;
  if p_aufgabe = 'zyklus' then g := false; end if;
  insert into u18.arbeit (person, aufgabe, punkte, geteilt, gedanken, vorhaben, details)
  values (p.id, p_aufgabe, p_punkte, g, case when g then p_gedanken end, case when g then p_vorhaben end, p_details)
  on conflict (person, aufgabe) do update set punkte = excluded.punkte, geteilt = excluded.geteilt,
    gedanken = excluded.gedanken, vorhaben = excluded.vorhaben, details = excluded.details, fertig = now();
end $$;

-- Trainer
create or replace function public.u18_team(p_token text) returns jsonb
language plpgsql security definer set search_path = '' as $$
begin
  perform u18.wer(p_token, true);
  return jsonb_build_object(
    'personen', coalesce((select jsonb_agg(jsonb_build_object('id', id, 'name', name, 'rolle', rolle, 'neu', neu) order by lower(name)) from u18.person), '[]'),
    'arbeiten', coalesce((select jsonb_agg(to_jsonb(a)) from u18.arbeit a), '[]'),
    'saetze', coalesce((select jsonb_agg(to_jsonb(z) order by z.erstellt) from u18.satz z), '[]'),
    'video', (select jsonb_build_object('url', url, 'loesung', loesung) from u18.video));
end $$;
create or replace function public.u18_person_neu(p_token text, p_name text, p_trainer boolean) returns text
language plpgsql security definer set search_path = '' as $$
begin
  perform u18.wer(p_token, true);
  return u18.anlegen(p_name, case when p_trainer then 'trainer' else 'spielerin' end);
end $$;
create or replace function public.u18_person_reset(p_token text, p_person uuid) returns text
language plpgsql security definer set search_path = '' as $$
declare s text := u18.startpasswort();
begin
  perform u18.wer(p_token, true);
  update u18.person set pw = extensions.crypt(s, extensions.gen_salt('bf', 10)), neu = true, fehl = 0, gesperrt_bis = null where id = p_person;
  if not found then raise exception 'PERSON'; end if;
  delete from u18.sitzung where person = p_person;
  return s;
end $$;
create or replace function public.u18_person_weg(p_token text, p_person uuid) returns void
language plpgsql security definer set search_path = '' as $$
declare p u18.person := u18.wer(p_token, true);
begin
  if p.id = p_person then raise exception 'SELBST'; end if;
  delete from u18.person where id = p_person;
end $$;
create or replace function public.u18_feedback(p_token text, p_person uuid, p_aufgabe text, p_text text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform u18.wer(p_token, true);
  update u18.arbeit set feedback = nullif(btrim(p_text), '') where person = p_person and aufgabe = p_aufgabe;
  if not found then raise exception 'AUFGABE'; end if;
end $$;
create or replace function public.u18_video(p_token text, p_url text, p_loesung text) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform u18.wer(p_token, true);
  if p_url <> '' and p_url !~ '^https://(www\.|m\.)?(youtube\.com|youtu\.be)/' or length(p_url) > 300 or length(p_loesung) > 2000 then raise exception 'VIDEO'; end if;
  update u18.video set url = p_url, loesung = p_loesung where eins;
end $$;
create or replace function public.u18_satz(p_token text, p_id uuid, p_titel text, p_url text, p_info text, p_dia text, p_clips text) returns uuid
language plpgsql security definer set search_path = '' as $$
declare i uuid;
begin
  perform u18.wer(p_token, true);
  if p_id is null then
    if (select count(*) from u18.satz) >= 30 then raise exception 'VIDEO'; end if;
    insert into u18.satz (titel, url, info, dia, clips) values (btrim(p_titel), p_url, p_info, p_dia, p_clips) returning id into i;
  else
    update u18.satz set titel = btrim(p_titel), url = p_url, info = p_info, dia = p_dia, clips = p_clips where id = p_id returning id into i;
  end if;
  return i;
exception when check_violation then raise exception 'VIDEO';
end $$;
create or replace function public.u18_satz_weg(p_token text, p_id uuid) returns void
language plpgsql security definer set search_path = '' as $$
begin
  perform u18.wer(p_token, true);
  delete from u18.satz where id = p_id;
end $$;

revoke execute on all functions in schema u18 from public;
do $$ declare f regprocedure; begin
  for f in select p.oid::regprocedure from pg_proc p join pg_namespace n on n.oid = p.pronamespace
           where n.nspname = 'public' and p.proname like 'u18\_%' loop
    execute format('revoke execute on function %s from public', f);
    execute format('grant execute on function %s to anon', f);
  end loop;
end $$;
notify pgrst, 'reload schema';
