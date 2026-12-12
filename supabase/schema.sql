-- LiMe reviews: run this script in Supabase SQL Editor.
-- Public visitors can submit pending reviews and read approved reviews only.
-- Admin access is granted explicitly through public.lime_admins.

create table if not exists public.lime_reviews (
  id uuid primary key default gen_random_uuid(),
  name text not null check (char_length(btrim(name)) between 1 and 60),
  review text not null check (char_length(btrim(review)) between 15 and 1500),
  rating smallint not null check (rating between 1 and 5),
  consent boolean not null default false check (consent = true),
  status text not null default 'pending' check (status in ('pending', 'approved', 'rejected')),
  created_at timestamptz not null default now(),
  approved_at timestamptz
);

create table if not exists public.lime_admins (
  user_id uuid primary key references auth.users(id) on delete cascade,
  created_at timestamptz not null default now()
);

alter table public.lime_reviews enable row level security;
alter table public.lime_admins enable row level security;

revoke all on table public.lime_reviews from public, anon, authenticated;
revoke all on table public.lime_admins from public, anon, authenticated;

grant usage on schema public to anon, authenticated;
grant select on table public.lime_reviews to anon;
grant insert (name, review, rating, consent) on table public.lime_reviews to anon;
grant select on table public.lime_reviews to authenticated;
grant update (status, approved_at) on table public.lime_reviews to authenticated;

drop policy if exists "Public can read approved LiMe reviews" on public.lime_reviews;
create policy "Public can read approved LiMe reviews"
on public.lime_reviews
for select
to anon
using (status = 'approved');

drop policy if exists "Visitors can submit pending LiMe reviews" on public.lime_reviews;
create policy "Visitors can submit pending LiMe reviews"
on public.lime_reviews
for insert
to anon
with check (
  status = 'pending'
  and consent is true
  and char_length(btrim(name)) between 1 and 60
  and char_length(btrim(review)) between 15 and 1500
  and rating between 1 and 5
);

create or replace function public.is_lime_admin()
returns boolean
language sql
stable
security definer
set search_path = ''
as $$
  select exists (
    select 1
    from public.lime_admins
    where user_id = (select auth.uid())
  );
$$;

revoke all on function public.is_lime_admin() from public, anon;
grant execute on function public.is_lime_admin() to authenticated;

drop policy if exists "LiMe admins can read all reviews" on public.lime_reviews;
create policy "LiMe admins can read all reviews"
on public.lime_reviews
for select
to authenticated
using (public.is_lime_admin());

drop policy if exists "LiMe admins can moderate reviews" on public.lime_reviews;
create policy "LiMe admins can moderate reviews"
on public.lime_reviews
for update
to authenticated
using (public.is_lime_admin())
with check (
  public.is_lime_admin()
  and status in ('pending', 'approved', 'rejected')
);

-- After creating the administrator in Supabase Authentication > Users,
-- add that account to the administrator allow-list with a separate SQL query:
-- insert into public.lime_admins (user_id)
-- select id from auth.users where email = 'YOUR_ADMIN_EMAIL';
