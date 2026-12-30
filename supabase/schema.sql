-- =============================================================================
-- Thesis Vault（论文材料版本管理平台）Supabase 初始化 / 升级脚本
-- 在 Supabase 控制台 SQL Editor 中整段执行一次即可；脚本可重复执行（幂等）。
--
-- 作用：
--   pvm_profile   材料袋封面 / 学生信息（单行 id=1）
--   pvm_materials 材料袋 9 项材料的当前状态（最新版本、页数、校验值）
--   pvm_extras    其他材料（自定义条目）的当前状态
--   pvm_versions  每个历史版本的元数据（SHA-1、GitHub blob SHA、commit、备注）
--                 版本号按「版本轨」独立计数：track 为 word / pdf / other，
--                 同一材料的 Word v1 与 PDF v1 可并存，唯一键为 (slug, track, version_no)
--   pvm_signatures 下载签名留痕：记录谁在何时给哪个版本注入过数字签名（只增不改）
--   Storage 桶    thesis-backups（私有），存放材料与自定义材料文件本体的云端备份
--
-- 密钥兼容：
--   新版 Publishable key（sb_publishable_…）与旧版 anon key（eyJ…）权限相同，
--   在数据库中都以 anon 角色执行，故下列 "to anon, authenticated" 策略两组密钥均适用。
--   切勿在浏览器端使用 service_role / sb_secret_…（会绕过行级安全策略）。
--
-- 安全模型：
--   默认策略对 anon 与 authenticated 开放；平台自身不内置登录，打开页面即可管理材料。
--   如后续需要“必须登录才可访问”的严格模式，可参考文件末尾第 6 节（需自行接入 Supabase Auth）。
-- =============================================================================

-- ---------- 0. 通用：更新时间触发器 ----------
create or replace function public.pvm_touch_updated_at()
returns trigger as $$
begin
  new.updated_at = now();
  return new;
end;
$$ language plpgsql;

-- ---------- 1. 封面 / 学生信息 ----------
create table if not exists public.pvm_profile (
  id            int primary key default 1,
  serial_no     text,
  graduate_year text,
  college       text,
  major         text,
  class_name    text,
  student_id    text,
  student_name  text,
  gender        text,
  thesis_title  text,
  advisor       text,
  grade         text,
  updated_at    timestamptz,
  constraint pvm_profile_singleton check (id = 1)
);
alter table public.pvm_profile enable row level security;

drop policy if exists "pvm_profile_select" on public.pvm_profile;
drop policy if exists "pvm_profile_insert" on public.pvm_profile;
drop policy if exists "pvm_profile_update" on public.pvm_profile;
drop policy if exists "pvm_profile_delete" on public.pvm_profile;
create policy "pvm_profile_select" on public.pvm_profile for select to anon, authenticated using (true);
create policy "pvm_profile_insert" on public.pvm_profile for insert to anon, authenticated with check (true);
create policy "pvm_profile_update" on public.pvm_profile for update to anon, authenticated using (true) with check (true);
create policy "pvm_profile_delete" on public.pvm_profile for delete to anon, authenticated using (true);

drop trigger if exists trg_pvm_profile_touch on public.pvm_profile;
create trigger trg_pvm_profile_touch before update on public.pvm_profile
  for each row execute function public.pvm_touch_updated_at();

-- ---------- 2. 材料当前状态（9 项材料） ----------
create table if not exists public.pvm_materials (
  slug                 text primary key,
  code                 text not null,
  name                 text not null,
  required             boolean not null default true,
  current_version      int not null default 0,
  pages                int,
  current_file_name    text,
  current_size         bigint,
  current_sha1         text,
  current_git_blob_sha text,
  current_github_path  text,
  current_storage_path text,
  current_commit_sha   text,
  current_uploaded_at  timestamptz,
  updated_at           timestamptz
);
-- 兼容旧项目：补齐可能缺失的列
alter table public.pvm_materials add column if not exists current_github_path text;
-- 当前版本所处的版本轨（word / pdf / other）：本表的 current_* 只记「最近上传的那一条」，
-- 各轨的当前版本明细以 pvm_versions.track 为准。
alter table public.pvm_materials add column if not exists current_track text;
alter table public.pvm_materials enable row level security;

drop policy if exists "pvm_materials_select" on public.pvm_materials;
drop policy if exists "pvm_materials_insert" on public.pvm_materials;
drop policy if exists "pvm_materials_update" on public.pvm_materials;
drop policy if exists "pvm_materials_delete" on public.pvm_materials;
create policy "pvm_materials_select" on public.pvm_materials for select to anon, authenticated using (true);
create policy "pvm_materials_insert" on public.pvm_materials for insert to anon, authenticated with check (true);
create policy "pvm_materials_update" on public.pvm_materials for update to anon, authenticated using (true) with check (true);
create policy "pvm_materials_delete" on public.pvm_materials for delete to anon, authenticated using (true);

drop trigger if exists trg_pvm_materials_touch on public.pvm_materials;
create trigger trg_pvm_materials_touch before update on public.pvm_materials
  for each row execute function public.pvm_touch_updated_at();

-- ---------- 3. 其他材料（自定义条目）当前状态 ----------
create table if not exists public.pvm_extras (
  id                   text primary key,
  name                 text not null,
  category             text,
  note                 text,
  current_version      int not null default 0,
  pages                int,
  current_file_name    text,
  current_size         bigint,
  current_sha1         text,
  current_git_blob_sha text,
  current_github_path  text,
  current_storage_path text,
  current_commit_sha   text,
  current_uploaded_at  timestamptz,
  created_at           timestamptz,
  updated_at           timestamptz
);
-- 版本轨：与材料一致，同一其他材料下 Word / PDF / 其他格式各自独立编号
alter table public.pvm_extras add column if not exists current_track text;
alter table public.pvm_extras enable row level security;

drop policy if exists "pvm_extras_select" on public.pvm_extras;
drop policy if exists "pvm_extras_insert" on public.pvm_extras;
drop policy if exists "pvm_extras_update" on public.pvm_extras;
drop policy if exists "pvm_extras_delete" on public.pvm_extras;
create policy "pvm_extras_select" on public.pvm_extras for select to anon, authenticated using (true);
create policy "pvm_extras_insert" on public.pvm_extras for insert to anon, authenticated with check (true);
create policy "pvm_extras_update" on public.pvm_extras for update to anon, authenticated using (true) with check (true);
create policy "pvm_extras_delete" on public.pvm_extras for delete to anon, authenticated using (true);

drop trigger if exists trg_pvm_extras_touch on public.pvm_extras;
create trigger trg_pvm_extras_touch before update on public.pvm_extras
  for each row execute function public.pvm_touch_updated_at();

-- ---------- 4. 版本元数据 ----------
create table if not exists public.pvm_versions (
  id                   bigint generated always as identity primary key,
  kind                 text not null default 'material',   -- material=材料 / extra=其他材料
  slug                 text not null,
  version_no           int not null,
  file_name            text not null,
  size                 bigint,
  sha1                 text,
  git_blob_sha         text,
  github_current_path  text,
  github_history_path  text,
  storage_path         text,
  commit_sha           text,
  uploaded_at          timestamptz,
  note                 text,
  updated_at           timestamptz default now()
);
-- 兼容旧项目：补齐 kind 列
alter table public.pvm_versions add column if not exists kind text not null default 'material';
-- 版本轨（track）：同一材料/其他条目下，Word / PDF / 其他格式**各自独立编号**，
-- 因此占用唯一性的口径是 (slug, track, version_no)——Word v1 与 PDF v1 可并存。
alter table public.pvm_versions add column if not exists track text not null default 'other';
-- 旧口径只认 (slug, version_no)，会挡住“同号不同轨”的版本，升级时替换掉（可重复执行）
alter table public.pvm_versions drop constraint if exists pvm_versions_uniq;
create unique index if not exists pvm_versions_uniq on public.pvm_versions (slug, track, version_no);
alter table public.pvm_versions drop constraint if exists pvm_versions_track_chk;
alter table public.pvm_versions add constraint pvm_versions_track_chk check (track in ('word', 'pdf', 'other'));
create index if not exists idx_pvm_versions_slug on public.pvm_versions (slug, version_no desc);
create index if not exists idx_pvm_versions_track on public.pvm_versions (slug, track, version_no desc);
create index if not exists idx_pvm_versions_kind on public.pvm_versions (kind);
alter table public.pvm_versions enable row level security;

drop policy if exists "pvm_versions_select" on public.pvm_versions;
drop policy if exists "pvm_versions_insert" on public.pvm_versions;
drop policy if exists "pvm_versions_update" on public.pvm_versions;
drop policy if exists "pvm_versions_delete" on public.pvm_versions;
create policy "pvm_versions_select" on public.pvm_versions for select to anon, authenticated using (true);
create policy "pvm_versions_insert" on public.pvm_versions for insert to anon, authenticated with check (true);
create policy "pvm_versions_update" on public.pvm_versions for update to anon, authenticated using (true) with check (true);
create policy "pvm_versions_delete" on public.pvm_versions for delete to anon, authenticated using (true);

-- ---------- 4.5 显式表授权（必做） ----------
-- 自 2026-10-30 起，Supabase 对 public 模式下新建的表不再自动授予
-- anon / authenticated 角色的访问权限：只建表 + 写策略还不够，缺少 GRANT 时
-- Data API 会返回 42501 "permission denied for table pvm_xxx"。
-- 下列授权与“启用 RLS + 逐操作写策略”三者缺一不可；脚本可重复执行（幂等）。
-- 若之前已在旧项目建过表，重跑本脚本即可补齐这些授权。
grant select, insert, update, delete on table public.pvm_profile   to anon, authenticated;
grant select, insert, update, delete on table public.pvm_materials to anon, authenticated;
grant select, insert, update, delete on table public.pvm_extras    to anon, authenticated;
grant select, insert, update, delete on table public.pvm_versions  to anon, authenticated;

-- pvm_versions 的自增主键需要序列使用权限（GENERATED … AS IDENTITY 的序列名由系统生成，动态获取）
do $$
declare seq_name text;
begin
  select pg_get_serial_sequence('public.pvm_versions', 'id') into seq_name;
  if seq_name is not null then
    execute format('grant usage, select on sequence %s to anon, authenticated', seq_name);
  end if;
  select pg_get_serial_sequence('public.pvm_signatures', 'id') into seq_name;
  if seq_name is not null then
    execute format('grant usage, select on sequence %s to anon, authenticated', seq_name);
  end if;
end $$;

-- ---------- 5. 私有存储桶 + 对象读写策略（仅限该桶） ----------
insert into storage.buckets (id, name, public)
values ('thesis-backups', 'thesis-backups', false)
on conflict (id) do nothing;

drop policy if exists "pvm_storage_select" on storage.objects;
drop policy if exists "pvm_storage_insert" on storage.objects;
drop policy if exists "pvm_storage_update" on storage.objects;
drop policy if exists "pvm_storage_delete" on storage.objects;
create policy "pvm_storage_select" on storage.objects for select to anon, authenticated
  using (bucket_id = 'thesis-backups');
create policy "pvm_storage_insert" on storage.objects for insert to anon, authenticated
  with check (bucket_id = 'thesis-backups');
create policy "pvm_storage_update" on storage.objects for update to anon, authenticated
  using (bucket_id = 'thesis-backups') with check (bucket_id = 'thesis-backups');
create policy "pvm_storage_delete" on storage.objects for delete to anon, authenticated
  using (bucket_id = 'thesis-backups');

-- =============================================================================
-- 6. 【可选】严格模式：仅已登录（authenticated）可访问（平台默认不内置登录，如需启用请自行接入 Supabase Auth）
--    适用于数据敏感、需要“必须登录才可访问”的场景。启用前请先在
--    Supabase 控制台 Authentication → Providers 启用 Email，并创建账号，再参照下方注释收紧策略。
--    执行后匿名（publishable / anon key）将无法读写上述表与存储桶。
-- -----------------------------------------------------------------------------
-- drop policy if exists "pvm_profile_select" on public.pvm_profile;
-- create policy "pvm_profile_select" on public.pvm_profile for select to authenticated using (true);
-- drop policy if exists "pvm_materials_select" on public.pvm_materials;
-- create policy "pvm_materials_select" on public.pvm_materials for select to authenticated using (true);
-- drop policy if exists "pvm_extras_select" on public.pvm_extras;
-- create policy "pvm_extras_select" on public.pvm_extras for select to authenticated using (true);
-- drop policy if exists "pvm_versions_select" on public.pvm_versions;
-- create policy "pvm_versions_select" on public.pvm_versions for select to authenticated using (true);
-- drop policy if exists "pvm_signatures_select" on public.pvm_signatures;
-- create policy "pvm_signatures_select" on public.pvm_signatures for select to authenticated using (true);
-- drop policy if exists "pvm_storage_select" on storage.objects;
-- create policy "pvm_storage_select" on storage.objects for select to authenticated using (bucket_id = 'thesis-backups');
-- -- 写入策略同理：把 to anon, authenticated 改为 to authenticated 即可。
-- =============================================================================
