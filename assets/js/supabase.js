/**
 * Supabase 辅助存储封装（兼容新版与旧版密钥）：
 * - 表 pvm_profile：材料袋封面 / 学生信息（单行）；
 * - 表 pvm_materials：9 项材料的当前状态；
 * - 表 pvm_extras：其他材料（自定义条目）的当前状态；
 * - 表 pvm_versions：每个版本的元数据（kind 区分材料 / 其他材料）；
 * - 表 pvm_signatures：下载签名留痕（只增不改，签名本身可脱离平台复核）；
 * - Storage 桶：文件本体的独立云端备份，用于和 GitHub 一侧做交叉校验；
 *
 * 密钥兼容说明：
 *   · 新版可发布密钥 sb_publishable_…（推荐）与旧版 anon key（eyJ…）权限相同，
 *     在数据库中均以 anon 角色执行，受行级安全策略约束；
 *   · 新版机密密钥 sb_secret_… 与旧版 service_role 会绕过行级安全策略，禁止用于浏览器端。
 *
 * 权限说明（重要）：
 *   自 2026-10-30 起，Supabase 对 public 模式下新建的表不再自动授予 anon / authenticated
 *   角色权限。建表后必须显式 GRANT，否则 Data API 会返回 42501 "permission denied for table"。
 *   工程内 supabase/schema.sql 已包含这些授权语句，重跑一次即可补齐。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const T = {
    profile: 'pvm_profile',
    materials: 'pvm_materials',
    extras: 'pvm_extras',
    versions: 'pvm_versions',
    signatures: 'pvm_signatures'
  };

  // 版本轨取值与 config.js 保持一致；此处保留独立兜底，避免脚本加载顺序影响。
  const TRACK_KEYS = ['word', 'pdf', 'other'];
  const normalizeTrack = t => (TRACK_KEYS.indexOf(t) >= 0 ? t : 'other');

  class SupaStore {
    constructor(cfg) {
      this.cfg = cfg;
      this._client = null;
    }

    key() {
      return this.cfg.supabaseKey || this.cfg.supabaseAnonKey || '';
    }

    /** 当前密钥格式信息（新版 / 旧版 / 类型与是否适合浏览器端）。 */
    keyInfo() {
      return PVM.detectKeyFormat(this.key());
    }

    client() {
      if (this._client) return this._client;
      if (!global.supabase || !global.supabase.createClient) {
        throw new Error('Supabase 客户端库未加载，请确认联网且 CDN 脚本可用。');
      }
      this._client = global.supabase.createClient(this.cfg.supabaseUrl, this.key(), {
        auth: { persistSession: false, autoRefreshToken: false, detectSessionInUrl: false }
      });
      return this._client;
    }

    /**
     * 把 PostgREST / Postgres 抛出的错误转成可读中文提示，并针对常见原因给出修复指引。
     * action 形如「读取材料清单」。
     */
    fail(action, error) {
      const msg = (error && error.message) || String(error || '未知错误');
      const code = String((error && (error.code || error.error_code)) || '');
      const status = Number((error && error.status) || 0);

      // 42501：缺表级授权（2026-10-30 起 Supabase 新表默认不再授权）
      if (code === '42501' || /permission denied for/i.test(msg)) {
        return new Error(
          `${action}失败：数据库权限不足（${msg}）。` +
          '自 2026 年 10 月 30 日起，Supabase 对 public 模式新建的表不再自动授权，' +
          '只建表与写策略还不够。请在 SQL Editor 整段重跑工程内 supabase/schema.sql' +
          '（其中已含显式 GRANT 授权语句，可重复执行）后重试。'
        );
      }
      // 42P01：表不存在
      if (code === '42P01' || /relation .* does not exist/i.test(msg) || /could not find the table/i.test(msg)) {
        return new Error(`${action}失败：数据表尚未创建（${msg}）。请在 SQL Editor 整段执行 supabase/schema.sql 后再试。`);
      }
      // 密钥 / 项目不匹配
      if (code === 'PGRST301' || /invalid jwt|jwt expired|invalid api key|no api key/i.test(msg)) {
        return new Error(`${action}失败：密钥无效或与项目不匹配（${msg}）。请在右上角「连接」面板中重新填写当前项目的 Publishable key 或 anon key。`);
      }
      if (status === 401) {
        return new Error(`${action}失败：密钥被拒绝（401，${msg}）。请确认“项目 URL”与密钥来自同一个 Supabase 项目。`);
      }
      // PGRST301 之外的权限（如严格模式）：RLS 拒绝写入
      if (/row-level security|violates row-level security/i.test(msg)) {
        return new Error(`${action}失败：被行级安全策略拒绝（${msg}）。请确认未启用严格模式，或重跑 supabase/schema.sql 恢复正常策略。`);
      }
      return new Error(`${action}失败：${msg}`);
    }

    /** 连通性测试：数据表读取 + 存储桶探测，并返回密钥格式信息。 */
    async test() {
      const info = this.keyInfo();
      if (!PVM.isBrowserSafeKey(this.key())) {
        throw new Error(`密钥不可用于浏览器端：${info.label}。${info.tip}`);
      }
      const { error } = await this.client().from(T.materials).select('slug', { count: 'exact' }).limit(1);
      if (error) throw this.fail('测试连接', error);
      let bucket = 'unknown';
      try {
        const { error: bErr } = await this.client().storage.from(this.cfg.storageBucket).list('', { limit: 1 });
        bucket = bErr ? `未就绪（${bErr.message}）` : 'ok';
      } catch (e) { bucket = `未就绪（${e.message}）`; }
      return { ok: true, key: info, bucket };
    }

    // ---------------- 封面 / 学生信息 ----------------
    async getProfile() {
      const { data, error } = await this.client().from(T.profile).select('*').eq('id', 1).maybeSingle();
      if (error) throw this.fail('读取学生信息', error);
      return data || null;
    }

    async upsertProfile(profile) {
      const row = Object.assign({ id: 1 }, profile, { updated_at: new Date().toISOString() });
      const { error } = await this.client().from(T.profile).upsert(row, { onConflict: 'id' });
      if (error) throw this.fail('保存学生信息', error);
      return row;
    }

    // ---------------- 材料当前状态 ----------------
    async listMaterials() {
      const { data, error } = await this.client().from(T.materials).select('*').order('code');
      if (error) throw this.fail('读取材料清单', error);
      return data || [];
    }

    async getMaterial(slug) {
      const { data, error } = await this.client().from(T.materials).select('*').eq('slug', slug).maybeSingle();
      if (error) throw this.fail('读取材料', error);
      return data || null;
    }

    async upsertMaterial(row) {
      const payload = Object.assign({}, row, { updated_at: new Date().toISOString() });
      const { error } = await this.client().from(T.materials).upsert(payload, { onConflict: 'slug' });
      if (error) throw this.fail('保存材料状态', error);
    }

    async deleteMaterial(slug) {
      const { error } = await this.client().from(T.materials).delete().eq('slug', slug);
      if (error) throw this.fail('删除材料状态', error);
    }

    // ---------------- 其他材料（自定义条目） ----------------
    async listExtras() {
      const { data, error } = await this.client().from(T.extras).select('*').order('created_at');
      if (error) throw this.fail('读取其他材料', error);
      return data || [];
    }

    async upsertExtra(row) {
      const payload = Object.assign({}, row, { updated_at: new Date().toISOString() });
      const { error } = await this.client().from(T.extras).upsert(payload, { onConflict: 'id' });
      if (error) throw this.fail('保存其他材料', error);
    }

    async deleteExtra(id) {
      const { error } = await this.client().from(T.extras).delete().eq('id', id);
      if (error) throw this.fail('删除其他材料', error);
    }

    // ---------------- 版本元数据 ----------------
    async listVersions(slug) {
      let q = this.client().from(T.versions).select('*').order('version_no', { ascending: false });
      if (slug) q = q.eq('slug', slug);
      const { data, error } = await q.limit(1000);
      if (error) throw this.fail('读取版本记录', error);
      return data || [];
    }

    async addVersion(v) {
      // 版本号按「版本轨」独立计数（word / pdf / other），故唯一键是 (slug, track, version_no)；
      // 同一材料的 Word v1 与 PDF v1 可并存，不会互相覆盖。
      const payload = Object.assign({ kind: 'material', track: 'other' }, v);
      if (!payload.track) payload.track = 'other';
      const { error } = await this.client().from(T.versions)
        .upsert(payload, { onConflict: 'slug,track,version_no' });
      if (error) throw this.fail('写入版本记录', error);
    }

    async deleteVersions(slug) {
      const { error } = await this.client().from(T.versions).delete().eq('slug', slug);
      if (error) throw this.fail('删除版本记录', error);
    }

    // ---------------- 数字签名留痕 ----------------
    /**
     * 追加一条下载签名记录（只增不改）。
     * 签名本身可脱离平台复核，这里只是把「谁在什么时候给哪个版本签过名」留一份云端痕迹；
     * 写入失败不应影响下载，调用方需自行 catch。
     */
    async addSignature(s) {
      const payload = Object.assign({ kind: 'material', track: 'other', created_at: new Date().toISOString() }, s);
      if (!payload.track) payload.track = 'other';
      const { error } = await this.client().from(T.signatures).insert(payload);
      if (error) throw this.fail('写入签名记录', error);
    }

    /** 读取签名记录（可按 slug 过滤），用于核对某版本是否已签名。 */
    async listSignatures(slug) {
      let q = this.client().from(T.signatures).select('*').order('signed_at', { ascending: false });
      if (slug) q = q.eq('slug', slug);
      const { data, error } = await q.limit(1000);
      if (error) throw this.fail('读取签名记录', error);
      return data || [];
    }

    // ---------------- Storage 文件备份 ----------------
    storagePath(slug, versionNo, sha7, fileName, track) {
      // 路径带版本轨，保证同一材料的 Word v1 与 PDF v1 备份也不会重名。
      return `${slug}/${normalizeTrack(track)}/v${versionNo}_${sha7}__${fileName}`;
    }

    /** 上传备份；bytes 为 Uint8Array/File/Blob。 */
    async storageUpload(remotePath, bytes, contentType) {
      const { error } = await this.client().storage
        .from(this.cfg.storageBucket)
        .upload(remotePath, bytes, { upsert: true, contentType: contentType || 'application/octet-stream' });
      if (error) throw this.fail('Supabase 备份上传', error);
    }

    /** 下载备份为 Uint8Array。 */
    async storageDownload(remotePath) {
      const { data, error } = await this.client().storage.from(this.cfg.storageBucket).download(remotePath);
      if (error) throw this.fail('Supabase 备份下载', error);
      return new Uint8Array(await data.arrayBuffer());
    }

    /** 删除某个前缀下的备份对象（用于删除自定义材料时清理）。 */
    async storageRemovePrefix(prefix) {
      const { data, error } = await this.client().storage.from(this.cfg.storageBucket).list(prefix, { limit: 1000 });
      if (error) throw this.fail('列出备份', error);
      const paths = (data || []).map(o => `${prefix}/${o.name}`);
      if (!paths.length) return 0;
      const { error: rErr } = await this.client().storage.from(this.cfg.storageBucket).remove(paths);
      if (rErr) throw this.fail('删除备份', rErr);
      return paths.length;
    }
  }

  PVM.SupaStore = SupaStore;
  PVM.SUPA_TABLES = T;
})(typeof window !== 'undefined' ? window : globalThis);
