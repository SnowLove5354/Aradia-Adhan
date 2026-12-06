/**
 * 全局配置与常量（v5 · 公开部署）：
 * - 页面与代码可公开（GitHub Pages 免费公开发布），因此**凭据绝不进入代码与构建产物**：
 *   敏感字段（GitHub 令牌、Supabase 密钥）只能保存在使用者本机浏览器（localStorage），
 *   在页面右上角「连接」面板中填写；
 * - 非敏感连接信息（数据仓库所有者 / 仓库名 / 分支 / 材料目录 / Supabase 项目 URL / 桶名 / 备份开关）
 *   可由 GitHub 侧环境变量（Actions 的 Variables）注入作为默认值，也可由使用者在本机覆盖；
 * - 生效配置 = 内置默认值 ← 部署注入（非敏感项）← 本机保存项；
 *   公开构建（PVM_PUBLIC_BUILD）下，即使产物里被塞入敏感字段也会被忽略（纵深防御）；
 * - 仓库路径规则（材料袋 9 项材料与自定义“其他材料”共用同一套版本规则）；
 * - Supabase 密钥格式识别（兼容新版 publishable/secret 与旧版 anon/service_role）。
 * 采用 UMD 风格挂载到 window.PVM，纯静态页面按 <script> 顺序加载，无需打包。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const RUNTIME_GLOBAL = 'PVM_RUNTIME_CONFIG';    // 部署注入层（assets/js/runtime-config.js 设置的全局变量）
  const PUBLIC_BUILD_FLAG = 'PVM_PUBLIC_BUILD';   // 公开构建标记（由生成脚本写入产物）
  const LOCAL_CONFIG_KEY = 'pvm.credentials.v1';  // 本机凭据存储键

  const DEFAULT_CONFIG = {
    // —— GitHub：文件本体与版本控制 ——
    githubToken: '',
    owner: '',
    repo: '',
    branch: 'main',
    materialsDir: 'thesis-materials',
    // —— Supabase：辅助元数据与文件备份 ——
    supabaseUrl: '',
    supabaseKey: '',            // 新版 publishable key（sb_publishable_…）或旧版 anon key（eyJ…）
    storageBucket: 'thesis-backups',
    enableStorageBackup: true
  };

  const CONFIG_FIELDS = Object.keys(DEFAULT_CONFIG);
  /** 敏感凭据字段：绝不进入代码与构建产物，只保存在使用者本机浏览器。 */
  const SENSITIVE_FIELDS = ['githubToken', 'supabaseKey'];
  /** 允许由部署环境变量注入的字段（公开部署不会注入任何敏感字段）。 */
  const INJECTABLE_FIELDS = CONFIG_FIELDS.filter(f => !SENSITIVE_FIELDS.includes(f));
  /** 允许保存到本机浏览器、并可在「连接」面板中填写的字段。 */
  const LOCAL_FIELDS = ['githubToken', 'owner', 'repo', 'branch', 'supabaseUrl', 'supabaseKey'];
  /** 布尔字段：允许用字符串（true/false/1/0）表达。 */
  const BOOL_FIELDS = ['enableStorageBackup'];

  /**
   * GitHub Actions 的 secrets / variables 名称 → 配置字段映射。
   * 工作流生成 runtime-config.js 时使用；读取时两种写法（环境变量名或字段名）都认。
   */
  const ENV_FIELD_MAP = {
    PVM_GITHUB_TOKEN: 'githubToken',
    PVM_GITHUB_OWNER: 'owner',
    PVM_GITHUB_REPO: 'repo',
    PVM_GITHUB_BRANCH: 'branch',
    PVM_MATERIALS_DIR: 'materialsDir',
    PVM_SUPABASE_URL: 'supabaseUrl',
    PVM_SUPABASE_KEY: 'supabaseKey',
    PVM_STORAGE_BUCKET: 'storageBucket',
    PVM_ENABLE_STORAGE_BACKUP: 'enableStorageBackup'
  };

  /**
   * 材料袋 9 项材料，code 固定，name 与学校材料袋一致。
   * required=false 即第 9 项"可选"。
   */
  const MATERIALS = [
    { code: 'M01', slug: 'topic-proposal',    name: '毕业论文（设计）题目论证书', required: true },
    { code: 'M02', slug: 'opening-report',    name: '开题报告',                   required: true },
    { code: 'M03', slug: 'translation',       name: '外文翻译',                   required: true },
    { code: 'M04', slug: 'midterm-check',     name: '中期检查表',                 required: true },
    { code: 'M05', slug: 'workbook-weekly',   name: '工作手册（周记）',           required: true },
    { code: 'M06', slug: 'similarity-report', name: '毕业设计（论文）检测报告',   required: true },
    { code: 'M07', slug: 'grade-handbook',    name: '成绩评定手册',               required: true },
    { code: 'M08', slug: 'thesis',            name: '毕业论文（设计）',           required: true },
    { code: 'M09', slug: 'disc-drawing',      name: '光盘或者图纸',               required: false }
  ];

  /** 其他材料（自定义）分类预设，可自由填写。 */
  const EXTRA_CATEGORIES = ['图纸 / 光盘', '答辩材料', '过程记录', '附件资料', '其他'];

  const MATERIAL_BY_SLUG = Object.fromEntries(MATERIALS.map(m => [m.slug, m]));
  const MATERIAL_BY_CODE = Object.fromEntries(MATERIALS.map(m => [m.code, m]));

  /** 材料袋封面上的学生 / 论文字段（均为单行文本，留空表示未填写）。 */
  const PROFILE_FIELDS = [
    { key: 'serialNo',     label: '编号' },
    { key: 'graduateYear', label: '届毕业生（年份）' },
    { key: 'college',      label: '学院' },
    { key: 'major',        label: '专业' },
    { key: 'className',    label: '班级' },
    { key: 'studentId',    label: '学号' },
    { key: 'studentName',  label: '姓名' },
    { key: 'gender',       label: '性别' },
    { key: 'thesisTitle',  label: '论文题目' },
    { key: 'advisor',      label: '指导教师' },
    { key: 'grade',        label: '成绩' }
  ];

  // ------------------------------------------------------------- 配置合并
  const has = (obj, key) => Boolean(obj) && Object.prototype.hasOwnProperty.call(obj, key);

  function coerceBool(value, fallback) {
    if (typeof value === 'boolean') return value;
    if (typeof value === 'number') return value !== 0;
    if (typeof value === 'string') {
      const s = value.trim().toLowerCase();
      if (['1', 'true', 'yes', 'on', 'y', '[x]'].includes(s)) return true;
      if (['0', 'false', 'no', 'off', 'n', ''].includes(s)) return false;
      return fallback;
    }
    return fallback;
  }

  /** 单个字段归一化写入；空值不覆盖下层配置。 */
  function putField(out, field, value) {
    if (value == null) return;
    if (BOOL_FIELDS.includes(field)) { out[field] = coerceBool(value, DEFAULT_CONFIG[field]); return; }
    const s = String(value).trim();
    if (s === '') return;
    out[field] = s;
  }

  /** 把任意来源（环境变量名 / 配置字段名的对象）归一化成可用的配置片段。 */
  function normalizeRuntimeConfig(raw) {
    const out = {};
    if (!raw || typeof raw !== 'object') return out;
    for (const envName of Object.keys(ENV_FIELD_MAP)) {
      if (has(raw, envName)) putField(out, ENV_FIELD_MAP[envName], raw[envName]);
    }
    for (const field of CONFIG_FIELDS) {
      if (has(raw, field)) putField(out, field, raw[field]);
    }
    return out;
  }

  /** 当前是否为公开构建（生成脚本写入 PVM_PUBLIC_BUILD 标记）。 */
  function isPublicBuild() {
    return global[PUBLIC_BUILD_FLAG] === true;
  }

  // —— 部署注入层（由 assets/js/runtime-config.js 提供，工作流用仓库 variables 生成）——
  function getRuntimeConfig() {
    const raw = normalizeRuntimeConfig(global[RUNTIME_GLOBAL]);
    if (!isPublicBuild()) return raw;
    // 公开构建的纵深防御：产物里即使出现敏感字段也一律忽略，只认本机保存的凭据。
    const out = {};
    Object.keys(raw).forEach(f => { if (!SENSITIVE_FIELDS.includes(f)) out[f] = raw[f]; });
    return out;
  }
  function hasRuntimeConfig() {
    return Object.keys(getRuntimeConfig()).length > 0;
  }
  function runtimeConfigFields() {
    return Object.keys(getRuntimeConfig());
  }

  // —— 本机凭据层（使用者在自己浏览器里填写，只存 localStorage）——
  function _storage() {
    try {
      const ls = global.localStorage;
      return ls && typeof ls.getItem === 'function' ? ls : null;
    } catch (e) { return null; }
  }

  let _localCache = null;

  /** 读取本机保存的连接信息（不含未保存字段）；无存储时返回空对象。 */
  function getLocalConfig() {
    if (_localCache) return _localCache;
    const out = {};
    const ls = _storage();
    if (!ls) { _localCache = out; return out; }
    let raw = null;
    try { raw = ls.getItem(LOCAL_CONFIG_KEY); } catch (e) { raw = null; }
    if (raw) {
      let obj = null;
      try { obj = JSON.parse(raw); } catch (e) { obj = null; }
      const fields = obj && typeof obj === 'object' && obj.fields && typeof obj.fields === 'object' ? obj.fields : {};
      LOCAL_FIELDS.forEach(f => { if (has(fields, f)) putField(out, f, fields[f]); });
    }
    _localCache = out;
    return out;
  }

  /**
   * 保存本机连接信息（仅接受 LOCAL_FIELDS）。
   * 传入空字符串 / null 表示清除该字段；未传入的字段保持原值。
   * 返回保存后的完整字段对象。
   */
  function saveLocalConfig(patch) {
    const next = Object.assign({}, getLocalConfig());
    if (patch && typeof patch === 'object') {
      LOCAL_FIELDS.forEach(f => {
        if (!has(patch, f)) return;
        const v = patch[f];
        if (v == null || String(v).trim() === '') { delete next[f]; return; }
        next[f] = String(v).trim();
      });
    }
    _localCache = next;
    const ls = _storage();
    if (ls) {
      try { ls.setItem(LOCAL_CONFIG_KEY, JSON.stringify({ v: 1, savedAt: new Date().toISOString(), fields: next })); }
      catch (e) { /* 存储不可用时仅内存生效 */ }
    }
    return next;
  }

  /** 清除全部本机保存的连接信息。 */
  function clearLocalConfig() {
    _localCache = {};
    const ls = _storage();
    if (ls) { try { ls.removeItem(LOCAL_CONFIG_KEY); } catch (e) { /* ignore */ } }
    return {};
  }

  function hasLocalConfig() {
    return Object.keys(getLocalConfig()).length > 0;
  }

  /** 已在本机保存的字段名（不含值，供界面展示）。 */
  function localConfigFields() {
    return Object.keys(getLocalConfig());
  }

  /** 统一收口：只保留已知字段，并做基础归一化（去尾斜杠、补默认值、布尔化）。 */
  function normalizeMerged(cfg) {
    const out = {};
    CONFIG_FIELDS.forEach(f => { out[f] = cfg[f]; });
    out.supabaseUrl = String(out.supabaseUrl || '').replace(/\/+$/, '');
    out.branch = String(out.branch || '').trim() || DEFAULT_CONFIG.branch;
    out.materialsDir = String(out.materialsDir || '').trim() || DEFAULT_CONFIG.materialsDir;
    out.storageBucket = String(out.storageBucket || '').trim() || DEFAULT_CONFIG.storageBucket;
    BOOL_FIELDS.forEach(f => { out[f] = coerceBool(out[f], DEFAULT_CONFIG[f]); });
    return out;
  }

  /** 生效配置：内置默认值 ← 部署注入（非敏感项）← 本机保存项（凭据只可能来自这里）。 */
  function getConfig() {
    return normalizeMerged(Object.assign({}, DEFAULT_CONFIG, getRuntimeConfig(), getLocalConfig()));
  }

  /** 某字段当前生效值的来源：local（本机保存）| actions（部署注入）| default（内置默认值）。 */
  function configSource(field) {
    if (has(getLocalConfig(), field)) return 'local';
    if (has(getRuntimeConfig(), field)) return 'actions';
    return 'default';
  }

  const isGithubConfigured = c => Boolean(c && c.githubToken && c.owner && c.repo && c.branch);
  const isSupaConfigured = c => Boolean(c && c.supabaseUrl && (c.supabaseKey || c.supabaseAnonKey));
  const isBrowserSafeKey = key => {
    const f = detectKeyFormat(key);
    return f.type === 'publishable' || f.type === 'legacy-anon';
  };

  // ------------------------------------------------------------- Supabase 密钥识别
  function base64UrlDecode(str) {
    let s = String(str).replace(/-/g, '+').replace(/_/g, '/');
    while (s.length % 4) s += '=';
    if (typeof Buffer !== 'undefined' && typeof Buffer.from === 'function') {
      return Buffer.from(s, 'base64').toString('utf8');
    }
    const bin = global.atob(s);
    const bytes = new Uint8Array(bin.length);
    for (let i = 0; i < bin.length; i++) bytes[i] = bin.charCodeAt(i);
    return new TextDecoder().decode(bytes);
  }

  /**
   * 识别 Supabase 密钥格式，返回 { type, role, label, browserSafe, tip }。
   * type: empty | publishable | secret | management | legacy-anon | legacy-service | legacy-jwt | unknown
   * 注意：新版密钥（sb_publishable_… / sb_secret_…）是短字符串而非 JWT，
   * 在数据库中仍以 anon / service_role 角色执行，故新版 publishable 与旧版 anon
   * 的行级安全策略行为一致。
   */
  function detectKeyFormat(key) {
    const k = String(key == null ? '' : key).trim();
    if (!k) {
      return { type: 'empty', role: null, label: '未填写', browserSafe: false, tip: '' };
    }
    if (k.startsWith('sb_publishable_')) {
      return { type: 'publishable', role: 'anon', label: '新版 Publishable key', browserSafe: true,
        tip: '新版可发布密钥，权限等同旧版 anon，受行级安全策略约束，可用于浏览器。' };
    }
    if (k.startsWith('sb_secret_')) {
      return { type: 'secret', role: 'service_role', label: '新版 Secret key', browserSafe: false,
        tip: '新版机密密钥会绕过行级安全策略，只能用于服务端，绝不要填入本平台。' };
    }
    if (k.startsWith('sbp_')) {
      return { type: 'management', role: null, label: 'Management API Token', browserSafe: false,
        tip: '这是 Management API 令牌，不是数据访问密钥，请改用 Publishable key。' };
    }
    const parts = k.split('.');
    if (parts.length === 3) {
      let payload = null;
      try { payload = JSON.parse(base64UrlDecode(parts[1])); } catch (e) { payload = null; }
      const role = payload && payload.role;
      if (role === 'anon') {
        return { type: 'legacy-anon', role: 'anon', label: '旧版 anon key', browserSafe: true,
          tip: '旧版匿名密钥（JWT），权限等同新版 publishable，仍可正常使用。' };
      }
      if (role === 'service_role') {
        return { type: 'legacy-service', role: 'service_role', label: '旧版 service_role key', browserSafe: false,
          tip: '旧版服务密钥可绕过行级安全策略，只能用于服务端，绝不要填入本平台。' };
      }
      return { type: 'legacy-jwt', role: role || null, label: '旧版 JWT 密钥', browserSafe: false,
        tip: role ? `该 JWT 的 role 为 ${role}，请确认其权限是否适合浏览器端。` : '无法解析该 JWT 的角色声明。' };
    }
    return { type: 'unknown', role: null, label: '无法识别的密钥格式', browserSafe: false,
      tip: '新版密钥形如 sb_publishable_…；旧版形如 eyJ…（三段 JWT）。请核对复制是否完整。' };
  }

  // ------------------------------------------------------------- 仓库路径规则
  /**
   * 仓库内路径规则（材料与自定义材料共用）：
   *   <dir>/<slug>/current/<文件名>                    当前版本（固定路径，覆盖更新，diff 即版本差异）
   *   <dir>/<slug>/history/v<版本号>_<短SHA>__<文件名>   历史版本（只增不改，永久留存）
   *   <dir>/meta.json                                  元数据回退副本（无 Supabase 时仍可独立运行）
   * 自定义材料的 slug 形如 extras/<id>，落在独立的 extras 目录下。
   */
  function currentPath(cfg, slug, fileName) {
    return `${cfg.materialsDir}/${slug}/current/${fileName}`;
  }
  function historyPath(cfg, slug, versionNo, sha7, fileName) {
    return `${cfg.materialsDir}/${slug}/history/v${versionNo}_${sha7}__${fileName}`;
  }
  function metaPath(cfg) {
    return `${cfg.materialsDir}/meta.json`;
  }

  /** 自定义材料在仓库中的 slug（meta 中以 id 为键，仓库路径使用 extras/<id>）。 */
  function extraSlug(id) {
    return `extras/${id}`;
  }
  function newExtraId() {
    const rnd = Math.random().toString(36).slice(2, 7);
    return `e${Date.now().toString(36)}${rnd}`;
  }

  // ------------------------------------------------------------- 同名文件版本分组
  /**
   * 把某条目的全部版本记录按「同名文件」分组。
   * 「同名」判定：文件名完全相同（与仓库 history 路径的 __<文件名> 段保持一致，不做大小写或空格归一）。
   * 组内按版本号从新到旧；组间按该文件最新版本的上传时间从新到旧。
   * 纯函数，不发起任何请求，便于离线单元测试。
   * @param {Array<{versionNo:number,fileName:string,uploadedAt?:string}>} versions 版本记录数组
   * @returns {Array<{fileName:string,count:number,versions:Array}>}
   */
  function groupVersionsByName(versions) {
    const list = (Array.isArray(versions) ? versions : []).filter(v => v && v.fileName);
    const map = new Map();
    list.forEach(v => {
      const name = String(v.fileName);
      if (!map.has(name)) map.set(name, []);
      map.get(name).push(v);
    });
    const timeOf = v => {
      const t = Date.parse((v && v.uploadedAt) || '');
      return Number.isNaN(t) ? 0 : t;
    };
    const groups = Array.from(map.entries()).map(([fileName, vs]) => {
      const sorted = vs.slice().sort((a, b) => (Number(b.versionNo) || 0) - (Number(a.versionNo) || 0));
      return { fileName, count: sorted.length, versions: sorted };
    });
    groups.sort((a, b) => {
      const at = timeOf(a.versions[0]);
      const bt = timeOf(b.versions[0]);
      if (bt !== at) return bt - at;
      return (Number(b.versions[0].versionNo) || 0) - (Number(a.versions[0].versionNo) || 0);
    });
    return groups;
  }

  /** 配置字段 → 展示用的中文名（供文档与界面使用）。 */
  const FIELD_LABELS = {
    githubToken: 'GitHub 令牌',
    owner: '仓库所有者',
    repo: '仓库名',
    branch: '分支',
    materialsDir: '仓库内材料目录',
    supabaseUrl: 'Supabase 项目 URL',
    supabaseKey: 'Supabase 密钥',
    storageBucket: 'Storage 桶名',
    enableStorageBackup: '文件备份开关'
  };

  Object.assign(PVM, {
    RUNTIME_GLOBAL,
    PUBLIC_BUILD_FLAG,
    LOCAL_CONFIG_KEY,
    DEFAULT_CONFIG,
    CONFIG_FIELDS,
    SENSITIVE_FIELDS,
    INJECTABLE_FIELDS,
    LOCAL_FIELDS,
    BOOL_FIELDS,
    ENV_FIELD_MAP,
    FIELD_LABELS,
    MATERIALS,
    MATERIAL_BY_SLUG,
    MATERIAL_BY_CODE,
    EXTRA_CATEGORIES,
    PROFILE_FIELDS,
    getConfig,
    configSource,
    normalizeRuntimeConfig,
    getRuntimeConfig,
    hasRuntimeConfig,
    runtimeConfigFields,
    isPublicBuild,
    getLocalConfig,
    saveLocalConfig,
    clearLocalConfig,
    hasLocalConfig,
    localConfigFields,
    isGithubConfigured,
    isSupaConfigured,
    isBrowserSafeKey,
    detectKeyFormat,
    base64UrlDecode,
    currentPath,
    historyPath,
    metaPath,
    extraSlug,
    newExtraId,
    groupVersionsByName
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      MATERIALS, PROFILE_FIELDS, DEFAULT_CONFIG, EXTRA_CATEGORIES,
      CONFIG_FIELDS, SENSITIVE_FIELDS, INJECTABLE_FIELDS, LOCAL_FIELDS,
      BOOL_FIELDS, ENV_FIELD_MAP, FIELD_LABELS,
      currentPath, historyPath, metaPath, extraSlug, newExtraId, groupVersionsByName,
      isGithubConfigured, isSupaConfigured, detectKeyFormat, isBrowserSafeKey, base64UrlDecode,
      normalizeRuntimeConfig, getConfig, configSource,
      getRuntimeConfig, hasRuntimeConfig, runtimeConfigFields, isPublicBuild,
      getLocalConfig, saveLocalConfig, clearLocalConfig, hasLocalConfig, localConfigFields
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
