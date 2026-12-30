const { test } = require('node:test');
const assert = require('node:assert/strict');
const fs = require('node:fs');
const path = require('node:path');
const vm = require('node:vm');

// 内存版 localStorage：模拟浏览器本机存储（凭据只存在这里）
function makeStorage() {
  const map = new Map();
  return {
    getItem: k => (map.has(String(k)) ? map.get(String(k)) : null),
    setItem: (k, v) => { map.set(String(k), String(v)); },
    removeItem: k => { map.delete(String(k)); },
    clear: () => map.clear(),
    get length() { return map.size; },
    key: i => Array.from(map.keys())[i] ?? null
  };
}

// 模拟浏览器 window 环境，顺序执行 UMD 脚本，从 window.PVM 取导出
const window = {};
window.window = window;
const context = vm.createContext(Object.assign(window, {
  console,
  crypto,
  TextEncoder,
  TextDecoder,
  URL,
  setTimeout,
  clearTimeout,
  Uint8Array,
  Buffer,
  Blob: class {},
  localStorage: makeStorage(),
  document: { createElement: () => ({}) }
}));

const jsDir = path.join(__dirname, '..', 'assets', 'js');
for (const f of ['config.js', 'hash.js', 'supabase.js', 'github.js', 'signature.js']) {
  vm.runInContext(fs.readFileSync(path.join(jsDir, f), 'utf8'), context, { filename: f });
}
const { PVM } = window;

const {
  MATERIALS, currentPath, historyPath, metaPath, isGithubConfigured,
  detectKeyFormat, isBrowserSafeKey, extraSlug, newExtraId, DEFAULT_CONFIG, groupVersionsByName,
  UPLOAD_COOLDOWN_SECONDS, cooldownState
} = PVM;
const Signature = PVM.Signature;
const {
  bytesToBase64, base64ToBytes, sha1Hex, gitBlobSha, shortSha, bytesEqual,
  formatBytes, formatDate, escapeHtml
} = PVM;

const cfg = { materialsDir: 'thesis-materials' };
const enc = s => new TextEncoder().encode(s);

test('材料清单覆盖材料袋 9 项，第 9 项可选', () => {
  assert.equal(MATERIALS.length, 9);
  const codes = MATERIALS.map(m => m.code);
  for (let i = 0; i < 9; i++) assert.equal(codes[i], `M0${i + 1}`);
  assert.equal(MATERIALS[8].required, false);
  assert.equal(MATERIALS.slice(0, 8).every(m => m.required), true);
  assert.equal(MATERIALS[7].name, '毕业论文（设计）');
});

test('仓库路径规则：当前版固定路径、历史版含版本号与短 SHA、元数据固定', () => {
  assert.equal(currentPath(cfg, 'thesis', '论文.docx'), 'thesis-materials/thesis/current/论文.docx');
  assert.equal(historyPath(cfg, 'thesis', 3, 'abcdef0', '论文.docx'),
    'thesis-materials/thesis/history/v3_abcdef0__论文.docx');
  assert.equal(metaPath(cfg), 'thesis-materials/meta.json');
});

test('GitHub 配置完整性判断', () => {
  assert.equal(isGithubConfigured({ githubToken: 't', owner: 'o', repo: 'r', branch: 'main' }), true);
  assert.equal(isGithubConfigured({ githubToken: '', owner: 'o', repo: 'r', branch: 'main' }), false);
});

test('base64 往返与中文一致', () => {
  const bytes = enc('毕业论文 thesis ✓');
  const b64 = bytesToBase64(bytes);
  assert.equal(typeof b64, 'string');
  const back = base64ToBytes(b64);
  assert.deepEqual(Array.from(back), Array.from(bytes));
});

test('SHA-1 标准向量正确', async () => {
  assert.equal(await sha1Hex(enc('')), 'da39a3ee5e6b4b0d3255bfef95601890afd80709');
  assert.equal(await sha1Hex(enc('abc')), 'a9993e364706816aba3e25717850c26c9cd0d89d');
});

test('git blob SHA 与 git 规则一致（空 blob / "a" 的标准值）', async () => {
  assert.equal(await gitBlobSha(enc('')), 'e69de29bb2d1d6434b8b29ae775ad8c2e48c5391');
  // git hash-object 对单字符 a：SHA-1("blob 1\0a")
  assert.equal(await gitBlobSha(enc('a')), '2e65efe2a145dda7ee51d1741299f848e5bf752e');
});

test('短 SHA 截取', () => {
  assert.equal(shortSha('abcdef123456'), 'abcdef1');
  assert.equal(shortSha('abcdef123456', 10), 'abcdef1234');
});

test('字节大小格式化', () => {
  assert.equal(formatBytes(0), '0 B');
  assert.equal(formatBytes(1023), '1023 B');
  assert.equal(formatBytes(2048), '2.0 KB');
  assert.equal(formatBytes(5 * 1024 * 1024), '5.0 MB');
});

test('日期格式化与 HTML 转义', () => {
  assert.match(formatDate('2026-04-01T09:05:00Z'), /^\d{4}-\d{2}-\d{2} \d{2}:\d{2}$/);
  assert.equal(formatDate(''), '—');
  assert.equal(escapeHtml('<a href="x">&'), '&lt;a href=&quot;x&quot;&gt;&amp;');
});

/* ============ 密钥兼容 / 其他材料 ============ */

const b64url = obj => Buffer.from(JSON.stringify(obj)).toString('base64')
  .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');

test('Supabase 密钥格式识别：新版 publishable / secret', () => {
  assert.equal(detectKeyFormat('').type, 'empty');
  assert.equal(detectKeyFormat('sb_publishable_AbCd1234').type, 'publishable');
  assert.equal(detectKeyFormat('sb_publishable_AbCd1234').browserSafe, true);
  assert.equal(detectKeyFormat('sb_secret_AbCd1234').type, 'secret');
  assert.equal(detectKeyFormat('sb_secret_AbCd1234').browserSafe, false);
  assert.equal(detectKeyFormat('sbp_abcdef').type, 'management');
  assert.equal(detectKeyFormat('随便一串字符').type, 'unknown');
});

test('Supabase 密钥格式识别：旧版 anon / service_role JWT', () => {
  const anonJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ iss: 'supabase', role: 'anon' })}.sig`;
  const srJwt = `${b64url({ alg: 'HS256', typ: 'JWT' })}.${b64url({ iss: 'supabase', role: 'service_role' })}.sig`;
  assert.equal(detectKeyFormat(anonJwt).type, 'legacy-anon');
  assert.equal(detectKeyFormat(anonJwt).role, 'anon');
  assert.equal(detectKeyFormat(anonJwt).browserSafe, true);
  assert.equal(detectKeyFormat(srJwt).type, 'legacy-service');
  assert.equal(detectKeyFormat(srJwt).role, 'service_role');
  assert.equal(detectKeyFormat(srJwt).browserSafe, false);
  assert.equal(isBrowserSafeKey('sb_publishable_x'), true);
  assert.equal(isBrowserSafeKey('sb_secret_x'), false);
  assert.equal(isBrowserSafeKey(anonJwt), true);
  assert.equal(isBrowserSafeKey(srJwt), false);
});

test('其他材料：ID、仓库路径与版本规则复用材料规则', () => {
  const id = newExtraId();
  assert.match(id, /^e[a-z0-9]+$/);
  assert.notEqual(newExtraId(), id);
  assert.equal(extraSlug('e123'), 'extras/e123');
  assert.equal(currentPath(cfg, extraSlug('e123'), '图纸.pdf'), 'thesis-materials/extras/e123/current/图纸.pdf');
  assert.equal(historyPath(cfg, extraSlug('e123'), 2, 'abcdef0', '图纸.pdf'),
    'thesis-materials/extras/e123/history/v2_abcdef0__图纸.pdf');
});

test('恒定时间字节比较', () => {
  assert.equal(bytesEqual(enc('pw'), enc('pw')), true);
  assert.equal(bytesEqual(enc('pw'), enc('pW')), false);
  assert.equal(bytesEqual(enc('pw'), enc('pww')), false);
});

/* ============ 配置来源：内置默认值 ← 部署注入 ← 本机保存 ============ */

test('部署注入层：环境变量名写法生效并标出来源', () => {
  PVM.clearLocalConfig();
  window.PVM_RUNTIME_CONFIG = {
    PVM_GITHUB_OWNER: 'actions-owner',
    PVM_GITHUB_REPO: 'actions-repo',
    PVM_SUPABASE_URL: 'https://demo.supabase.co',
    PVM_ENABLE_STORAGE_BACKUP: 'false',
    PVM_MATERIALS_DIR: 'thesis-materials'
  };
  const c = PVM.getConfig();
  assert.equal(c.owner, 'actions-owner');
  assert.equal(c.repo, 'actions-repo');
  assert.equal(c.supabaseUrl, 'https://demo.supabase.co');
  assert.equal(c.enableStorageBackup, false);
  assert.equal(Array.from(PVM.runtimeConfigFields()).sort().join(','),
    'enableStorageBackup,materialsDir,owner,repo,supabaseUrl');
  assert.equal(PVM.hasRuntimeConfig(), true);
  assert.equal(PVM.configSource('owner'), 'actions');
  assert.equal(PVM.configSource('branch'), 'default');
  window.PVM_RUNTIME_CONFIG = {};
});

test('部署注入层：字段名写法与布尔字符串归一化', () => {
  PVM.clearLocalConfig();
  window.PVM_RUNTIME_CONFIG = { branch: 'release', PVM_ENABLE_STORAGE_BACKUP: 'no' };
  const c = PVM.getConfig();
  assert.equal(c.branch, 'release');
  assert.equal(c.enableStorageBackup, false);
  assert.equal(PVM.configSource('branch'), 'actions');
  window.PVM_RUNTIME_CONFIG = {};
});

test('未注入环境变量、本机也未保存：仅内置默认值，来源均为 default', () => {
  PVM.clearLocalConfig();
  window.PVM_RUNTIME_CONFIG = {};
  const c = PVM.getConfig();
  assert.equal(c.owner, '');
  assert.equal(c.repo, '');
  assert.equal(c.githubToken, '');
  assert.equal(c.branch, DEFAULT_CONFIG.branch);
  assert.equal(c.materialsDir, DEFAULT_CONFIG.materialsDir);
  assert.equal(c.storageBucket, DEFAULT_CONFIG.storageBucket);
  assert.equal(c.enableStorageBackup, true);
  assert.equal(PVM.hasRuntimeConfig(), false);
  assert.equal(PVM.runtimeConfigFields().length, 0);
  assert.equal(PVM.configSource('owner'), 'default');
  assert.equal(isGithubConfigured(c), false);
});

test('不再暴露仓库配置文件层接口；本机凭据接口仅用于「连接」面板', () => {
  for (const fn of ['saveConfig', 'clearConfig', 'setRepoConfig', 'getRepoConfig',
    'clearRepoConfig', 'repoConfigFields', 'buildRepoConfigFile', 'parseRepoConfigFile']) {
    assert.equal(typeof PVM[fn], 'undefined', `不应再暴露 ${fn}`);
  }
  for (const fn of ['getLocalConfig', 'saveLocalConfig', 'clearLocalConfig', 'hasLocalConfig', 'localConfigFields']) {
    assert.equal(typeof PVM[fn], 'function', `应提供本机凭据接口 ${fn}`);
  }
  assert.equal(PVM.SENSITIVE_FIELDS.join(','), 'githubToken,supabaseKey');
  assert.equal(PVM.INJECTABLE_FIELDS.includes('githubToken'), false);
  assert.equal(PVM.INJECTABLE_FIELDS.includes('supabaseKey'), false);
  assert.equal(PVM.INJECTABLE_FIELDS.includes('owner'), true);
});

/* ============ 公开部署：凭据只保存在本机浏览器 ============ */

test('本机凭据层：保存、读取、字段枚举与清除', () => {
  PVM.clearLocalConfig();
  assert.equal(PVM.hasLocalConfig(), false);
  assert.equal(PVM.localConfigFields().length, 0);

  PVM.saveLocalConfig({ githubToken: 'ghp_local_token', owner: 'me', repo: 'my-data' });
  assert.equal(PVM.hasLocalConfig(), true);
  assert.equal(PVM.localConfigFields().slice().sort().join(','), 'githubToken,owner,repo');
  assert.equal(PVM.getLocalConfig().githubToken, 'ghp_local_token');
  const c = PVM.getConfig();
  assert.equal(c.githubToken, 'ghp_local_token');
  assert.equal(c.owner, 'me');
  assert.equal(isGithubConfigured(c), true);

  // 留空清除该字段；未传入的字段保持不变
  PVM.saveLocalConfig({ githubToken: null, repo: '' });
  assert.equal('githubToken' in PVM.getLocalConfig(), false);
  assert.equal('repo' in PVM.getLocalConfig(), false);
  assert.equal(PVM.getLocalConfig().owner, 'me');

  PVM.clearLocalConfig();
  assert.equal(PVM.hasLocalConfig(), false);
  assert.equal(PVM.getConfig().owner, '');
});

test('配置合并优先级：本机保存 > 部署注入 > 内置默认值', () => {
  PVM.clearLocalConfig();
  window.PVM_RUNTIME_CONFIG = { PVM_GITHUB_OWNER: 'actions-owner', PVM_GITHUB_BRANCH: 'release' };
  PVM.saveLocalConfig({ owner: 'local-owner' });
  const c = PVM.getConfig();
  assert.equal(c.owner, 'local-owner');                       // 本机覆盖注入
  assert.equal(c.branch, 'release');                          // 注入覆盖默认
  assert.equal(c.materialsDir, DEFAULT_CONFIG.materialsDir);  // 默认兜底
  assert.equal(PVM.configSource('owner'), 'local');
  assert.equal(PVM.configSource('branch'), 'actions');
  assert.equal(PVM.configSource('materialsDir'), 'default');
  PVM.clearLocalConfig();
  window.PVM_RUNTIME_CONFIG = {};
});

test('公开构建：注入层里的敏感字段被忽略，只认本机凭据', () => {
  PVM.clearLocalConfig();
  window.PVM_PUBLIC_BUILD = true;
  window.PVM_RUNTIME_CONFIG = {
    PVM_GITHUB_OWNER: 'actions-owner',
    PVM_GITHUB_TOKEN: 'ghp_should_be_ignored',
    PVM_SUPABASE_KEY: 'sb_secret_should_be_ignored'
  };
  const c = PVM.getConfig();
  assert.equal(c.owner, 'actions-owner');
  assert.equal(c.githubToken, '');        // 公开构建忽略注入的令牌
  assert.equal(c.supabaseKey, '');
  assert.equal(PVM.runtimeConfigFields().includes('githubToken'), false);

  PVM.saveLocalConfig({ githubToken: 'ghp_local' });
  assert.equal(PVM.getConfig().githubToken, 'ghp_local');   // 本机凭据仍然生效

  PVM.clearLocalConfig();
  window.PVM_PUBLIC_BUILD = false;
  assert.equal(PVM.getConfig().githubToken, 'ghp_should_be_ignored'); // 私有部署（非公开构建）仍兼容注入
  delete window.PVM_PUBLIC_BUILD;
  window.PVM_RUNTIME_CONFIG = {};
});

/* ============ 生成脚本：环境变量 → runtime-config.js ============ */

const { spawnSync } = require('node:child_process');
const os = require('node:os');

const SCRIPT = path.join(__dirname, '..', 'scripts', 'make-runtime-config.mjs');
const REPO_SHELL = path.join(__dirname, '..', 'assets', 'js', 'runtime-config.js');

test('生成脚本：环境变量 → runtime-config.js，未配置项不注入', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pvm-rt-'));
  const out = path.join(dir, 'runtime-config.js');
  const env = Object.assign({}, process.env, {
    PVM_GITHUB_OWNER: 'actions-owner',
    PVM_GITHUB_BRANCH: 'release',
    PVM_SUPABASE_URL: 'https://demo.supabase.co',
    PVM_ENABLE_STORAGE_BACKUP: 'no'
  });
  const r = spawnSync(process.execPath, [SCRIPT, '--out', out, '--quiet'], { env, encoding: 'utf8' });
  assert.equal(r.status, 0);
  const text = fs.readFileSync(out, 'utf8');
  assert.equal(text.includes('PVM_GITHUB_OWNER'), true);
  assert.equal(text.includes('actions-owner'), true);
  assert.equal(text.includes('"PVM_ENABLE_STORAGE_BACKUP": false'), true);
  assert.equal(text.includes('PVM_MATERIALS_DIR'), false);   // 未配置的环境变量不注入

  const sandbox = { window: {} };
  sandbox.window.window = sandbox.window;
  vm.runInNewContext(text, sandbox);
  assert.equal(sandbox.window.PVM_RUNTIME_CONFIG.PVM_GITHUB_OWNER, 'actions-owner');
  assert.equal(sandbox.window.PVM_RUNTIME_CONFIG.PVM_ENABLE_STORAGE_BACKUP, false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('生成脚本：默认拒绝覆盖仓库空壳，--force 才写入，--reset 可复位', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pvm-shell-'));
  const dst = path.join(dir, 'runtime-config.js');
  fs.copyFileSync(REPO_SHELL, dst);
  const env = Object.assign({}, process.env, { PVM_GITHUB_OWNER: 'actions-owner' });

  const no = spawnSync(process.execPath, [SCRIPT, '--out', dst, '--quiet'], { env, encoding: 'utf8' });
  assert.equal(no.status, 0);
  assert.equal(fs.readFileSync(dst, 'utf8'), fs.readFileSync(REPO_SHELL, 'utf8'));

  const forced = spawnSync(process.execPath, [SCRIPT, '--out', dst, '--force', '--quiet'], { env, encoding: 'utf8' });
  assert.equal(forced.status, 0);
  assert.equal(fs.readFileSync(dst, 'utf8').includes('generated'), true);

  const reset = spawnSync(process.execPath, [SCRIPT, '--out', dst, '--reset', '--quiet'], { env, encoding: 'utf8' });
  assert.equal(reset.status, 0);
  assert.equal(fs.readFileSync(dst, 'utf8').includes('window.PVM_RUNTIME_CONFIG = window.PVM_RUNTIME_CONFIG || {};'), true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('生成脚本 --public：跳过敏感字段并写入公开构建标记', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pvm-public-'));
  const out = path.join(dir, 'runtime-config.js');
  const env = Object.assign({}, process.env, {
    PVM_GITHUB_OWNER: 'actions-owner',
    PVM_GITHUB_TOKEN: 'ghp_should_not_appear',
    PVM_SUPABASE_KEY: 'sb_secret_should_not_appear'
  });
  const r = spawnSync(process.execPath, [SCRIPT, '--out', out, '--public', '--force', '--quiet'], { env, encoding: 'utf8' });
  assert.equal(r.status, 0);
  const text = fs.readFileSync(out, 'utf8');
  assert.equal(text.includes('ghp_should_not_appear'), false);
  assert.equal(text.includes('sb_secret_should_not_appear'), false);
  assert.equal(text.includes('window.PVM_PUBLIC_BUILD = true;'), true);
  assert.equal(text.includes('actions-owner'), true);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('生成脚本 --allow-secrets：仅私有部署场景才注入敏感字段', () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pvm-secret-'));
  const out = path.join(dir, 'runtime-config.js');
  const env = Object.assign({}, process.env, {
    PVM_GITHUB_OWNER: 'actions-owner',
    PVM_GITHUB_TOKEN: 'ghp_private_only'
  });
  const r = spawnSync(process.execPath, [SCRIPT, '--out', out, '--allow-secrets', '--force', '--quiet'], { env, encoding: 'utf8' });
  assert.equal(r.status, 0);
  const text = fs.readFileSync(out, 'utf8');
  assert.equal(text.includes('ghp_private_only'), true);
  assert.equal(text.includes('window.PVM_PUBLIC_BUILD'), false);
  fs.rmSync(dir, { recursive: true, force: true });
});

test('仓库内的 runtime-config.js 始终保持空壳（不含凭据）', () => {
  const text = fs.readFileSync(REPO_SHELL, 'utf8');
  assert.equal(text.includes('generated'), false);
  assert.equal(text.includes('github_pat_'), false);
  assert.equal(text.includes('window.PVM_RUNTIME_CONFIG = window.PVM_RUNTIME_CONFIG || {};'), true);
});

test('GitHub 错误映射：401 指向「连接」面板，且不再引用已删除的「设置」页', () => {
  const describe = PVM.describeGithubError;
  assert.equal(typeof describe, 'function');
  const e401 = describe(401, 'Bad credentials', {});
  assert.equal(e401.status, 401);
  assert.match(e401.message, /401/);
  assert.match(e401.message, /连接/);
  assert.equal(e401.message.includes('设置'), false);
});

test('GitHub 错误映射：403 区分速率限制与权限不足', () => {
  const describe = PVM.describeGithubError;
  const rate = describe(403, 'API rate limit exceeded for 1.2.3.4', { 'x-ratelimit-remaining': '0' });
  assert.match(rate.message, /速率限制/);
  const perm = describe(403, 'Resource not accessible by personal access token', { 'x-ratelimit-remaining': '4999' });
  assert.match(perm.message, /403/);
  assert.equal(/速率限制/.test(perm.message), false);
});

test('GitHub 错误映射：404 / 409 / 422 / 429 / 5xx / 未知码 / 网络错误', () => {
  const describe = PVM.describeGithubError;
  assert.match(describe(404, 'Not Found', {}).message, /404/);
  assert.match(describe(409, 'Update is not a fast forward', {}).message, /409/);
  const e422 = describe(422, 'Invalid request', {});
  assert.match(e422.message, /422/);
  assert.match(e422.message, /Invalid request/);
  assert.match(describe(429, 'Too Many Requests', {}).message, /429/);
  assert.match(describe(503, 'Server Error', {}).message, /503/);
  assert.match(describe(418, 'teapot', {}).message, /teapot/);
  assert.equal(describe(0, '', {}).message, PVM.NETWORK_ERROR_MESSAGE);
  assert.match(PVM.NETWORK_ERROR_MESSAGE, /无法连接 GitHub/);
});

test('连接检测：GitHub 仓库信息读取（GET /repos/{owner}/{repo}）解析仓库全名与写权限', async () => {
  const calls = [];
  window.fetch = async (url, opts) => {
    calls.push({ url: String(url), method: (opts && opts.method) || 'GET' });
    return {
      ok: true, status: 200,
      headers: { get: () => null },
      text: async () => JSON.stringify({ full_name: 'me/data', private: true, default_branch: 'main', permissions: { push: true } })
    };
  };
  try {
    const store = new PVM.GithubStore({ owner: 'me', repo: 'data', branch: 'main', githubToken: 't' });
    const r = await store.getRepo();
    assert.equal(r.fullName, 'me/data');
    assert.equal(r.isPrivate, true);
    assert.equal(r.defaultBranch, 'main');
    assert.equal(r.canPush, true);
    assert.match(calls[0].url, /api\.github\.com\/repos\/me\/data$/);
    assert.equal(calls[0].method, 'GET');
  } finally { delete window.fetch; }
});

test('连接检测：仓库不可访问时抛出带状态码与「连接」指引的错误，供检测按钮逐行展示', async () => {
  window.fetch = async () => ({
    ok: false, status: 404,
    headers: { get: () => null },
    text: async () => JSON.stringify({ message: 'Not Found' })
  });
  try {
    const store = new PVM.GithubStore({ owner: 'me', repo: 'nope', branch: 'main', githubToken: 't' });
    await assert.rejects(() => store.getRepo(), err => {
      assert.equal(err.status, 404);
      assert.match(err.message, /404/);
      assert.match(err.message, /连接/);
      return true;
    });
  } finally { delete window.fetch; }
});

test('GitHub 错误映射：409 区分「空仓库」与「非快进」，都说明平台会自动处理', () => {
  const describe = PVM.describeGithubError;
  const empty = describe(409, 'Git Repository is empty.', {});
  assert.equal(empty.status, 409);
  assert.match(empty.message, /409/);
  assert.match(empty.message, /为空/);
  assert.match(empty.message, /自动初始化/);
  const ff = describe(409, 'Update is not a fast forward', {});
  assert.equal(ff.status, 409);
  assert.match(ff.message, /409/);
  assert.match(ff.message, /非快进/);
  assert.match(ff.message, /自动/);
});

test('isEmptyRepoError：仅把「空仓库」类 409 判为空仓库', () => {
  const isEmptyRepoError = PVM.isEmptyRepoError;
  assert.equal(typeof isEmptyRepoError, 'function');
  const e1 = new Error('x'); e1.status = 409; e1.body = { message: 'Git Repository is empty.' };
  assert.equal(isEmptyRepoError(e1), true);
  const e2 = new Error('x'); e2.status = 409; e2.body = { message: 'Update is not a fast forward' };
  assert.equal(isEmptyRepoError(e2), false);
  const e3 = new Error('x'); e3.status = 404; e3.body = { message: 'Git Repository is empty.' };
  assert.equal(isEmptyRepoError(e3), false);
  assert.equal(isEmptyRepoError(null), false);
});

test('空仓库上传：409 触发 Contents API 初始化后自动重做，提交成功', async () => {
  let initialized = false;
  const calls = [];
  window.fetch = async (url, opts) => {
    const u = String(url); const m = (opts && opts.method) || 'GET';
    calls.push(`${m} ${u.replace('https://api.github.com', '')}`);
    const ok = b => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => JSON.stringify(b || {}) });
    const empty409 = () => ({ ok: false, status: 409, headers: { get: () => null }, text: async () => JSON.stringify({ message: 'Git Repository is empty.' }) });
    if (!initialized) {
      if (m === 'PUT' && /\/contents\//.test(u)) { initialized = true; return ok({ content: { sha: 'initblob' }, commit: { sha: 'initcommit' } }); }
      return empty409();
    }
    if (m === 'GET' && /\/git\/ref\/heads\/main$/.test(u)) return ok({ object: { sha: 'initcommit' } });
    if (m === 'GET' && /\/git\/commits\/initcommit$/.test(u)) return ok({ tree: { sha: 't0' } });
    if (m === 'POST' && /\/git\/blobs$/.test(u)) return ok({ sha: 'b1' });
    if (m === 'POST' && /\/git\/trees$/.test(u)) return ok({ sha: 't1' });
    if (m === 'POST' && /\/git\/commits$/.test(u)) return ok({ sha: 'c1', tree: { sha: 't1' } });
    return ok({});
  };
  try {
    const store = new PVM.GithubStore({ owner: 'me', repo: 'brand-new', branch: 'main', materialsDir: 'thesis-materials', githubToken: 't' });
    const res = await store.commitFiles([{ path: 'thesis-materials/meta.json', contentBase64: 'e30=' }], [], '首次提交');
    assert.equal(res.commitSha, 'c1');
    assert.ok(calls.some(c => c.startsWith('PUT') && /contents/.test(c)), '应改用 Contents API 初始化空仓库');
    assert.ok(calls.filter(c => c.startsWith('POST') && /git\/commits/.test(c)).length >= 1, '初始化后应重做一次提交');
  } finally { delete window.fetch; }
});

test('非快进 409：重读分支后自动重做一次，不丢弃本次内容', async () => {
  let patchCount = 0;
  window.fetch = async (url, opts) => {
    const u = String(url); const m = (opts && opts.method) || 'GET';
    const ok = b => ({ ok: true, status: 200, headers: { get: () => null }, text: async () => JSON.stringify(b || {}) });
    if (m === 'GET' && /\/git\/ref\/heads\/main$/.test(u)) return ok({ object: { sha: patchCount === 0 ? 'h1' : 'h2' } });
    if (m === 'GET' && /\/git\/commits\/h1$/.test(u)) return ok({ tree: { sha: 't0' } });
    if (m === 'GET' && /\/git\/commits\/h2$/.test(u)) return ok({ tree: { sha: 't1' } });
    if (m === 'POST' && /\/git\/blobs$/.test(u)) return ok({ sha: 'b1' });
    if (m === 'POST' && /\/git\/trees$/.test(u)) return ok({ sha: 'tnew' });
    if (m === 'POST' && /\/git\/commits$/.test(u)) return ok({ sha: patchCount === 0 ? 'c1' : 'c2', tree: { sha: 'tnew' } });
    if (m === 'PATCH' && /\/git\/refs\/heads\/main$/.test(u)) {
      patchCount++;
      if (patchCount === 1) return { ok: false, status: 409, headers: { get: () => null }, text: async () => JSON.stringify({ message: 'Update is not a fast forward' }) };
      return ok({});
    }
    return ok({});
  };
  try {
    const store = new PVM.GithubStore({ owner: 'me', repo: 'data', branch: 'main', materialsDir: 'thesis-materials', githubToken: 't' });
    const res = await store.commitFiles([{ path: 'thesis-materials/meta.json', contentBase64: 'e30=' }], [], '提交');
    assert.equal(res.commitSha, 'c2');
    assert.equal(patchCount, 2, 'PATCH 应尝试两次');
  } finally { delete window.fetch; }
});

// ------------------------------------------------------------- 同名文件历史版本分组
test('同名文件分组：同文件名归并、组内版本号倒序、组间按最新时间倒序', () => {
  const groups = groupVersionsByName([
    { versionNo: 1, fileName: '毕业论文.docx', uploadedAt: '2026-03-01T10:00:00Z' },
    { versionNo: 2, fileName: '毕业论文.docx', uploadedAt: '2026-03-05T10:00:00Z' },
    { versionNo: 3, fileName: '开题报告.pdf', uploadedAt: '2026-03-08T10:00:00Z' },
    { versionNo: 4, fileName: '毕业论文.docx', uploadedAt: '2026-03-09T10:00:00Z' }
  ]);
  assert.equal(groups.length, 2);
  // 组间：毕业论文.docx 的最新版本时间更晚，排在前
  assert.equal(groups[0].fileName, '毕业论文.docx');
  assert.equal(groups[0].count, 3);
  // 组内：版本号从新到旧
  assert.deepEqual(Array.from(groups[0].versions, v => v.versionNo), [4, 2, 1]);
  assert.equal(groups[1].fileName, '开题报告.pdf');
  assert.deepEqual(Array.from(groups[1].versions, v => v.versionNo), [3]);
});

test('同名文件分组：忽略缺文件名的记录、容忍空输入、大小写视为不同名', () => {
  assert.equal(groupVersionsByName([]).length, 0);
  assert.equal(groupVersionsByName(null).length, 0);
  assert.equal(groupVersionsByName(undefined).length, 0);
  const groups = groupVersionsByName([
    { versionNo: 1, fileName: '' },
    { versionNo: 2, fileName: null },
    { versionNo: 3, fileName: 'a.pdf' },
    { versionNo: 4, fileName: 'A.pdf' }
  ]);
  assert.equal(groups.length, 2);
  assert.deepEqual(Array.from(groups, g => g.fileName).sort(), ['A.pdf', 'a.pdf']);
});

// ------------------------------------------------------------- 版本轨（Word / PDF 独立编号）
const {
  FORMAT_TRACKS, TRACK_LABELS, formatOf, normalizeTrack, trackLabel, trackOfVersion,
  tagVersion, emptyTracks, normalizeTracks, nonEmptyTracks, allVersionsOf, latestOf,
  nextVersionOf, findVersionOf
} = PVM;

test('版本轨：扩展名归轨（Word / PDF / 其他格式）', () => {
  assert.deepEqual(Array.from(FORMAT_TRACKS), ['word', 'pdf', 'other']);
  assert.equal(formatOf('毕业论文.docx'), 'word');
  assert.equal(formatOf('毕业论文.doc'), 'word');
  assert.equal(formatOf('毕业论文.DOCX'), 'word');
  assert.equal(formatOf('毕业论文.pdf'), 'pdf');
  assert.equal(formatOf('毕业论文.PDF'), 'pdf');
  assert.equal(formatOf('开题报告.jpg'), 'other');
  assert.equal(formatOf('光盘目录.zip'), 'other');
  assert.equal(formatOf('无扩展名'), 'other');
  assert.equal(formatOf(''), 'other');
  assert.equal(formatOf(null), 'other');
  assert.equal(formatOf(undefined), 'other');
});

test('版本轨：轨名归一化与中文标签', () => {
  assert.equal(normalizeTrack('word'), 'word');
  assert.equal(normalizeTrack('pdf'), 'pdf');
  assert.equal(normalizeTrack('other'), 'other');
  assert.equal(normalizeTrack('WORD'), null, '大小写敏感，非法轨名返回 null');
  assert.equal(normalizeTrack(''), null);
  assert.equal(normalizeTrack(undefined), null);
  assert.equal(normalizeTrack('乱七八糟'), null);
  // 标签对非法轨名兜底到「其他格式」
  assert.equal(trackLabel('word'), TRACK_LABELS.word);
  assert.equal(trackLabel('pdf'), TRACK_LABELS.pdf);
  assert.equal(trackLabel('other'), TRACK_LABELS.other);
  assert.equal(trackLabel('非法'), TRACK_LABELS.other);
  assert.equal(trackLabel(null), TRACK_LABELS.other);
});

test('版本轨：旧版扁平结构的版本按文件扩展名拆轨（schema 1/2 → 3）', () => {
  const rec = normalizeTracks({
    currentVersion: 3,
    current: { versionNo: 3, fileName: '毕业论文.pdf' },
    versions: [
      { versionNo: 1, fileName: '毕业论文.docx', size: 10 },
      { versionNo: 2, fileName: '毕业论文.docx', size: 20 },
      { versionNo: 3, fileName: '毕业论文.pdf', size: 30 }
    ]
  });
  // Word 轨拿到两个版本、当前版本 2；PDF 轨只有一个版本
  assert.deepEqual(Array.from(rec.word.versions, v => v.versionNo), [1, 2]);
  assert.equal(rec.word.currentVersion, 2);
  assert.deepEqual(Array.from(rec.pdf.versions, v => v.versionNo), [3]);
  assert.equal(rec.pdf.currentVersion, 3);
  assert.equal(rec.other.versions.length, 0);
  assert.equal(rec.other.currentVersion, 0);
  // 每条记录都被补上 track 字段
  assert.equal(rec.word.versions[0].track, 'word');
  assert.equal(rec.pdf.versions[0].track, 'pdf');
});

test('版本轨：Word 与 PDF 各轨版本号独立计数（同名同号不覆盖）', () => {
  const rec = { tracks: normalizeTracks({
    tracks: {
      word: { currentVersion: 2, versions: [{ versionNo: 1, fileName: '论文.docx' }, { versionNo: 2, fileName: '论文.docx' }] },
      pdf: { currentVersion: 1, versions: [{ versionNo: 1, fileName: '论文.pdf' }] }
    }
  }) };
  // 两条轨各自都有 v1，且互不干扰
  assert.equal(rec.tracks.word.currentVersion, 2);
  assert.equal(rec.tracks.pdf.currentVersion, 1);
  assert.equal(nextVersionOf(rec, 'word'), 3);
  assert.equal(nextVersionOf(rec, 'pdf'), 2);
  assert.equal(nextVersionOf(rec, 'other'), 1, '空轨下一版为 v1');
  assert.equal(nextVersionOf(rec, '非法轨'), 1, '非法轨名兜底到 other');
  // 跨轨查找需带 track 才唯一：v1 同时存在于两条轨
  assert.equal(findVersionOf(rec, 1, 'word').fileName, '论文.docx');
  assert.equal(findVersionOf(rec, 1, 'pdf').fileName, '论文.pdf');
  assert.equal(findVersionOf(rec, 1).track, 'word', '不带 track 时按 Word → PDF 顺序命中第一条');
  assert.equal(findVersionOf(rec, 9), null);
});

test('版本轨：轨集合的枚举、最近上传与跨轨汇总', () => {
  assert.deepEqual(Array.from(Object.keys(emptyTracks())), Array.from(FORMAT_TRACKS));
  assert.equal(nonEmptyTracks({ tracks: emptyTracks() }).length, 0);
  assert.equal(nonEmptyTracks(null).length, 0);

  const rec = { tracks: normalizeTracks({
    tracks: {
      word: { currentVersion: 2, versions: [{ versionNo: 1, fileName: 'a.docx', uploadedAt: '2026-03-01T10:00:00Z' }, { versionNo: 2, fileName: 'a.docx', uploadedAt: '2026-03-02T10:00:00Z' }] },
      pdf: { currentVersion: 1, versions: [{ versionNo: 1, fileName: 'a.pdf', uploadedAt: '2026-03-05T10:00:00Z' }] }
    }
  }) };
  assert.equal(nonEmptyTracks(rec).length, 2);
  assert.deepEqual(Array.from(nonEmptyTracks(rec), t => t.track), ['word', 'pdf']);
  assert.deepEqual(Array.from(nonEmptyTracks(rec), t => t.label), [TRACK_LABELS.word, TRACK_LABELS.pdf]);
  // 跨轨汇总按上传时间从新到旧
  assert.deepEqual(Array.from(allVersionsOf(rec), v => v.fileName), ['a.pdf', 'a.docx', 'a.docx']);
  assert.equal(latestOf(rec).fileName, 'a.pdf', '最近上传是 PDF 轨的版本');
  assert.equal(allVersionsOf(null).length, 0);
  assert.equal(latestOf({}), null);
});

test('版本轨：记录自带 track 优先于文件名推断（trackOfVersion / tagVersion）', () => {
  assert.equal(trackOfVersion({ track: 'pdf', fileName: '论文.docx' }), 'pdf');
  assert.equal(trackOfVersion({ fileName: '论文.docx' }), 'word', '无 track 时按扩展名推断');
  assert.equal(trackOfVersion({ track: '非法', fileName: '论文.docx' }), 'word');
  assert.equal(trackOfVersion(null), 'other');
  const tagged = tagVersion({ versionNo: 1, fileName: '论文.pdf' }, 'word');
  assert.equal(tagged.track, 'word', '显式 fallbackTrack 优先于扩展名推断');
  assert.equal(tagged.fileName, '论文.pdf');
  assert.equal(tagged.versionNo, 1);
  const plain = tagVersion({ versionNo: 2, fileName: '论文.pdf' });
  assert.equal(plain.track, 'pdf');
  assert.equal(tagVersion(null).track, 'other', '空记录也能安全补轨');
});

test('版本轨：非标准轨名会被归入标准轨，不丢版本', () => {
  const rec = normalizeTracks({
    tracks: { 'weird-track': { currentVersion: 0, versions: [{ versionNo: 1, fileName: 'x.pdf' }, { versionNo: 2, fileName: 'y.jpg' }] } }
  });
  assert.equal(rec.pdf.versions.length, 1);
  assert.equal(rec.other.versions.length, 1);
  assert.equal(rec.pdf.currentVersion, 1);
  assert.equal(rec.other.currentVersion, 2);
});

// ------------------------------------------------------------- Supabase 侧的版本轨
test('Supabase 版本唯一键带上 track：Word v1 与 PDF v1 各自入库、互不覆盖', async () => {
  const calls = [];
  window.supabase = {
    createClient: () => ({
      from: t => ({
        upsert: (payload, opts) => { calls.push({ table: t, payload, opts }); return Promise.resolve({ error: null }); }
      })
    })
  };
  const store = new PVM.SupaStore({ supabaseUrl: 'https://demo.supabase.co', supabaseKey: 'sb_publishable_demo' });
  await store.addVersion({ kind: 'material', slug: 'final-thesis', track: 'word', version_no: 1, file_name: '毕业论文.docx' });
  await store.addVersion({ kind: 'material', slug: 'final-thesis', track: 'pdf', version_no: 1, file_name: '毕业论文.pdf' });
  assert.equal(calls.length, 2);
  // 唯一键口径必须是 (slug, track, version_no)，否则 PDF v1 会顶掉 Word v1
  assert.equal(calls[0].opts.onConflict, 'slug,track,version_no');
  assert.equal(calls[0].table, 'pvm_versions');
  assert.equal(calls[0].payload.track, 'word');
  assert.equal(calls[1].payload.track, 'pdf');
  assert.equal(calls[0].payload.version_no, 1);
  assert.equal(calls[1].payload.version_no, 1);
  // 未显式给 track 时兜底为 other，保证老调用点也能写库
  await store.addVersion({ kind: 'material', slug: 'final-thesis', version_no: 1, file_name: '图纸.zip' });
  assert.equal(calls[2].payload.track, 'other');
  delete window.supabase;
});

test('Supabase 备份路径按版本轨分目录，避免 Word v1 与 PDF v1 备份重名', () => {
  const store = new PVM.SupaStore({ supabaseUrl: 'https://demo.supabase.co', supabaseKey: 'sb_publishable_demo' });
  assert.equal(store.storagePath('final-thesis', 1, 'abc1234', '毕业论文.docx', 'word'), 'final-thesis/word/v1_abc1234__毕业论文.docx');
  assert.equal(store.storagePath('final-thesis', 1, 'def5678', '毕业论文.pdf', 'pdf'), 'final-thesis/pdf/v1_def5678__毕业论文.pdf');
  assert.equal(store.storagePath('final-thesis', 2, 'abc9999', '开题报告.jpg', 'other'), 'final-thesis/other/v2_abc9999__开题报告.jpg');
  assert.equal(store.storagePath('final-thesis', 1, 'abc1234', 'x.bin'), 'final-thesis/other/v1_abc1234__x.bin', '缺 track 时兜底 other');
});

// ==================== 上传冷却：可视化倒计时 ====================

test('上传冷却：默认 30 秒，剩余秒数与环形进度随冷却推进递减', () => {
  assert.equal(UPLOAD_COOLDOWN_SECONDS, 30);
  const t0 = 1_000_000;
  let st = cooldownState(t0 + 30000, t0);
  assert.equal(st.active, true);
  assert.equal(st.remainingSec, 30);
  assert.equal(st.totalMs, 30000);
  assert.equal(st.progress, 1);

  st = cooldownState(t0 + 15500, t0);
  assert.equal(st.remainingSec, 16, '15.5 秒向上取整显示为 16 秒');
  assert.ok(Math.abs(st.progress - 15500 / 30000) < 1e-9);

  st = cooldownState(t0, t0);
  assert.equal(st.active, false);
  assert.equal(st.remainingMs, 0);
  assert.equal(st.remainingSec, 0);
  assert.equal(st.progress, 0);

  assert.equal(cooldownState(t0 - 5000, t0).active, false, '已过期的冷却不再激活');
  assert.equal(cooldownState(0, t0).active, false, '从未冷却过时不激活');
  assert.equal(cooldownState(t0 + 10000, t0, 10000).progress, 1, '支持自定义总时长');
});

test('上传冷却：缺少 / 非法入参时不抛错，按未冷却处理', () => {
  assert.equal(cooldownState(undefined, Date.now()).active, false);
  assert.equal(cooldownState(NaN, Date.now()).active, false);
  assert.equal(cooldownState(Date.now() + 5000, undefined).active, true, 'nowMs 缺失按 0 处理，仍是未到期');
});

// ==================== 下载数字签名 ====================

test('数字签名：字段串固定字段与顺序，任何一方都能复算出同一段文字', () => {
  const fields = {
    kind: 'material', material: '开题报告', code: 'M02', track: 'word', versionNo: 2,
    fileName: '开题报告.docx', size: 1234, contentSha256: 'ab'.repeat(32),
    algo: 'HMAC-SHA256', keyId: 'deadbeef', signedAt: '2026-12-30T02:00:00.000Z'
  };
  const a = Signature.canonicalManifest(fields);
  // 打乱传入顺序，结果必须一致
  const shuffled = {};
  Object.keys(fields).reverse().forEach(k => { shuffled[k] = fields[k]; });
  assert.equal(Signature.canonicalManifest(shuffled), a);
  assert.match(a, /"tag":"PVM-SIGNATURE\/1"/);
  assert.match(a, /"version":2/);
  assert.match(a, /"size":1234/);
  assert.match(a, /"sha256":"abab/);
  assert.equal(Signature.SIGN_TAG, 'PVM-SIGNATURE/1');
});

test('数字签名：签名块写明材料、版本轨、原始文件哈希与复核方法', () => {
  const text = Signature.signatureBlockText({
    kind: 'material', material: '毕业论文（设计）', code: 'M08', track: 'pdf', trackLabel: 'PDF',
    versionNo: 3, fileName: '毕业论文.pdf', size: 2048, contentSha256: 'cd'.repeat(32),
    algo: 'HMAC-SHA256', keyId: '1234abcd', signedAt: '2026-12-30T03:00:00.000Z',
    signature: 'ef'.repeat(32)
  });
  assert.match(text, /论文材料数字签名/);
  assert.match(text, /材料：毕业论文（设计）/);
  assert.match(text, /版本轨：PDF · 版本 v3/);
  assert.match(text, /原始文件 SHA-256：cdcdcd/);
  assert.match(text, /签名值：efefef/);
  assert.match(text, /复核方法/);
  assert.match(text, /HMAC-SHA256/);
});

test('数字签名：签名覆盖内容指纹，可脱离平台复算复核，改一个字段即对不上', async () => {
  const bytes = enc('毕业论文 第一版 正文内容');
  const rec = await Signature.sign(bytes, {
    kind: 'material', material: '毕业论文（设计）', code: 'M08', track: 'word',
    trackLabel: 'Word', versionNo: 1, fileName: '毕业论文.docx', size: bytes.byteLength
  });
  assert.equal(rec.contentSha256.length, 64);
  assert.equal(rec.algo, 'HMAC-SHA256');
  assert.equal(rec.signature.length, 64);
  assert.equal(rec.keyId.length, 8);
  // 内容指纹与独立复算一致
  assert.equal(await PVM.sha256Hex(bytes), rec.contentSha256);
  // 用同一密钥对字段串复算 HMAC，必须与签名值一致
  const key = Signature.getSigningKey();
  const redo = await PVM.hmacSha256Hex(PVM.hexToBytes(key.secret), rec.manifest);
  assert.equal(redo, rec.signature);
  // 篡改任一字段后签名不再成立
  const tampered = rec.manifest.replace('"version":1', '"version":2');
  assert.notEqual(await PVM.hmacSha256Hex(PVM.hexToBytes(key.secret), tampered), rec.signature);
});

test('数字签名：无元数据可写的老式二进制，回退同名签名文件且原文件字节不变', async () => {
  const bytes = new Uint8Array([0x52, 0x61, 0x72, 0x21, 0x1a, 0x07, 0x00, 0x01]); // 老式 RAR 头
  const out = await Signature.signAndInject(bytes, {
    kind: 'material', material: '外文翻译', code: 'M03', track: 'other', trackLabel: '其他格式',
    versionNo: 1, fileName: 'translation.rar', size: bytes.byteLength
  });
  assert.equal(out.mode, 'sidecar');
  assert.equal(out.record.injectMode, 'sidecar');
  assert.equal(out.sidecar.name, 'translation.rar.签名.txt');
  assert.match(out.sidecar.text, /论文材料数字签名/);
  assert.equal(out.bytes, bytes, 'sidecar 模式下原文件字节必须原样保留');
  assert.match(out.modeLabel, /同名签名文件/);
});

test('数字签名：按文件真实头部判定类型，不信任扩展名', () => {
  assert.equal(Signature.sniff(new Uint8Array([0x25, 0x50, 0x44, 0x46, 0x2d, 0x31])), 'pdf');
  assert.equal(Signature.sniff(new Uint8Array([0x50, 0x4b, 0x03, 0x04, 0, 0])), 'zip');
  assert.equal(Signature.sniff(new Uint8Array([0x50, 0x4b, 0x05, 0x06, 0, 0])), 'zip', '空压缩包也认');
  assert.equal(Signature.sniff(new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0, 0])), 'jpeg');
  assert.equal(Signature.sniff(new Uint8Array([0xff, 0xd8, 0xff, 0xe1, 0, 0])), 'jpeg');
  assert.equal(Signature.sniff(new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a])), 'png');
  assert.equal(Signature.sniff(new Uint8Array([0x52, 0x61, 0x72, 0x21])), 'binary', '老式 .rar 无元数据可写');
  assert.equal(Signature.sniff(new Uint8Array(0)), 'binary');
  assert.equal(Signature.sidecarName('图纸.zip'), '图纸.zip.签名.txt');
  assert.equal(Signature.ZIP_ENTRY, undefined, '不再往压缩包内新增签名成员（改为存档注释 / 文档属性）');
  assert.equal(Signature.MODE_LABELS.pdf, 'PDF 文档信息字典签名（不可见 · 原文件字节零改动）');
  assert.equal(Signature.MODE_LABELS.jpeg, '图片 XMP 元数据签名（不可见）');
  assert.equal(Signature.MODE_LABELS.ooxml, 'Office 文档属性签名（不可见）');
});

test('数字签名：注入方式说明为「不可见」，不再出现签名页 / 签名段字样', () => {
  const text = Signature.signatureBlockText({
    kind: 'material', material: '毕业论文（设计）', code: 'M08', track: 'pdf', trackLabel: 'PDF',
    versionNo: 1, fileName: '毕业论文.pdf', size: 100, contentSha256: 'aa'.repeat(32),
    algo: 'HMAC-SHA256', keyId: 'beef1234', signedAt: '2026-12-30T04:00:00.000Z', signature: 'bb'.repeat(32)
  });
  assert.match(text, /不可见元数据/);
  assert.match(text, /打开文件看不到签名/);
  assert.equal(/签名页(?!面)/.test(text), false, '不应再出现「签名页」的可见注入口径');
  assert.equal(text.indexOf('签名段'), -1);
});

test('数字签名：JPEG 写不可见 XMP 元数据段，像素数据原样保留', async () => {
  const src = Signature.concatBytes([
    new Uint8Array([0xff, 0xd8, 0xff, 0xe0, 0x00, 0x10, 0x4a, 0x46, 0x49, 0x46]), // SOI + APP0(JFIF)
    new Uint8Array([0x01, 0x02, 0x03, 0x04]),                                    // 伪像素载荷
    new Uint8Array([0xff, 0xd9])                                                 // EOI
  ]);
  const out = await Signature.signAndInject(src, {
    kind: 'material', material: '图纸', code: 'M09', track: 'other', trackLabel: '其他格式',
    versionNo: 2, fileName: '图纸.jpg', size: src.byteLength
  });
  assert.equal(out.mode, 'jpeg');
  assert.equal(out.record.injectMode, 'jpeg');
  assert.equal(out.sidecar, null, '不可见注入成功时不再附带同名签名文件');
  assert.equal(out.bytes[0], 0xff);
  assert.equal(out.bytes[1], 0xd8);
  assert.equal(out.bytes[2], 0xff, 'XMP 段紧跟 SOI');
  assert.equal(out.bytes[3], 0xe1);
  const segLen = (out.bytes[4] << 8) + out.bytes[5];
  assert.equal(out.bytes.length, src.length + segLen + 2, '只多出一个 APP1 段（2 字节标记 + segLen）');
  const nsLen = Signature.XMP_NS.length + 1;
  assert.equal(new TextDecoder().decode(out.bytes.subarray(6, 6 + nsLen)), Signature.XMP_NS + '\u0000');
  assert.deepEqual(Array.from(out.bytes.subarray(4 + segLen)), Array.from(src.subarray(2)), '原字节（含像素）原样保留');
  const read = Signature.readJpegXmp(out.bytes);
  assert.match(read, /pvm:signature/);
  assert.match(read, new RegExp(out.record.signature, 'i'));
  assert.match(read, /论文材料数字签名/);
  assert.equal(Signature.readJpegXmp(src), '', '未注入时不带 XMP');
});

test('数字签名：PNG 写不可见 iTXt 文本块，块 CRC 正确、像素数据原样保留', async () => {
  const pngSig = new Uint8Array([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]);
  const ihdr = Signature.pngChunk('IHDR', new Uint8Array([0, 0, 0, 1, 0, 0, 0, 1, 8, 0, 0, 0, 0]));
  const idat = Signature.pngChunk('IDAT', new Uint8Array([0x78, 0x9c, 0x63, 0x00]));
  const iend = Signature.pngChunk('IEND', new Uint8Array(0));
  const src = Signature.concatBytes([pngSig, ihdr, idat, iend]);
  assert.equal(Signature.crc32(new TextEncoder().encode('123456789')).toString(16), 'cbf43926', 'CRC-32 与标准实现一致');
  const out = await Signature.signAndInject(src, {
    kind: 'extra', material: '光盘图纸', code: '其他', track: 'other', trackLabel: '其他格式',
    versionNo: 1, fileName: '图纸.png', size: src.byteLength
  });
  assert.equal(out.mode, 'png');
  assert.equal(out.record.injectMode, 'png');
  assert.equal(out.sidecar, null);
  // 新增块插在 IEND 之前，原有各块（含像素数据）整体保留
  const itxtAt = 8 + ihdr.length + idat.length;
  assert.equal(String.fromCharCode(out.bytes[itxtAt + 4], out.bytes[itxtAt + 5], out.bytes[itxtAt + 6], out.bytes[itxtAt + 7]), 'iTXt');
  const itxtLen = ((out.bytes[itxtAt] << 24) >>> 0) + (out.bytes[itxtAt + 1] << 16) + (out.bytes[itxtAt + 2] << 8) + out.bytes[itxtAt + 3];
  const crcIn = out.bytes.subarray(itxtAt + 4, itxtAt + 8 + itxtLen);
  const crcGot = ((out.bytes[itxtAt + 8 + itxtLen] << 24) >>> 0) + (out.bytes[itxtAt + 9 + itxtLen] << 16)
    + (out.bytes[itxtAt + 10 + itxtLen] << 8) + out.bytes[itxtAt + 11 + itxtLen];
  assert.equal(crcGot, Signature.crc32(crcIn), '插入块的 CRC 必须正确，否则图片查看器会判为损坏');
  assert.deepEqual(Array.from(out.bytes.subarray(0, itxtAt)), Array.from(src.subarray(0, itxtAt)));
  assert.deepEqual(Array.from(out.bytes.subarray(itxtAt + 12 + itxtLen)), Array.from(src.subarray(itxtAt)));
  assert.match(Signature.readPngText(out.bytes), /论文材料数字签名/);
  assert.equal(Signature.readPngText(src), '', '未注入时不带文本块');
});

test('数字签名：Office 文档属性写入签名，原有属性保留、正文部件不动', () => {
  const core = '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>'
    + '<cp:coreProperties xmlns:cp="c" xmlns:dc="d">'
    + '<dc:title>毕业论文</dc:title><dc:subject/><dc:description/>'
    + '<cp:keywords>原有关键字</cp:keywords><cp:revision>3</cp:revision>'
    + '</cp:coreProperties>';
  const rec = {
    material: '毕业论文（设计）', track: 'word', trackLabel: 'Word', versionNo: 4,
    contentSha256: 'ab'.repeat(32), signature: 'ef'.repeat(32), algo: 'HMAC-SHA256',
    keyId: 'deadbeef', signedAt: '2026-12-30T05:00:00.000Z'
  };
  const out = Signature.setCoreXmlSignature(core, rec, '签名块 <含> 特殊 & 字符\n第二行');
  assert.match(out, /<cp:keywords>原有关键字 &#124; PVM PVM-SIGNATURE\/1/, '原有属性保留并追加签名');
  assert.match(out, /<dc:description>签名块 &lt;含&gt; 特殊 &amp; 字符/, '签名块写进备注且正确转义');
  assert.match(out, /<dc:subject>PVM 数字签名 · 毕业论文（设计） · Word v4<\/dc:subject>/, '占位标签被填充');
  assert.match(out, /<cp:revision>3<\/cp:revision>/, '无关属性不受影响');
  const minimal = '<?xml version="1.0"?><cp:coreProperties xmlns:cp="c"></cp:coreProperties>';
  const out2 = Signature.setCoreXmlSignature(minimal, rec, '块');
  assert.match(out2, /<cp:keywords>PVM PVM-SIGNATURE\/1/);
  assert.match(out2, /<dc:subject>PVM 数字签名 · 毕业论文（设计） · Word v4<\/dc:subject><\/cp:coreProperties>/, '缺失的属性标签插在结束标记之前');
  assert.throws(() => Signature.setCoreXmlSignature('<x/>', rec, '块'), /文档属性结构异常/, '结构异常时报错，调用方据此回退');
});

test('数字签名：普通压缩包写「存档注释」，包内结构字节原样保留', async () => {
  const eocd = new Uint8Array(22);
  eocd.set([0x50, 0x4b, 0x05, 0x06], 0); // 空压缩包的目录结束记录
  const out = await Signature.signAndInject(eocd, {
    kind: 'material', material: '光盘图纸', code: 'M09', track: 'other', trackLabel: '其他格式',
    versionNo: 1, fileName: '图纸.zip', size: eocd.byteLength
  });
  assert.equal(out.mode, 'zip');
  assert.equal(out.record.injectMode, 'zip');
  assert.equal(out.bytes.length, 22 + Signature.utf8Encode(Signature.oneLine(out.blockText)).length);
  assert.deepEqual(Array.from(out.bytes.subarray(0, 20)), Array.from(eocd.subarray(0, 20)), '目录结构字节原样保留，只改注释字段');
  assert.equal(out.bytes[20] | (out.bytes[21] << 8), Signature.utf8Encode(Signature.oneLine(out.blockText)).length, '注释长度字段与注释一致');
  assert.match(Signature.readZipComment(out.bytes), /论文材料数字签名/);
  assert.equal(Signature.readZipComment(eocd), '', '未注入时不带存档注释');
});

test('数字签名：元数据注入不可用（如 CDN 脚本加载不到）时安全回退，不影响下载', async () => {
  const bytes = Signature.utf8Encode('%PDF-1.7\n1 0 obj\n<<>>\nendobj\ntrailer\n<<>>\n%%EOF');
  const out = await Signature.signAndInject(bytes, {
    kind: 'material', material: '开题报告', code: 'M02', track: 'pdf', trackLabel: 'PDF',
    versionNo: 1, fileName: '开题报告.pdf', size: bytes.byteLength
  });
  assert.equal(out.mode, 'sidecar');
  assert.equal(out.bytes.length, bytes.length);
  assert.equal(out.sidecar.name, '开题报告.pdf.签名.txt');
  assert.match(out.sidecar.text, /论文材料数字签名/);
});

test('数字签名：记录按「条目 + 版本轨 + 版本号」定位，Word v1 与 PDF v1 各记一条', () => {
  const k1 = Signature.sigRecordKey('material', 'final-thesis', 'word', 1);
  const k2 = Signature.sigRecordKey('material', 'final-thesis', 'pdf', 1);
  assert.notEqual(k1, k2);
  assert.equal(Signature.getSignature(k1), null);
  Signature.rememberSignature(k1, {
    signedAt: '2026-12-30T01:00:00.000Z', signature: 'a'.repeat(64),
    algo: 'HMAC-SHA256', keyId: 'beef0001', contentSha256: 'b'.repeat(64), injectMode: 'docx'
  });
  assert.equal(Signature.getSignature(k1).signature, 'a'.repeat(64));
  assert.equal(Signature.getSignature(k1).injectMode, 'docx');
  assert.equal(Signature.getSignature(k2), null, 'PDF 轨不应被 Word 轨的记录污染');
  assert.equal(Signature.shortSignature('abcdef1234567890'), 'abcdef123456');
});

test('数字签名：本机密钥首次自动生成，重新生成后标识随之变化', () => {
  const a = Signature.getSigningKey();
  assert.equal(typeof a.secret, 'string');
  assert.equal(a.secret.length, 64, '32 字节密钥的十六进制长度');
  assert.equal(a.keyId.length, 8);
  assert.equal(Signature.getSigningKey().keyId, a.keyId, '重复读取返回同一密钥');
  const b = Signature.regenerateSigningKey();
  assert.notEqual(b.secret, a.secret);
  assert.equal(Signature.signingKeyId(), b.keyId);
});

test('数字签名：配置默认开启「下载注入签名」，并可用字符串关闭', () => {
  assert.equal(DEFAULT_CONFIG.signatureOnDownload, true);
  const ctx = vm.createContext({ console, TextEncoder, TextDecoder, URL, crypto, setTimeout, clearTimeout, Uint8Array, Buffer, localStorage: makeStorage(), document: { createElement: () => ({}) } });
  ctx.window = ctx;
  vm.runInContext(fs.readFileSync(path.join(jsDir, 'config.js'), 'utf8'), ctx, { filename: 'config.js' });
  const pvm2 = ctx.PVM;
  assert.equal(pvm2.normalizeRuntimeConfig({ PVM_SIGNATURE_ON_DOWNLOAD: 'false' }).signatureOnDownload, false);
  assert.equal(pvm2.normalizeRuntimeConfig({ PVM_SIGNATURE_ON_DOWNLOAD: '1' }).signatureOnDownload, true);
  assert.equal(pvm2.normalizeRuntimeConfig({ signatureOnDownload: false }).signatureOnDownload, false);
});

test('数字签名：注入器拿到的是完整签名记录（防元数据写成 undefined 的回归）', () => {
  const src = fs.readFileSync(path.join(jsDir, 'signature.js'), 'utf8');
  assert.match(src, /async function inject\(bytes, fileName, blockText, rec\)/, 'inject 必须接收签名记录');
  assert.match(src, /await inject\(bytes, record\.fileName, blockText, record\)/, '调用 inject 必须把记录透传下去');
  assert.match(src, /injectPdfMetadata\(b, rec \|\| \{\}, blockText\)/, 'PDF 注入必须拿到记录，元数据不能再是 undefined');
  assert.doesNotMatch(src, /injectPdfMetadata\(b, \{\}, blockText\)/, '不允许再把空对象传给 PDF 注入器');
  assert.match(src, /pdfDictUpsert\(infoDict, 'Subject'/, 'PDF 签名写进文档信息字典的 Subject');
  assert.match(src, /pdfDictUpsert\(infoDict, 'Keywords'/, 'PDF 签名同时写入关键字，便于查看器检索');
  assert.doesNotMatch(src, /addPage|drawText|embedPng|renderBlockPng/, '不应再新增页面或在页面上绘制可见内容');
  assert.doesNotMatch(src, /PDFDocument\.load|pdf-lib/, 'PDF 不再依赖外部库全量重写整份文件');
});

// 构造一个带 1 页正文 + 文档属性的最小 PDF（验证「增量追加」不动原文件本体）
function makeMinimalPdf() {
  const objs = [
    '<< /Type /Catalog /Pages 2 0 R >>',
    '<< /Type /Pages /Kids [3 0 R] /Count 1 >>',
    '<< /Type /Page /Parent 2 0 R /MediaBox [0 0 612 792] >>',
    '<< /Title (Original Title) /Author (Zhang San) /Subject (orig subject) /Keywords (orig kw)'
      + ' /Producer (ReportLab PDF Library - www.reportlab.com) >>'
  ];
  let out = '%PDF-1.4\n';
  const offsets = [];
  objs.forEach((body, i) => {
    offsets.push(out.length);
    out += `${i + 1} 0 obj\n${body}\nendobj\n`;
  });
  const xref = out.length;
  out += `xref\n0 ${objs.length + 1}\n0000000000 65535 f \n`;
  offsets.forEach(o => { out += String(o).padStart(10, '0') + ' 00000 n \n'; });
  out += `trailer\n<< /Size ${objs.length + 1} /Root 1 0 R /Info 4 0 R`
    + ` /ID [<0123456789abcdef0123456789abcdef><0123456789abcdef0123456789abcdef>] >>\n`
    + `startxref\n${xref}\n%%EOF\n`;
  return new Uint8Array(Buffer.from(out, 'latin1'));
}

test('数字签名：PDF 以增量追加写入文档信息字典，原文件字节零改动、页数与属性保留', async () => {
  const src = makeMinimalPdf();
  const rec = await Signature.sign(src, {
    kind: 'material', material: '材料袋材料', code: 'M08', track: 'pdf', trackLabel: 'PDF',
    versionNo: 1, fileName: '毕业论文.pdf', size: src.byteLength
  });
  const out = Signature.injectPdfMetadata(src, rec, Signature.signatureBlockText(rec));
  assert.ok(out.byteLength > src.byteLength, '应当只追加内容');
  for (let i = 0; i < src.byteLength; i++) assert.equal(out[i], src[i], `第 ${i} 字节应保持原样`);
  const tail = Buffer.from(out.subarray(src.byteLength)).toString('latin1');
  assert.match(tail, /trailer/, '追加段必须含 trailer');
  assert.match(tail, /startxref/, '追加段必须含 startxref');
  assert.match(tail, /\/Prev \d+/, '以 /Prev 指回原交叉引用（标准增量更新）');
  assert.match(tail, /\/Info \d+ 0 R/, 'trailer 指向新的信息字典');
  assert.doesNotMatch(tail, /\/Type \/Page/, '追加段不引入页面对象，页数必然不变');

  const back = Signature.readPdfSignature(out);
  assert.match(back, /论文材料数字签名/);
  assert.ok(back.includes(rec.signature), '读回的签名值应与生成的一致');

  const tr = Signature.pdfReadTrailer(out, Signature.pdfLastStartXref(out));
  const num = Number((Signature.pdfDictValue(tr, 'Info').match(/[0-9]+/) || [''])[0]);
  const dict = Signature.pdfObjectDict(out, num);
  assert.equal(Signature.pdfDecodeString(Signature.pdfDictValue(dict, 'Title')), 'Original Title', '原标题保留');
  assert.equal(Signature.pdfDecodeString(Signature.pdfDictValue(dict, 'Author')), 'Zhang San', '原作者保留');
  const subj = Signature.pdfDecodeString(Signature.pdfDictValue(dict, 'Subject'));
  assert.match(subj, /orig subject/, '原主题保留');
  assert.match(subj, /论文材料数字签名/, '签名块追加在原主题之后');
  const kw = Signature.pdfDecodeString(Signature.pdfDictValue(dict, 'Keywords'));
  assert.ok(kw.includes('PVM'), '关键字里含 PVM 标记');
  assert.ok(kw.includes(rec.contentSha256), '关键字里含内容指纹');
});

test('数字签名：PDF 带 BOM 的 UTF-16 属性值能被正确解码（中文属性往返不乱码）', () => {
  const token = '<' + 'FEFF' + '539F670976844E3B98988BF4660E' + '>';
  assert.equal(Signature.pdfDecodeString(token), '原有的主题说明');
  assert.equal(Signature.pdfDecodeString('(' + '\\376\\377' + '\\137\\040\\116\\011' + ')'), '张三');
  assert.equal(Signature.pdfTextString('原有的主题说明').slice(0, 5), '<FEFF', '中文写出为 UTF-16BE 十六进制串');
  assert.equal(Signature.pdfTextString('plain ascii'), '(plain ascii)');
  assert.equal(Signature.pdfTextString('a(b)c\\d'), '(a\\(b\\)c\\\\d)');
});

test('数字签名：PDF 已加密或结构损坏时降级为同名签名文件，原文件字节不改动', async () => {
  const info = { kind: 'material', material: '材料袋材料', code: 'M08', track: 'pdf', trackLabel: 'PDF', versionNo: 1 };
  const encSrc = new Uint8Array(Buffer.from(
    Buffer.from(makeMinimalPdf()).toString('latin1').replace('/Info 4 0 R', '/Info 4 0 R /Encrypt 9 0 R'), 'latin1'));
  const enc = await Signature.signAndInject(encSrc, Object.assign({}, info, { fileName: '加密论文.pdf', size: encSrc.byteLength }));
  assert.equal(enc.mode, 'sidecar');
  assert.equal(enc.sidecar.name, '加密论文.pdf.签名.txt');
  assert.match(enc.modeLabel, /已加密/);
  assert.deepEqual(Array.from(enc.bytes), Array.from(encSrc), '降级时原文件字节完全不变');

  const brokenSrc = new Uint8Array(Buffer.from('%PDF-1.4\n1 0 obj\n<< /Type /Catalog >>\nendobj\n', 'latin1'));
  const broken = await Signature.signAndInject(brokenSrc, Object.assign({}, info, { fileName: '损坏论文.pdf', size: brokenSrc.byteLength }));
  assert.equal(broken.mode, 'sidecar');
  assert.deepEqual(Array.from(broken.bytes), Array.from(brokenSrc), '结构损坏时同样不改动原文件');
});

// ==================== 浏览器端验签（OPC 证书签名核验） ====================
// 独立上下文加载 x509 / opc / verify 并配好 JSZip，模拟「把下载的文件拖进核验页」的整条链路。
const verifyCtx = (function () {
  const w = {};
  w.window = w;
  const context = vm.createContext(Object.assign(w, {
    console, crypto, TextEncoder, TextDecoder, setTimeout, Uint8Array, ArrayBuffer,
    btoa: s => Buffer.from(s, 'binary').toString('base64'),
    atob: s => Buffer.from(s, 'base64').toString('binary'),
    JSZip: require('jszip')
  }));
  for (const f of ['hash.js', 'x509.js', 'opc.js', 'verify.js']) {
    vm.runInContext(fs.readFileSync(path.join(jsDir, f), 'utf8'), context, { filename: f });
  }
  return w.PVM;
})();

const VERIFY_RELS_NS = 'http://schemas.openxmlformats.org/package/2006/relationships';
const VERIFY_RELS_TYPE = 'application/vnd.openxmlformats-package.relationships+xml';

function makeVerifyDocx() {
  const JSZip = require('jszip');
  const zip = new JSZip();
  zip.file('[Content_Types].xml',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    + '<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types">'
    + `<Default Extension="rels" ContentType="${VERIFY_RELS_TYPE}"/>`
    + '<Default Extension="xml" ContentType="application/xml"/>'
    + '<Override PartName="/word/document.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml"/>'
    + '<Override PartName="/word/styles.xml" ContentType="application/vnd.openxmlformats-officedocument.wordprocessingml.styles+xml"/>'
    + '</Types>');
  zip.file('_rels/.rels',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    + `<Relationships xmlns="${VERIFY_RELS_NS}">`
    + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/officeDocument" Target="word/document.xml"/>'
    + '</Relationships>');
  zip.file('word/_rels/document.xml.rels',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    + `<Relationships xmlns="${VERIFY_RELS_NS}">`
    + '<Relationship Id="rId1" Type="http://schemas.openxmlformats.org/officeDocument/2006/relationships/styles" Target="styles.xml"/>'
    + '</Relationships>');
  zip.file('word/document.xml',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    + '<w:document xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:body><w:p><w:r><w:t>开题报告正文-防篡改测试</w:t></w:r></w:p></w:body></w:document>');
  zip.file('word/styles.xml',
    '<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n'
    + '<w:styles xmlns:w="http://schemas.openxmlformats.org/wordprocessingml/2006/main"><w:docDefaults/></w:styles>');
  return zip;
}

test('验签：未签名的 docx 明确报告"没有签名"，不会被误判为已签名', async () => {
  const bytes = new Uint8Array(await makeVerifyDocx().generateAsync({ type: 'uint8array' }));
  const r = await verifyCtx.Verify.verifyPackage(bytes);
  assert.equal(r.isPackage, true);
  assert.equal(r.hasSignature, false);
  assert.equal(verifyCtx.Verify.overall(r).level, 'none');
});

test('验签：非 Office 文件不会被当作可核验的 OOXML 包', async () => {
  const r = await verifyCtx.Verify.verifyPackage(new Uint8Array([1, 2, 3, 4, 5, 6, 7, 8]));
  assert.equal(r.isPackage, false);
  assert.equal(verifyCtx.Verify.overall(r).level, 'error');
});

test('验签：证书签名的 docx 验签通过，读出签名者 / 指纹 / 逐部件摘要一致', async () => {
  const id = await verifyCtx.X509.ensureIdentity({ cn: '姬升轶-论文版本管理平台', o: '长春电子科技学院' });
  const orig = new Uint8Array(await makeVerifyDocx().generateAsync({ type: 'uint8array' }));
  const signed = await verifyCtx.OPC.signPackage(orig, id, { fileName: '开题报告.docx' });
  const r = await verifyCtx.Verify.verifyPackage(signed.bytes);
  const s = r.signatures[0];
  assert.equal(r.hasSignature, true, '能定位到签名部件');
  assert.equal(s.signatureValueValid, true, '证书公钥验签通过');
  assert.equal(s.ok, true, '整体判定为有效');
  assert.equal(s.certificate.cn, '姬升轶-论文版本管理平台', '从证书读出签名者 CN');
  assert.match(s.certificate.fingerprint, /^[0-9A-F]{64}$/, '证书指纹为 64 位十六进制');
  assert.ok(s.references.every(x => x.ok), '所有被签部件摘要一致');
  assert.equal(s.references.filter(x => x.kind === 'part').length, 2, '覆盖 2 个内容部件');
  assert.equal(s.references.filter(x => x.kind === 'relationships').length, 2, '覆盖 2 个关系部件');
  assert.equal(verifyCtx.Verify.overall(r).level, 'ok');
});

test('验签：改动正文字节后能定位到具体部件并判为无效，未动部件仍一致', async () => {
  const JSZip = require('jszip');
  const id = await verifyCtx.X509.ensureIdentity({ cn: '姬升轶-论文版本管理平台' });
  const orig = new Uint8Array(await makeVerifyDocx().generateAsync({ type: 'uint8array' }));
  const signed = await verifyCtx.OPC.signPackage(orig, id, { fileName: '开题报告.docx' });

  const zip = await JSZip.loadAsync(signed.bytes);
  const body = new TextDecoder().decode(await zip.file('word/document.xml').async('uint8array'));
  zip.file('word/document.xml', body.replace('开题报告正文-防篡改测试', '开题报告正文-已被篡改'));
  const bad = new Uint8Array(await zip.generateAsync({ type: 'uint8array' }));

  const r = await verifyCtx.Verify.verifyPackage(bad);
  const s = r.signatures[0];
  assert.equal(s.ok, false, '篡改后整体不通过');
  assert.ok(s.tampered.some(u => u.indexOf('word/document.xml') >= 0), '定位到 word/document.xml');
  assert.ok(s.references.some(x => x.partName === 'word/styles.xml' && x.ok), '未改动的 styles.xml 仍一致');
  assert.equal(verifyCtx.Verify.overall(r).level, 'bad');
});
