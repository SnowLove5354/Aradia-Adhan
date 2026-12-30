#!/usr/bin/env node
/**
 * 由环境变量生成运行时配置 assets/js/runtime-config.js。
 *
 * 用途：
 *   · GitHub Actions 部署前调用——把页面仓库 Settings → Secrets and variables → Actions 里配置的
 *     Variables 注入成页面可读的运行时配置，随部署产物一起发布，不提交回仓库；
 *   · 本地调试时也可调用，用本机环境变量生成同一份文件。
 *
 * 公开部署（默认行为）：
 *   产物会随公开的 GitHub Pages 一起对外发布，因此本脚本**默认不注入任何敏感字段**
 *   （PVM_GITHUB_TOKEN / PVM_SUPABASE_KEY）——即使环境变量里配了也会被跳过。
 *   公开仓库存放 GitHub 令牌等于把数据仓库的读写权限公开，务必避免。
 *   敏感凭据改由页面右上角「连接」面板在本机浏览器填写，见 README 第六节。
 *
 * 变量名与配置字段的对应关系来自 assets/js/config.js 的 ENV_FIELD_MAP（唯一事实来源），
 * 本脚本不再重复维护映射表。
 *
 * 用法：
 *   node scripts/make-runtime-config.mjs [--out 路径] [--public] [--allow-secrets] [--force] [--reset] [--json] [--quiet]
 *
 *   --out           输出路径（相对仓库根），默认 assets/js/runtime-config.js
 *   --public        公开构建：跳过敏感字段并写入 PVM_PUBLIC_BUILD 标记（默认即为跳过敏感字段）
 *   --allow-secrets 允许注入敏感字段——仅限私有仓库或本机调试，公开部署切勿使用
 *   --force         允许覆盖仓库内已提交的空壳文件（CI 与本地注入均需）
 *   --reset         把目标文件还原成空壳（本地注入后可用它复位）
 *   --json          额外把注入结果以 JSON 打印（便于其他脚本消费）
 *
 * 安全：目标文件是仓库内会被提交的文件，为避免把凭据写进 Git 历史，默认拒绝覆盖空壳。
 */
import { readFileSync, writeFileSync, mkdirSync, existsSync } from 'node:fs';
import { dirname, resolve } from 'node:path';
import { fileURLToPath } from 'node:url';
import vm from 'node:vm';

const here = dirname(fileURLToPath(import.meta.url));
const root = resolve(here, '..');

/**
 * 读取 assets/js/config.js 中的常量。
 * 该文件是给浏览器用的 UMD 脚本，而工程 package.json 里 "type": "module"，
 * 直接 require 会被当 ESM 处理而拿不到 module.exports，因此在沙箱里执行后取 window.PVM。
 */
function loadConfigConstants() {
  const file = resolve(root, 'assets/js/config.js');
  const sandbox = {};
  sandbox.window = sandbox;
  vm.createContext(sandbox);
  vm.runInContext(readFileSync(file, 'utf8'), sandbox, { filename: file });
  const PVM = sandbox.PVM;
  if (!PVM || !PVM.ENV_FIELD_MAP) {
    throw new Error('无法从 assets/js/config.js 读取 ENV_FIELD_MAP，请确认文件未被改动。');
  }
  return PVM;
}

// 映射表来自 config.js，避免两处维护
const { ENV_FIELD_MAP, BOOL_FIELDS, SENSITIVE_FIELDS, FIELD_LABELS } = loadConfigConstants();

const DEFAULT_OUT = 'assets/js/runtime-config.js';
const SHELL_MARK = 'window.PVM_RUNTIME_CONFIG = window.PVM_RUNTIME_CONFIG || {};';
const GEN_MARK = '/*! PVM runtime config · generated';
const PUBLIC_MARK = 'window.PVM_PUBLIC_BUILD = true;';

const USAGE = `用法：node scripts/make-runtime-config.mjs [选项]

  --out <path>     输出路径（相对仓库根），默认 ${DEFAULT_OUT}
  --public         公开构建：跳过敏感字段并写入 PVM_PUBLIC_BUILD 标记
  --allow-secrets  允许注入敏感字段（仅私有仓库 / 本机调试；公开部署切勿使用）
  --force          允许覆盖仓库内已提交的空壳文件（CI 与本地注入均需）
  --reset          还原为空壳（本地注入后复位用）
  --json           额外以 JSON 打印注入结果
  --quiet          只输出错误
  -h, --help       显示本帮助

支持的环境变量（在 GitHub 页面仓库的 Settings → Secrets and variables → Actions 中配置）：

  Variables（非敏感，公开部署只注入这些）：
    ${['PVM_GITHUB_OWNER', 'PVM_GITHUB_REPO', 'PVM_GITHUB_BRANCH', 'PVM_MATERIALS_DIR', 'PVM_SUPABASE_URL', 'PVM_STORAGE_BUCKET', 'PVM_ENABLE_STORAGE_BACKUP', 'PVM_SIGNATURE_ON_DOWNLOAD'].join('\n    ')}

  Secrets（敏感，默认不注入；公开仓库中注入会被任何访问者读取）：
    PVM_GITHUB_TOKEN
    PVM_SUPABASE_KEY
`;

function parseArgs(argv) {
  const opt = { out: DEFAULT_OUT, publicBuild: false, allowSecrets: false, force: false, reset: false, json: false, quiet: false, help: false };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--out' || a === '-o') opt.out = argv[++i];
    else if (a.startsWith('--out=')) opt.out = a.slice('--out='.length);
    else if (a === '--public') opt.publicBuild = true;
    else if (a === '--allow-secrets') opt.allowSecrets = true;
    else if (a === '--force' || a === '-f') opt.force = true;
    else if (a === '--reset') opt.reset = true;
    else if (a === '--json') opt.json = true;
    else if (a === '--quiet') opt.quiet = true;
    else if (a === '--help' || a === '-h') opt.help = true;
    else if (a.startsWith('-')) {
      console.error(`未知参数：${a}（用 --help 查看用法）`);
      process.exit(2);
    }
  }
  return opt;
}

/**
 * 从环境变量中收集已配置的字段：只有非空值才注入，未配置的字段保持上层默认。
 * 默认跳过敏感字段；allowSecrets 为 true 时才纳入。
 */
function collect(allowSecrets) {
  const rows = [];
  const skipped = [];
  for (const envName of Object.keys(ENV_FIELD_MAP)) {
    const field = ENV_FIELD_MAP[envName];
    const raw = process.env[envName];
    if (raw == null || String(raw).trim() === '') continue;
    const sensitive = SENSITIVE_FIELDS.includes(field);
    if (sensitive && !allowSecrets) { skipped.push(envName); continue; }
    const value = BOOL_FIELDS.includes(field) ? truthy(raw) : String(raw).trim();
    rows.push({ envName, field, value, sensitive });
  }
  return { rows, skipped };
}

function truthy(v) {
  const s = String(v).trim().toLowerCase();
  if (['1', 'true', 'yes', 'on', 'y', '[x]'].includes(s)) return true;
  return !['0', 'false', 'no', 'off', 'n', ''].includes(s);
}

function buildFile(rows, publicBuild) {
  const stamp = new Date().toISOString();
  const lines = [];
  lines.push(`${GEN_MARK} · 由 GitHub Actions Variables 生成，请勿把本文件内容提交进仓库 */`);
  lines.push('/* 生成时间：' + stamp);
  lines.push(` * 注入字段：${rows.length} 项${publicBuild ? '（公开构建：不含任何敏感凭据）' : ''}；生成脚本：scripts/make-runtime-config.mjs`);
  lines.push(' * 敏感凭据（GitHub 令牌 / Supabase 密钥）由使用者在浏览器「连接」面板本机填写，绝不写入本文件。 */');
  if (publicBuild) {
    lines.push('// 公开构建标记：页面会忽略注入层中的任何敏感字段，只认本机保存的凭据。');
    lines.push(PUBLIC_MARK);
  }
  lines.push('window.PVM_RUNTIME_CONFIG = {');
  rows.forEach(r => lines.push(`  ${JSON.stringify(r.envName)}: ${JSON.stringify(r.value)},`));
  lines.push('};');
  lines.push('');
  return lines.join('\n');
}

function shellFile() {
  return `/**
 * 运行时配置（默认空壳，请保持为空）。
 *
 * 本平台按「公开部署」设计：页面与代码可以公开托管，**凭据只保存在使用者本机浏览器**
 * （页面右上角「连接」面板，localStorage），因此本文件里不会、也不应出现任何凭据。
 *
 *   · 部署注入：GitHub Actions 部署前用页面仓库的 Variables 生成本文件内容
 *     （见 .github/workflows/deploy.yml 与 scripts/make-runtime-config.mjs），
 *     只注入非敏感项（仓库位置、材料目录、Supabase 项目 URL、桶名、备份开关）；
 *     内容只随部署产物发布、不提交回仓库。
 *   · 本地调试：node scripts/make-runtime-config.mjs --out assets/js/runtime-config.js --force
 *     用本机环境变量生成；调试完执行 node scripts/make-runtime-config.mjs --reset 复位。
 *
 * 支持的两种写法（二者等价，推荐前者）：
 *   window.PVM_RUNTIME_CONFIG = {
 *     PVM_GITHUB_OWNER: 'your-name',
 *     PVM_GITHUB_REPO: 'thesis-vault-data',
 *     PVM_GITHUB_BRANCH: 'main',
 *     PVM_SUPABASE_URL: 'https://xxxx.supabase.co',
 *     PVM_STORAGE_BUCKET: 'thesis-backups'
 *   };
 *   // 或直接写字段名，例如 { owner: 'your-name', branch: 'main' }
 *
 * 注意：不要在本文件里写 GitHub 令牌或 Supabase 密钥——公开部署下任何人
 * 都能从页面源码读到它们，请改用页面「连接」面板在本机填写。
 */
${SHELL_MARK}
`;
}

function mask(v) {
  const s = String(v);
  if (s.length <= 10) return '*'.repeat(s.length);
  return `${s.slice(0, 10)}…（共 ${s.length} 字符）`;
}

function main() {
  const opt = parseArgs(process.argv.slice(2));
  if (opt.help) { console.log(USAGE); return 0; }

  const target = resolve(root, opt.out);
  const rel = opt.out;

  if (opt.reset) {
    mkdirSync(dirname(target), { recursive: true });
    writeFileSync(target, shellFile(), 'utf8');
    if (!opt.quiet) console.log(`已还原为空壳：${rel}`);
    return 0;
  }

  const { rows, skipped } = collect(opt.allowSecrets);
  if (skipped.length && !opt.quiet) {
    console.warn(`⚠ 已跳过 ${skipped.length} 项敏感凭据（${skipped.join('、')}）：公开部署不注入凭据。`);
    console.warn('  请改用页面「连接」面板在本机填写；确需注入（仅私有仓库）请加 --allow-secrets。');
  }
  if (rows.length === 0) {
    if (!opt.quiet) {
      console.log('未检测到任何可注入的 PVM_* 环境变量（Variables），未写入文件，保持仓库内空壳。');
      console.log('提示：在页面仓库 Settings → Secrets and variables → Actions 的 Variables 中添加变量后重新运行。');
    }
    return 0;
  }

  const existing = existsSync(target) ? readFileSync(target, 'utf8') : '';
  const looksLikeShell = existing.includes(SHELL_MARK) && !existing.includes(GEN_MARK);
  if (looksLikeShell && !opt.force) {
    console.warn('⚠ 目标文件当前是仓库内的空壳 runtime-config.js，它会被提交进版本库。');
    console.warn('  为避免把连接信息写进 Git 历史，本次不写入。确需本地注入请加 --force，');
    console.warn('  注入完成后还原：node scripts/make-runtime-config.mjs --reset');
    return 0;
  }

  mkdirSync(dirname(target), { recursive: true });
  writeFileSync(target, buildFile(rows, opt.publicBuild), 'utf8');

  if (!opt.quiet) {
    const ci = process.env.GITHUB_ACTIONS === 'true';
    console.log(`已生成运行时配置：${rel}（注入 ${rows.length} 项${opt.publicBuild ? '，公开构建' : ''}）`);
    rows.forEach(r => {
      const label = FIELD_LABELS && FIELD_LABELS[r.field] ? FIELD_LABELS[r.field] : r.field;
      console.log(`  ${r.envName} → ${label}：${r.sensitive ? mask(r.value) : r.value}`);
    });
    console.log(ci
      ? '本文件仅存在于本次构建产物中，不会提交回仓库。'
      : '本文件位于仓库工作区：请勿提交；需要复位执行 node scripts/make-runtime-config.mjs --reset');
  }
  if (opt.json) {
    console.log(JSON.stringify({
      out: rel,
      count: rows.length,
      publicBuild: opt.publicBuild,
      skippedSecrets: skipped,
      fields: rows.map(r => ({ env: r.envName, field: r.field, sensitive: r.sensitive }))
    }, null, 2));
  }
  return 0;
}

process.exit(main());
