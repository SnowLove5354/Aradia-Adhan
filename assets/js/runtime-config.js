/**
 * 运行时配置（默认空壳，请保持为空）。
 *
 * 本平台按「公开部署」设计：页面与代码可以公开托管，**凭据只保存在使用者本机浏览器**
 * （页面右上角「连接」面板，localStorage），因此本文件里不会、也不应出现任何凭据。
 *
 *   · 部署注入：GitHub Actions 部署前用页面仓库的 Variables 生成本文件内容
 *     （见 .github/workflows/deploy.yml 与 scripts/make-runtime-config.mjs），
 *     只注入非敏感项（仓库位置、材料目录、Supabase 项目 URL、桶名、备份开关、是否写入下载签名）；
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
 *     PVM_STORAGE_BUCKET: 'thesis-backups',
 *     PVM_SIGNATURE_ON_DOWNLOAD: 'true'   // 下载时是否自动注入数字签名
 *   };
 *   // 或直接写字段名，例如 { owner: 'your-name', branch: 'main' }
 *
 * 注意：不要在本文件里写 GitHub 令牌或 Supabase 密钥——公开部署下任何人
 * 都能从页面源码读到它们，请改用页面「连接」面板在本机填写。
 */
window.PVM_RUNTIME_CONFIG = window.PVM_RUNTIME_CONFIG || {};
