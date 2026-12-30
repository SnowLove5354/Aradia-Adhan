/**
 * 应用主逻辑（v5 · 公开部署）：
 * - 页面与代码可以公开托管（GitHub Pages），因此**敏感凭据只保存在使用者本机浏览器**：
 *   在右上角「连接」面板填写 GitHub 令牌与 Supabase 密钥，写入 localStorage，不随页面发布；
 * - 非敏感连接信息（仓库位置、材料目录、Supabase 项目 URL、桶名、备份开关）可由部署环境变量
 *   注入为默认值，也可由使用者在同一面板覆盖；
 * - 材料管理：材料袋 9 项材料 + 其他材料（自定义条目），共用同一套版本规则；
 * - 版本控制：每次上传是一次 Git commit（当前版本 + 历史版本 + meta.json）；
 * - 交叉校验：GitHub 与 Supabase 元数据 / 文件备份三方比对。
 * 权威状态为仓库内 meta.json（随每次提交更新）；Supabase 作为元数据/文件备份的对照侧。
 */
(function () {
  'use strict';
  const {
    MATERIALS, MATERIAL_BY_SLUG, PROFILE_FIELDS, EXTRA_CATEGORIES,
    CONFIG_FIELDS, SENSITIVE_FIELDS, BOOL_FIELDS, ENV_FIELD_MAP, FIELD_LABELS,
    getConfig, isGithubConfigured, isSupaConfigured,
    detectKeyFormat, isBrowserSafeKey, configSource,
    runtimeConfigFields, isPublicBuild,
    getLocalConfig, saveLocalConfig, clearLocalConfig, hasLocalConfig, localConfigFields,
    currentPath, historyPath, metaPath, extraSlug, newExtraId, groupVersionsByName,
    FORMAT_TRACKS, TRACK_LABELS, TRACK_HINTS, formatOf, normalizeTrack, trackLabel,
    trackOfVersion, tagVersion, emptyTracks, normalizeTracks, nonEmptyTracks,
    allVersionsOf, latestOf, nextVersionOf, findVersionOf,
    bytesToBase64, readFileBytes, sha1Hex, gitBlobSha, shortSha, bytesEqual,
    formatBytes, formatDate, todayStr, escapeHtml, triggerDownload,
    UPLOAD_COOLDOWN_SECONDS, UPLOAD_COOLDOWN_KEY, cooldownState,
    GithubStore, SupaStore, SUPA_TABLES, Signature
  } = window.PVM;

  const MAX_BLOB_BYTES = 100 * 1024 * 1024; // GitHub 单 blob 上限 100MB

  /** 封面字段在数据库中的列名（camelCase ↔ snake_case 互转）。 */
  const PROFILE_DB = {
    serialNo: 'serial_no', graduateYear: 'graduate_year', college: 'college', major: 'major',
    className: 'class_name', studentId: 'student_id', studentName: 'student_name',
    gender: 'gender', thesisTitle: 'thesis_title', advisor: 'advisor', grade: 'grade'
  };

  const state = {
    cfg: getConfig(),
    gh: null,
    supa: null,
    meta: emptyMeta(),
    loading: false
  };

  function emptyMeta() {
    const materials = {};
    MATERIALS.forEach(m => {
      materials[m.slug] = {
        slug: m.slug, code: m.code, name: m.name, required: m.required,
        pages: null, tracks: emptyTracks()
      };
    });
    return { schema: 3, updatedAt: null, profile: {}, materials, extras: {} };
  }

  // ------------------------------------------------------------- 基础 DOM 工具
  const $ = (sel, root) => (root || document).querySelector(sel);
  const $$ = (sel, root) => Array.from((root || document).querySelectorAll(sel));
  function el(html) {
    const t = document.createElement('template');
    t.innerHTML = html.trim();
    return t.content.firstElementChild;
  }
  function toast(msg, type) {
    const box = $('#toast-box');
    if (!box) return;
    const node = el(`<div class="toast toast-${type || 'info'}">${escapeHtml(msg)}</div>`);
    box.appendChild(node);
    setTimeout(() => { node.classList.add('toast-hide'); setTimeout(() => node.remove(), 300); }, 3600);
  }
  function setLoading(on, text) {
    state.loading = on;
    const mask = $('#loading-mask');
    if (mask) mask.classList.toggle('hidden', !on);
    const t = $('#loading-text');
    if (t) t.textContent = text || '处理中…';
  }
  function confirmDialog(title, text, okLabel) {
    return new Promise(resolve => {
      const dlg = $('#dialog');
      dlg.className = 'dlg';
      dlg.innerHTML = `
        <div class="dlg-body">
          <h3>${escapeHtml(title)}</h3>
          <p class="dlg-sub">${text}</p>
          <div class="dlg-actions">
            <button type="button" class="btn" id="cf-no">取消</button>
            <button type="button" class="btn btn-danger" id="cf-yes">${escapeHtml(okLabel || '确定')}</button>
          </div>
        </div>`;
      dlg.showModal();
      $('#cf-no').onclick = () => { dlg.close(); resolve(false); };
      $('#cf-yes').onclick = () => { dlg.close(); resolve(true); };
    });
  }

  // ------------------------------------------------------------- 仓库 meta.json
  async function loadMetaFromGithub() {
    const head = await state.gh.getBranchHead();
    if (!head) return { meta: emptyMeta(), head: null };
    const sha = await state.gh.findBlobShaByPath(head, metaPath(state.cfg));
    if (!sha) return { meta: emptyMeta(), head };
    const bytes = await state.gh.downloadBlob(sha);
    const meta = normalizeMeta(JSON.parse(new TextDecoder().decode(bytes)));
    return { meta, head };
  }

  function normalizeMeta(raw) {
    const base = emptyMeta();
    if (!raw || typeof raw !== 'object') return base;
    base.profile = raw.profile && typeof raw.profile === 'object' ? raw.profile : {};
    base.updatedAt = raw.updatedAt || null;
    if (raw.materials && typeof raw.materials === 'object') {
      MATERIALS.forEach(m => {
        const got = raw.materials[m.slug];
        if (got && typeof got === 'object') {
          base.materials[m.slug] = Object.assign(base.materials[m.slug], {
            pages: got.pages ?? null,
            // 版本数据统一归一化成「版本轨」：旧版扁平的 versions/current/currentVersion
            // 会按各版本的文件扩展名自动拆入 Word / PDF / 其他格式轨（schema 1/2 → 3）。
            tracks: normalizeTracks(got)
          });
        }
      });
    }
    if (raw.extras && typeof raw.extras === 'object') {
      Object.values(raw.extras).forEach(x => {
        if (!x || !x.id) return;
        base.extras[x.id] = {
          id: String(x.id),
          name: x.name || '未命名材料',
          category: x.category || '',
          note: x.note || '',
          pages: x.pages ?? null,
          tracks: normalizeTracks(x),
          createdAt: x.createdAt || null
        };
      });
    }
    return base;
  }


  async function commitMetaOnly(message) {
    state.meta.updatedAt = new Date().toISOString();
    const contentBase64 = bytesToBase64(new TextEncoder().encode(JSON.stringify(state.meta, null, 2)));
    const res = await state.gh.commitFiles([{ path: metaPath(state.cfg), contentBase64 }], [], message);
    return res;
  }

  // ------------------------------------------------------------- 上传冷却（可视化倒计时）
  // 每次上传都进入 UPLOAD_COOLDOWN_SECONDS 秒冷却：冷却期内不允许再次上传，
  // 既避免手滑连点造成重复 commit，也避免短时间大量提交触发 GitHub 限流。
  // 截止时刻记在本机存储，刷新页面后继续倒数，不能靠刷新绕开。
  let cooldownTimer = null;

  function readCooldownUntil() {
    try {
      const n = Number(localStorage.getItem(UPLOAD_COOLDOWN_KEY));
      return Number.isFinite(n) ? n : 0;
    } catch (e) { return 0; }
  }

  function writeCooldownUntil(ms) {
    try {
      if (ms > 0) localStorage.setItem(UPLOAD_COOLDOWN_KEY, String(ms));
      else localStorage.removeItem(UPLOAD_COOLDOWN_KEY);
    } catch (e) { /* 存储不可用时冷却仅在本会话生效 */ }
  }

  /** 当前冷却状态（含剩余秒数与环形进度比例）。 */
  function currentCooldown() {
    return cooldownState(readCooldownUntil(), Date.now(), UPLOAD_COOLDOWN_SECONDS * 1000);
  }

  /** 上传开始时调用：记录截止时刻并立即开始可视化倒数。 */
  function startUploadCooldown() {
    const until = Date.now() + UPLOAD_COOLDOWN_SECONDS * 1000;
    writeCooldownUntil(until);
    tickCooldown();
    return until;
  }

  /** 渲染冷却浮层（环形进度 + 剩余秒数），并同步上传窗口内的提示行。 */
  function renderCooldownBar() {
    const st = currentCooldown();
    const box = $('#cooldown-bar');
    if (box) {
      if (!st.active) {
        box.classList.add('hidden');
        box.innerHTML = '';
      } else {
        const r = 18;
        const c = 2 * Math.PI * r;
        const off = c * (1 - st.progress);
        box.classList.remove('hidden');
        box.innerHTML = `<svg class="cd-ring" viewBox="0 0 44 44" aria-hidden="true">`
          + `<circle class="cd-track" cx="22" cy="22" r="${r}"></circle>`
          + `<circle class="cd-prog" cx="22" cy="22" r="${r}" style="stroke-dasharray:${c.toFixed(1)};stroke-dashoffset:${off.toFixed(1)}"></circle>`
          + `</svg>`
          + `<div class="cd-text"><b>上传冷却 ${st.remainingSec}s</b>`
          + `<span>冷却期内不能再次上传，避免重复提交与 GitHub 限流</span></div>`;
      }
    }
    const hint = $('#up-cooldown');
    if (hint) {
      hint.textContent = st.active
        ? `冷却中：${st.remainingSec} 秒后可再次上传。`
        : '冷却已结束，可以继续上传。';
    }
  }

  /** 驱动倒数：有冷却则每 250ms 刷新一次，结束后自动停表。 */
  function tickCooldown() {
    renderCooldownBar();
    if (currentCooldown().active) {
      if (!cooldownTimer) cooldownTimer = setInterval(tickCooldown, 250);
    } else if (cooldownTimer) {
      clearInterval(cooldownTimer);
      cooldownTimer = null;
    }
  }

  // ------------------------------------------------------------- 初始化 / 刷新
  async function initStores() {
    state.cfg = getConfig();
    state.gh = isGithubConfigured(state.cfg) ? new GithubStore(state.cfg) : null;
    state.supa = isSupaConfigured(state.cfg) ? new SupaStore(state.cfg) : null;
  }

  async function refresh() {
    updateConnectionBadges();
    if (!state.gh) {
      state.meta = emptyMeta();
      renderAll();
      return;
    }
    setLoading(true, '正在从 GitHub 仓库读取材料状态…');
    try {
      const { meta } = await loadMetaFromGithub();
      state.meta = meta;
      renderAll();
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }

  function updateConnectionBadges() {
    const gh = $('#badge-gh');
    if (gh) {
      gh.className = 'badge ' + (state.gh ? 'badge-ok' : 'badge-off');
      gh.textContent = state.gh ? `GitHub：${state.cfg.owner}/${state.cfg.repo}` : 'GitHub：未连接';
    }
    const sp = $('#badge-sp');
    if (sp) {
      sp.className = 'badge ' + (state.supa ? 'badge-ok' : 'badge-off');
      if (state.supa) {
        const info = state.supa.keyInfo();
        sp.textContent = `Supabase：${info.label}`;
      } else {
        sp.textContent = 'Supabase：未配置';
      }
    }
    const cred = $('#badge-cred');
    if (cred) {
      const n = localConfigFields().length;
      cred.className = 'badge ' + (state.cfg.githubToken ? 'badge-ok' : 'badge-off');
      cred.textContent = state.cfg.githubToken
        ? `凭据：本机已保存（${n} 项）`
        : (n ? `凭据：本机已保存 ${n} 项（缺令牌）` : '凭据：未保存');
    }
  }

  // ------------------------------------------------------------- 连接面板（凭据只存本机）
  function connectStatusText(injected) {
    const bits = [isPublicBuild() ? '公开构建' : '本机构建'];
    bits.push(injected.length ? `部署变量 ${injected.length} 项` : '无部署变量');
    bits.push(hasLocalConfig() ? `本机已保存 ${localConfigFields().length} 项` : '本机未保存');
    return `当前来源：${bits.join(' · ')}。保存后立即生效；凭据只写入本机 localStorage，不会随页面发布。`;
  }

  /** 读取「连接」面板当前表单值：留空字段回退到已保存 / 生效配置（检测不写入本机）。 */
  function readConnectForm() {
    const cur = state.cfg || getConfig();
    const val = sel => { const n = $(sel); return n ? String(n.value).trim() : ''; };
    return Object.assign({}, cur, {
      owner: val('#cn-owner') || cur.owner,
      repo: val('#cn-repo') || cur.repo,
      branch: val('#cn-branch') || cur.branch,
      supabaseUrl: val('#cn-supa-url') || cur.supabaseUrl,
      githubToken: val('#cn-token') || cur.githubToken || '',
      supabaseKey: val('#cn-supa-key') || cur.supabaseKey || ''
    });
  }

  /** 逐行渲染检测结果（项 / 结论）。 */
  function showProbe(rows) {
    const box = $('#cn-probe');
    if (!box) return;
    box.classList.remove('hidden');
    box.innerHTML = rows.map(r => `
      <div class="probe-item probe-${r.ok ? 'ok' : 'err'}">
        <span class="probe-dot"></span>
        <span class="probe-label">${escapeHtml(r.label)}</span>
        <span class="probe-detail">${escapeHtml(r.detail || '')}</span>
      </div>`).join('');
  }

  /** 检测期间给出「检测中」行并锁住两个检测按钮，避免重复点击。 */
  function probeBusy(on, text) {
    ['#cn-test-gh', '#cn-test-sp'].forEach(sel => { const b = $(sel); if (b) b.disabled = on; });
    const box = $('#cn-probe');
    if (box && on) {
      box.classList.remove('hidden');
      box.innerHTML = `<div class="probe-item probe-run"><span class="probe-dot"></span>`
        + `<span class="probe-label">检测中</span><span class="probe-detail">${escapeHtml(text || '正在检测…')}</span></div>`;
    }
  }

  /** 检测 GitHub 连接：验令牌（GET /user）→ 验仓库可访问（GET /repos/…）→ 探分支是否已建立。 */
  async function probeGithubConnection() {
    const cfg = readConnectForm();
    if (!cfg.githubToken) {
      showProbe([{ ok: false, label: '令牌', detail: '尚未填写访问令牌：请在上方填入 GitHub 令牌（只保存在本机浏览器）。' }]);
      return false;
    }
    if (!cfg.owner || !cfg.repo) {
      showProbe([{ ok: false, label: '仓库', detail: '请先填写数据仓库所有者与仓库名。' }]);
      return false;
    }
    probeBusy(true, '正在校验 GitHub 令牌与仓库…');
    const rows = [];
    try {
      const store = new GithubStore(cfg);
      const u = await store.verify();
      rows.push({ ok: true, label: '令牌', detail: `有效，账号 ${u.login}` });
      try {
        const r = await store.getRepo();
        rows.push({ ok: true, label: '仓库', detail: `${r.fullName}（${r.isPrivate ? '私有' : '公开'}，默认分支 ${r.defaultBranch || '未知'}${r.canPush ? '，有写权限' : '，无写权限'}）` });
        try {
          const head = await store.getBranchHead();
          rows.push(head
            ? { ok: true, label: '分支', detail: `分支 ${cfg.branch} 可用（最新提交 ${String(head).slice(0, 7)}）` }
            : { ok: true, label: '分支', detail: `分支 ${cfg.branch} 尚未创建（仓库可能还是空的，首次上传材料时平台会自动初始化）` });
        } catch (e) {
          rows.push({ ok: false, label: '分支', detail: e.message + (e.hint ? `（${e.hint}）` : '') });
        }
      } catch (e) {
        rows.push({ ok: false, label: '仓库', detail: e.message + (e.hint ? `（${e.hint}）` : '') });
      }
    } catch (e) {
      rows.push({ ok: false, label: '令牌', detail: e.message + (e.hint ? `（${e.hint}）` : '') });
    } finally {
      probeBusy(false);
    }
    showProbe(rows);
    const okAll = rows.every(r => r.ok);
    toast(okAll ? 'GitHub 连接检测通过' : 'GitHub 连接检测未通过，按提示处理后重试', okAll ? 'ok' : 'error');
    return okAll;
  }

  /** 检测 Supabase 连接：验密钥类型 → 读数据表 → 探存储桶。 */
  async function probeSupaConnection() {
    const cfg = readConnectForm();
    const info = detectKeyFormat(cfg.supabaseKey);
    if (!cfg.supabaseUrl || !cfg.supabaseKey) {
      showProbe([{ ok: false, label: 'Supabase', detail: '尚未填写：Supabase 为选填项，需要云端元数据与文件备份时，填入项目 URL 与 Publishable key（或旧版 anon key）。' }]);
      return false;
    }
    if (!isBrowserSafeKey(cfg.supabaseKey)) {
      showProbe([{ ok: false, label: '密钥', detail: `不可用于浏览器端：${info.label}。${info.tip}` }]);
      toast('该密钥不可用于浏览器端，未发起检测', 'error');
      return false;
    }
    probeBusy(true, '正在校验 Supabase 项目、数据表与存储桶…');
    let rows;
    try {
      const r = await new SupaStore(cfg).test();
      rows = [
        { ok: true, label: '密钥', detail: `${info.label}（以 ${info.role || 'anon'} 角色访问）` },
        { ok: true, label: '数据表', detail: '读取成功（pvm_materials）' },
        { ok: r.bucket === 'ok', label: '存储桶', detail: r.bucket === 'ok' ? `正常（${cfg.storageBucket}）` : String(r.bucket) }
      ];
    } catch (e) {
      rows = [{ ok: false, label: '连接', detail: e.message }];
    } finally {
      probeBusy(false);
    }
    showProbe(rows);
    const okAll = rows.every(r => r.ok);
    toast(okAll ? 'Supabase 连接检测通过' : 'Supabase 连接检测未通过，按提示处理后重试', okAll ? 'ok' : 'error');
    return okAll;
  }

  /** 主动校验 GitHub 令牌（GET /user）：让「连接」面板保存后立刻给出成败反馈。 */
  async function verifyGithubToken() {
    if (!state.gh) return false;
    try {
      const u = await state.gh.verify();
      toast(`GitHub 已连接：${u.login}`, 'ok');
      return true;
    } catch (e) {
      toast(e.message, 'error');
      return false;
    }
  }

  function openConnectDialog() {
    const cfg = state.cfg;
    const local = getLocalConfig();
    const injected = runtimeConfigFields();
    const dlg = $('#dialog');
    dlg.className = 'dlg';
    dlg.innerHTML = `
      <form method="dialog" class="dlg-body" id="connect-form">
        <h3>连接数据仓库</h3>
        <p class="dlg-sub">本站按公开部署设计：<b>令牌与密钥只保存在你本机浏览器</b>，既不随页面发布，也不会提交进任何仓库。</p>
        <label class="field"><span>GitHub 访问令牌 —— 需该数据仓库的 Contents 读写权限</span>
          <input type="password" id="cn-token" autocomplete="off" spellcheck="false"
            placeholder="${local.githubToken ? '已保存，留空则保持不变' : 'github_pat_…'}"></label>
        <div class="field-row">
          <label class="field"><span>数据仓库所有者</span>
            <input type="text" id="cn-owner" value="${escapeHtml(cfg.owner)}" placeholder="GitHub 用户名"></label>
          <label class="field"><span>数据仓库名</span>
            <input type="text" id="cn-repo" value="${escapeHtml(cfg.repo)}" placeholder="thesis-vault-data"></label>
        </div>
        <div class="field-row">
          <label class="field"><span>分支</span>
            <input type="text" id="cn-branch" value="${escapeHtml(cfg.branch)}" placeholder="main"></label>
          <label class="field"><span>Supabase 项目 URL（选填）</span>
            <input type="text" id="cn-supa-url" value="${escapeHtml(cfg.supabaseUrl)}" placeholder="https://xxxx.supabase.co"></label>
        </div>
        <label class="field"><span>Supabase Publishable key（选填，用于云端校验与文件备份）</span>
          <input type="password" id="cn-supa-key" autocomplete="off" spellcheck="false"
            placeholder="${local.supabaseKey ? '已保存，留空则保持不变' : 'sb_publishable_… 或旧版 eyJ…'}"></label>
        <div class="sign-key-box">
          <div class="sign-key-row">
            <span>数字签名密钥（本机生成，仅保存在此浏览器）</span>
            <code id="cn-sign-id" title="签名密钥标识，用于区分不同签名来源">${Signature.signingKeyId() || '—'}</code>
            <button type="button" class="btn btn-mini" id="cn-sign-regen">重新生成密钥</button>
          </div>
        </div>
        <p class="dlg-hint" id="cn-status">${connectStatusText(injected)}</p>
        <div class="probe-actions">
          <button type="button" class="btn btn-mini" id="cn-test-gh">检测 GitHub 连接</button>
          <button type="button" class="btn btn-mini" id="cn-test-sp">检测 Supabase 连接</button>
          <span class="probe-tip">检测按上方当前填写值尝试，不写入本机；通过后再点「保存并连接」生效。</span>
        </div>
        <div class="probe-result hidden" id="cn-probe"></div>
        <div class="dlg-actions">
          <button type="button" class="btn btn-danger-ghost" id="cn-clear">清除本机凭据</button>
          <button type="button" class="btn" id="cn-cancel">取消</button>
          <button type="submit" class="btn btn-primary">保存并连接</button>
        </div>
      </form>`;
    dlg.showModal();
    $('#cn-test-gh').onclick = () => { probeGithubConnection(); };
    $('#cn-test-sp').onclick = () => { probeSupaConnection(); };
    $('#cn-cancel').onclick = () => dlg.close();
    $('#cn-sign-regen').onclick = () => {
      const k = Signature.regenerateSigningKey();
      const cell = $('#cn-sign-id');
      if (cell) cell.textContent = k.keyId;
      toast(`已重新生成签名密钥：${k.keyId}（此前签名的文件需用旧密钥复核）`, 'ok');
    };
    $('#cn-clear').onclick = async () => {
      dlg.close();
      const ok = await confirmDialog('清除本机凭据', '将删除本浏览器保存的全部连接信息（令牌、密钥与仓库位置），不会影响仓库中的数据。确定继续？', '清除');
      if (!ok) { openConnectDialog(); return; }
      clearLocalConfig();
      toast('本机凭据已清除', 'ok');
      await initStores();
      renderAll();
      refresh();
    };
    $('#connect-form').onsubmit = async e => {
      e.preventDefault();
      const patch = {
        owner: $('#cn-owner').value.trim(),
        repo: $('#cn-repo').value.trim(),
        branch: $('#cn-branch').value.trim(),
        supabaseUrl: $('#cn-supa-url').value.trim()
      };
      const token = $('#cn-token').value.trim();
      const key = $('#cn-supa-key').value.trim();
      if (token) patch.githubToken = token;
      if (key) patch.supabaseKey = key;
      if (!patch.owner || !patch.repo) { toast('请填写数据仓库所有者与仓库名', 'error'); return; }
      if (key && !isBrowserSafeKey(key)) {
        const info = detectKeyFormat(key);
        toast(`Supabase 密钥不可用：${info.label}。${info.tip}`, 'error');
        return;
      }
      saveLocalConfig(patch);
      dlg.close();
      toast('连接信息已保存到本机', 'ok');
      await initStores();
      renderAll();
      // 保存后立即校验令牌：让「GitHub 接口错误」在填写当场就暴露，而不是等读数据时才报。
      const okGh = await verifyGithubToken();
      if (okGh) refresh();
    };
  }

  // ------------------------------------------------------------- 条目抽象（材料 / 其他材料）
  function materialEntry(slug) {
    const m = MATERIALS.find(x => x.slug === slug);
    if (!m) return null;
    return { kind: 'material', key: slug, code: m.code, name: m.name, slug, required: m.required, rec: state.meta.materials[slug] };
  }
  function extraEntry(id) {
    const x = state.meta.extras[id];
    if (!x) return null;
    return { kind: 'extra', key: id, code: '其他', name: x.name, slug: extraSlug(id), required: false, rec: x };
  }
  function entryOf(kind, key) {
    return kind === 'extra' ? extraEntry(key) : materialEntry(key);
  }
  function allEntries() {
    const out = MATERIALS.map(m => materialEntry(m.slug));
    Object.keys(state.meta.extras).forEach(id => out.push(extraEntry(id)));
    return out.filter(Boolean);
  }

  /**
   * 卡片正文：按版本轨逐行展示条目内每个格式的当前文件。
   * Word 与 PDF 各有独立的版本号、独立的当前文件与独立历史，因此不再只显示“一个最新版本”。
   * @param {object} rec 条目记录（含 tracks）
   */
  function trackRowsHtml(rec) {
    const tracks = nonEmptyTracks(rec);
    if (!tracks.length) return '';
    return '<div class="track-list">' + tracks.map(t => {
      const cur = t.current || t.versions[t.versions.length - 1] || null;
      const name = cur ? cur.fileName : '（无文件记录）';
      const commitUrl = cur && cur.commitSha
        ? ` · <a href="https://github.com/${state.cfg.owner}/${state.cfg.repo}/commit/${cur.commitSha}" target="_blank" rel="noopener">commit ${shortSha(cur.commitSha)}</a>`
        : '';
      return `<div class="track-row">
        <span class="track-badge track-${t.track}">${escapeHtml(t.label)}</span>
        <div class="track-main">
          <div class="mat-file" title="${escapeHtml(name)}">📄 ${escapeHtml(name)}</div>
          <div class="track-sub"><b>v${t.currentVersion}</b> · ${cur ? formatBytes(cur.size) : '—'} · ${cur ? formatDate(cur.uploadedAt) : '—'}${cur && cur.sha1 ? ` · <code title="${escapeHtml(cur.sha1)}">${shortSha(cur.sha1)}</code>` : ''}${commitUrl}</div>
        </div>
        <span class="track-acts">
          <button type="button" class="btn btn-mini" data-act="download" data-track="${t.track}" ${cur ? '' : 'disabled'}>下载</button>
          <button type="button" class="btn btn-mini" data-act="upload" data-track="${t.track}">＋新版本</button>
        </span>
      </div>`;
    }).join('') + '</div>';
  }

  // ------------------------------------------------------------- 上传新版本
  function openUploadDialog(kind, key, presetTrack) {
    if (!state.gh) { toast('尚未连接数据仓库：请点右上角「连接」填写 GitHub 令牌（只保存在本机）', 'error'); return; }
    const cd = currentCooldown();
    if (cd.active) {
      toast(`上传冷却中：还有 ${cd.remainingSec} 秒才能再次上传`, 'info');
      tickCooldown();
      return;
    }
    const entry = entryOf(kind, key);
    if (!entry) return;
    const rec = entry.rec;
    const preset = normalizeTrack(presetTrack);
    const dlg = $('#dialog');
    dlg.className = 'dlg';
    dlg.innerHTML = `
      <form method="dialog" class="dlg-body" id="upload-form">
        <h3>上传新版本 · ${escapeHtml(entry.name)}</h3>
        <p class="dlg-sub">${kind === 'extra' ? '其他材料' : entry.code} · 文件按扩展名自动归入<b>版本轨</b>：Word 与 PDF 各自独立编号、独立历史。</p>
        <label class="field">
          <span>选择文件（Word / PDF / 图片 / 压缩包均可，单文件 ≤ 100MB）</span>
          <input type="file" id="up-file" required>
        </label>
        <p class="dlg-hint" id="up-track"></p>
        <label class="field">
          <span>页数（对应材料袋“页数”列，可留空）</span>
          <input type="number" id="up-pages" min="0" step="1" placeholder="例如 12" value="${rec.pages ?? ''}">
        </label>
        <label class="field">
          <span>版本备注（修改说明，可留空）</span>
          <textarea id="up-note" rows="2" placeholder="例如：按指导教师意见补充了文献综述"></textarea>
        </label>
        <p class="dlg-hint" id="up-status">文件将同时提交到 GitHub（当前版本 + 历史版本 + 元数据，一次 commit）。</p>
        <p class="dlg-hint dlg-cooldown" id="up-cooldown"></p>
        <div class="dlg-actions">
          <button type="button" class="btn" id="up-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="up-ok">提交新版本</button>
        </div>
      </form>`;
    dlg.showModal();
    /** 依当前所选文件实时提示：归入哪条版本轨、该轨下一个版本号是多少。 */
    const updateTrack = () => {
      const box = $('#up-track');
      if (!box) return;
      const input = $('#up-file');
      const file = input && input.files && input.files[0];
      if (!file) {
        box.innerHTML = preset
          ? `将从 <span class="track-badge track-${preset}">${trackLabel(preset)}</span> 版本轨继续（该轨当前 v${(rec.tracks[preset] && rec.tracks[preset].currentVersion) || 0}）；` +
            `归轨规则：<b>Word</b>（.doc/.docx）与 <b>PDF</b>（.pdf）各自独立版本，其余格式归入「其他格式」轨。`
          : `归轨规则：<b>Word</b>（.doc/.docx）与 <b>PDF</b>（.pdf）各自独立版本，其余格式归入「其他格式」轨。`;
        return;
      }
      const track = formatOf(file.name);
      const tr = rec.tracks[track] || { currentVersion: 0 };
      box.innerHTML = `将提交到 <span class="track-badge track-${track}">${trackLabel(track)}</span> 版本轨：`
        + (tr.currentVersion ? `当前 v${tr.currentVersion} → <b>v${tr.currentVersion + 1}</b>` : '首版 <b>v1</b>')
        + '（该轨独立编号，不影响其他格式的版本）';
    };
    updateTrack();
    const fi = $('#up-file');
    if (fi) fi.onchange = updateTrack;
    $('#up-cancel').onclick = () => dlg.close();
    $('#upload-form').onsubmit = e => { e.preventDefault(); doUpload(kind, key); };
  }

  async function doUpload(kind, key) {
    const fileInput = $('#up-file');
    const file = fileInput.files && fileInput.files[0];
    if (!file) { toast('请先选择文件', 'error'); return; }
    if (file.size > MAX_BLOB_BYTES) { toast('文件超过 GitHub 单文件 100MB 上限，请拆分或压缩后上传', 'error'); return; }

    const entry = entryOf(kind, key);
    const rec = entry.rec;
    // 版本号按「版本轨」独立计数：Word 与 PDF 各有自己的序列，互不影响。
    const track = formatOf(file.name);
    const tr = rec.tracks[track] || (rec.tracks[track] = { track, currentVersion: 0, current: null, versions: [] });
    const versionNo = (tr.currentVersion || 0) + 1;
    const pagesVal = $('#up-pages').value.trim();
    const note = $('#up-note').value.trim();
    const btn = $('#up-ok');
    btn.disabled = true;
    // 上传一开始就进入 30 秒冷却（可视化倒数），冷却期内不允许再发起上传。
    startUploadCooldown();
    // 窗口可能在流程中已被自动关闭，窗口内的写入一律先做存在性检查，避免二次操作抛错。
    const setStatus = t => { const s = $('#up-status'); if (s) s.textContent = t; };
    const closeDialog = () => { const d = $('#dialog'); if (d && d.open) d.close(); };

    try {
      setStatus('①/③ 正在读取文件并计算 SHA-1 校验值…');
      const bytes = await readFileBytes(file);
      const [sha1, gsha] = await Promise.all([sha1Hex(bytes), gitBlobSha(bytes)]);
      const sha7 = shortSha(sha1);
      const slug = entry.slug;
      const cPath = currentPath(state.cfg, slug, file.name);
      const hPath = historyPath(state.cfg, slug, versionNo, sha7, file.name);

      const record = {
        track,
        versionNo,
        fileName: file.name,
        size: file.size,
        sha1,
        gitBlobSha: gsha,
        currentPath: cPath,
        historyPath: hPath,
        storagePath: state.supa ? state.supa.storagePath(slug, versionNo, sha7, file.name, track) : null,
        commitSha: null,
        uploadedAt: new Date().toISOString(),
        note
      };

      rec.pages = pagesVal ? Number(pagesVal) : rec.pages;
      rec.currentTrack = track;
      tr.currentVersion = versionNo;
      tr.current = record;
      tr.versions.push(record);
      state.meta.updatedAt = record.uploadedAt;
      const metaBase64 = bytesToBase64(new TextEncoder().encode(JSON.stringify(state.meta, null, 2)));
      const fileBase64 = bytesToBase64(bytes);

      setStatus('②/③ 正在提交到 GitHub（blobs → tree → commit）…');
      const prefix = kind === 'extra' ? `[其他 ${entry.name}]` : `[${entry.code} ${entry.name}]`;
      const res = await state.gh.commitFiles(
        [
          { path: cPath, contentBase64: fileBase64 },
          { path: hPath, contentBase64: fileBase64 },
          { path: metaPath(state.cfg), contentBase64: metaBase64 }
        ],
        [],
        `${prefix} 上传 ${trackLabel(track)} v${versionNo}：${file.name}${note ? `（${note}）` : ''}`
      );
      record.commitSha = res.commitSha;
      record.commitUrl = `https://github.com/${state.cfg.owner}/${state.cfg.repo}/commit/${res.commitSha}`;

      // 文件本体已提交到 GitHub —— 在此立即自动关闭提交窗口；
      // 后续 Supabase 元数据与云端备份只作辅助同步，不再让窗口一直挂着等待。
      setStatus('③/③ 已提交，正在关闭…');
      closeDialog();
      toast(`${entry.name} · ${trackLabel(track)} v${versionNo} 已提交（commit ${shortSha(res.commitSha)}）`, 'ok');
      renderAll();

      if (state.supa) {
        try {
          const common = {
            current_track: track, current_version: versionNo, pages: rec.pages,
            current_sha1: sha1, current_git_blob_sha: gsha,
            current_file_name: file.name, current_size: file.size,
            current_github_path: cPath,
            current_storage_path: record.storagePath,
            current_commit_sha: res.commitSha,
            current_uploaded_at: record.uploadedAt
          };
          if (kind === 'extra') {
            await state.supa.upsertExtra(Object.assign({ id: key, name: entry.name, category: rec.category || '', note: rec.note || '', created_at: rec.createdAt }, common));
          } else {
            await state.supa.upsertMaterial(Object.assign({ slug, code: entry.code, name: entry.name, required: entry.required }, common));
          }
          await state.supa.addVersion({
            kind: kind === 'extra' ? 'extra' : 'material',
            slug, track, version_no: versionNo, file_name: file.name, size: file.size,
            sha1, git_blob_sha: gsha,
            github_current_path: cPath, github_history_path: hPath,
            storage_path: record.storagePath,
            commit_sha: res.commitSha, uploaded_at: record.uploadedAt, note
          });
          if (state.cfg.enableStorageBackup) {
            await state.supa.storageUpload(record.storagePath, bytes, file.type || 'application/octet-stream');
          }
          toast(state.cfg.enableStorageBackup ? 'Supabase 元数据与云端备份已同步' : 'Supabase 元数据已同步（当前未开启云端文件备份）', 'ok');
        } catch (se) {
          toast(`GitHub 版本已提交，但 Supabase 同步失败：${se.message} 可稍后在“版本与校验”页补同步。`, 'error');
        }
      }
    } catch (e) {
      btn.disabled = false;
      setStatus(`提交失败：${e.message}`);
      toast(e.message, 'error');
      try { if (state.gh) { const { meta } = await loadMetaFromGithub(); state.meta = meta; renderAll(); } } catch (_) { /* ignore */ }
    }
  }

  // ------------------------------------------------------------- 下载
  /**
   * 下载某个版本；版本轨内的版本号互相独立，故必须带 track 定位。
   * @param {string} kind 'material' | 'extra'
   * @param {string} key  材料 slug 或自定义材料 id
   * @param {string} track 'word' | 'pdf' | 'other'
   * @param {number} [versionNo] 缺省时取该轨当前版本
   */
  async function downloadVersion(kind, key, track, versionNo) {
    const entry = entryOf(kind, key);
    if (!entry) { toast('找不到该条目', 'error'); return; }
    const tk = normalizeTrack(track) || 'other'; // 传入非法轨名时兜底到「其他格式」
    const tr = entry.rec.tracks[tk];
    if (!tr) { toast('找不到该版本轨', 'error'); return; }
    const no = Number(versionNo) || tr.currentVersion;
    const rec = tr.versions.find(v => v.versionNo === no) || tr.current;
    if (!rec) { toast('找不到该版本记录', 'error'); return; }
    setLoading(true, `正在下载 ${rec.fileName}（${trackLabel(tk)} v${no}）…`);
    try {
      const candidates = no === tr.currentVersion
        ? [rec.currentPath, rec.historyPath]
        : [rec.historyPath, rec.currentPath];
      let bytes = null;
      try {
        if (!state.gh) throw new Error('no-github');
        const head = await state.gh.getBranchHead();
        const tree = await state.gh.getTree(head);
        let blobSha = null;
        for (const p of candidates) {
          const hit = tree.find(t => t.path === p && t.type === 'blob');
          if (hit) { blobSha = hit.sha; break; }
        }
        if (!blobSha) throw new Error('仓库中未找到该版本文件');
        bytes = await state.gh.downloadBlob(blobSha);
      } catch (ge) {
        if (state.supa && state.cfg.enableStorageBackup && rec.storagePath) {
          toast('GitHub 读取失败，改用 Supabase 备份下载', 'info');
          bytes = await state.supa.storageDownload(rec.storagePath);
        } else throw ge;
      }
      // —— 下载即注入数字签名：签名覆盖「原始文件 SHA-256 + 材料 / 版本轨 / 版本 / 时间」——
      let sigResult = null;
      if (state.cfg.signatureOnDownload !== false) {
        try {
          sigResult = await Signature.signAndInject(bytes, {
            kind, material: entry.name, code: entry.code || '其他',
            track: tk, trackLabel: trackLabel(tk), versionNo: no,
            fileName: rec.fileName, size: bytes.byteLength
          });
        } catch (e) {
          toast(`数字签名生成失败，已下载原文件：${e.message}`, 'error');
        }
      }
      if (sigResult) {
        triggerDownload(sigResult.bytes, rec.fileName);
        // 确实无法写入元数据的格式（老式 .doc、.rar 等）附带同名签名文件一起下载
        if (sigResult.sidecar) {
          triggerDownload(new TextEncoder().encode(sigResult.sidecar.text), sigResult.sidecar.name);
        }
        Signature.rememberSignature(Signature.sigRecordKey(kind, key, tk, no), sigResult.record);
        toast(`已下载 ${rec.fileName}，已写入数字签名 · ${sigResult.modeLabel}：${Signature.shortSignature(sigResult.record.signature)}…`, 'ok');
        // 让时间线与历史弹窗里的「签名」列立刻反映这次签名，不必手动刷新
        try { renderAll(); } catch (e) { /* 仅界面标记，失败不影响已完成的下载 */ }
        if (state.supa) {
          // 签名留痕只作辅助记录，失败不影响本次下载
          state.supa.addSignature({
            kind: kind === 'extra' ? 'extra' : 'material', slug: entry.slug, track: tk,
            version_no: no, file_name: rec.fileName, content_sha256: sigResult.record.contentSha256,
            algo: sigResult.record.algo, key_id: sigResult.record.keyId, signer: '本机浏览器',
            signature: sigResult.record.signature, inject_mode: sigResult.mode,
            signed_at: sigResult.record.signedAt
          }).catch(() => {});
        }
      } else {
        triggerDownload(bytes, rec.fileName);
        toast(`已下载 ${rec.fileName}`, 'ok');
      }
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }

  // ------------------------------------------------------------- 同名文件历史版本
  /**
   * 查看某条目（材料 / 其他材料）按「同名文件」分组的历史版本，并可下载任意旧版本。
   * 历史文件永久保存在仓库 history 目录（只增不改），因此同名的每一次上传都能取回。
   * @param {string} kind 'material' | 'extra'
   * @param {string} key  材料 slug 或自定义材料 id
   * @param {string} [focusFileName] 从版本时间线进入时高亮该文件名对应的分组
   */
  function openHistoryDialog(kind, key, focusFileName) {
    const entry = entryOf(kind, key);
    if (!entry) { toast('找不到该条目', 'error'); return; }
    const versions = allVersionsOf(entry.rec);
    if (!versions.length) { toast(`“${entry.name}”还没有任何版本，先上传首版`, 'error'); return; }

    const codeLabel = kind === 'extra' ? '其他材料' : `${entry.code} ${entry.name}`;

    // 按「版本轨」分区，区内再按同名文件分组：Word 与 PDF 的 v1 / v2 各自成列，不会混在一起。
    const trackHtml = nonEmptyTracks(entry.rec).map(t => {
      const groups = groupVersionsByName(t.versions);
      const rows = groups.map(g => {
        const focus = focusFileName && g.fileName === focusFileName;
        const inner = g.versions.map(v => {
          const isCurrent = v.versionNo === t.currentVersion;
          return `<div class="hist-row">
            <span class="ver-pill">v${v.versionNo}</span>
            <span class="hist-badge${isCurrent ? '' : ' hist-badge-old'}">${isCurrent ? '当前版本' : '历史版本'}</span>
            <span class="hist-time">${formatDate(v.uploadedAt)}</span>
            <span class="hist-size">${formatBytes(v.size)}</span>
            <code class="hist-sha" title="${escapeHtml(v.sha1 || '')}">${shortSha(v.sha1 || '')}</code>
            ${v.commitSha ? `<a class="hist-commit" href="https://github.com/${state.cfg.owner}/${state.cfg.repo}/commit/${v.commitSha}" target="_blank" rel="noopener" title="查看该次提交">commit ${shortSha(v.commitSha)}</a>` : ''}
            ${v.note ? `<span class="hist-note" title="${escapeHtml(v.note)}">${escapeHtml(v.note)}</span>` : ''}
            <span class="hist-sig">${sigBadge(kind, key, t.track, v.versionNo)}</span>
            <button type="button" class="btn btn-mini hist-dl" data-track="${t.track}" data-v="${v.versionNo}">${isCurrent ? '下载' : '下载旧版'}</button>
          </div>`;
        }).join('');
        return `<section class="hist-group${focus ? ' hist-focus' : ''}">
          <div class="hist-group-head">
            <span class="hist-file" title="${escapeHtml(g.fileName)}">📄 ${escapeHtml(g.fileName)}</span>
            <span class="hist-count">共 ${g.count} 个版本</span>
          </div>
          ${inner}
        </section>`;
      }).join('');
      return `<section class="hist-track">
        <div class="hist-track-head">
          <span class="track-badge track-${t.track}">${escapeHtml(t.label)}</span>
          <span class="hist-track-info">当前 v${t.currentVersion} · 共 ${t.versions.length} 个版本（与其它格式轨独立编号）</span>
        </div>
        ${rows}
      </section>`;
    }).join('');

    const dlg = $('#dialog');
    dlg.className = 'dlg dlg-wide';
    dlg.innerHTML = `
      <div class="dlg-body">
        <h3>历史版本 · ${escapeHtml(entry.name)}</h3>
        <p class="dlg-sub">${escapeHtml(codeLabel)} · 共 ${versions.length} 个版本 · 共 ${nonEmptyTracks(entry.rec).length} 条版本轨；<b>Word 与 PDF 各自独立编号、独立历史</b>，可逐个下载旧版本。</p>
        <div class="hist-body">${trackHtml}</div>
        <div class="dlg-actions"><button type="button" class="btn" id="hist-close">关闭</button></div>
      </div>`;
    dlg.showModal();
    $('#hist-close').onclick = () => dlg.close();
    $$('button[data-v]', dlg).forEach(b => {
      b.onclick = () => downloadVersion(kind, key, b.dataset.track, Number(b.dataset.v));
    });
  }

  // ------------------------------------------------------------- 页数 / 封面信息
  async function savePages(kind, key) {
    const entry = entryOf(kind, key);
    if (!entry) return;
    const val = $(`#pages-${kind}-${key.replace(/[^\w-]/g, '')}`).value.trim();
    entry.rec.pages = val ? Number(val) : null;
    setLoading(true, '正在保存页数…');
    try {
      await commitMetaOnly(`[资料] 更新《${entry.name}》页数`);
      toast('页数已保存', 'ok');
      renderAll();
    } catch (e) { toast(e.message, 'error'); } finally { setLoading(false); }
  }

  function profileToDb(p) {
    const o = {};
    Object.keys(PROFILE_DB).forEach(k => { o[PROFILE_DB[k]] = p[k] === '' || p[k] === undefined ? null : p[k]; });
    return o;
  }
  function profileFromDb(row) {
    const o = {};
    if (!row) return o;
    Object.keys(PROFILE_DB).forEach(k => { o[k] = row[PROFILE_DB[k]] == null ? '' : String(row[PROFILE_DB[k]]); });
    return o;
  }

  async function saveProfile() {
    const profile = {};
    PROFILE_FIELDS.forEach(f => { profile[f.key] = $(`#pf-${f.key}`).value.trim(); });
    state.meta.profile = profile;
    setLoading(true, '正在保存材料袋信息…');
    try {
      await commitMetaOnly('[资料] 更新材料袋封面信息');
      if (state.supa) {
        try { await state.supa.upsertProfile(profileToDb(profile)); }
        catch (e) { toast(`Supabase 学生信息同步失败：${e.message}`, 'error'); }
      }
      toast('材料袋信息已保存', 'ok');
      renderAll();
    } catch (e) { toast(e.message, 'error'); } finally { setLoading(false); }
  }

  // ------------------------------------------------------------- 其他材料管理
  function openAddExtraDialog() {
    if (!state.gh) { toast('尚未连接数据仓库：请点右上角「连接」填写 GitHub 令牌（只保存在本机）', 'error'); return; }
    const dlg = $('#dialog');
    dlg.className = 'dlg';
    dlg.innerHTML = `
      <form method="dialog" class="dlg-body" id="extra-form">
        <h3>新增其他材料</h3>
        <p class="dlg-sub">用于材料袋 9 项之外的任何文件（如答辩 PPT、图纸、光盘目录、补充说明等），同样支持多版本与校验。</p>
        <label class="field"><span>材料名称</span>
          <input type="text" id="ex-name" required placeholder="例如：答辩 PPT"></label>
        <label class="field"><span>分类（可自由填写）</span>
          <input type="text" id="ex-cat" list="ex-cat-list" placeholder="例如：答辩材料">
          <datalist id="ex-cat-list">${EXTRA_CATEGORIES.map(c => `<option value="${escapeHtml(c)}"></option>`).join('')}</datalist>
        </label>
        <label class="field"><span>备注（可留空）</span>
          <textarea id="ex-note" rows="2" placeholder="用途说明等"></textarea>
        </label>
        <p class="dlg-hint" id="ex-status"></p>
        <div class="dlg-actions">
          <button type="button" class="btn" id="ex-cancel">取消</button>
          <button type="submit" class="btn btn-primary" id="ex-ok">创建</button>
        </div>
      </form>`;
    dlg.showModal();
    $('#ex-cancel').onclick = () => dlg.close();
    $('#extra-form').onsubmit = e => { e.preventDefault(); addExtra(); };
  }

  async function addExtra() {
    const name = $('#ex-name').value.trim();
    const category = $('#ex-cat').value.trim();
    const note = $('#ex-note').value.trim();
    if (!name) return;
    const id = newExtraId();
    const now = new Date().toISOString();
    state.meta.extras[id] = {
      id, name, category, note, pages: null, tracks: emptyTracks(), createdAt: now
    };
    setLoading(true, '正在创建其他材料…');
    try {
      await commitMetaOnly(`[其他 ${name}] 新建材料条目`);
      // 仓库提交完成即关闭窗口；Supabase 辅助同步不阻塞窗口。
      setLoading(false);
      const dlg = $('#dialog'); if (dlg && dlg.open) dlg.close();
      toast(`已创建“${name}”，可立即上传首版`, 'ok');
      renderAll();
      if (state.supa) {
        try {
          await state.supa.upsertExtra({ id, name, category, note, current_version: 0, created_at: now });
          toast('Supabase 已同步', 'ok');
        } catch (e) { toast(`Supabase 同步失败：${e.message}`, 'error'); }
      }
    } catch (e) { toast(e.message, 'error'); } finally { setLoading(false); }
  }

  function openRenameExtraDialog(id) {
    const x = state.meta.extras[id];
    if (!x) return;
    const dlg = $('#dialog');
    dlg.className = 'dlg';
    dlg.innerHTML = `
      <form method="dialog" class="dlg-body" id="rename-form">
        <h3>编辑其他材料</h3>
        <label class="field"><span>材料名称</span><input type="text" id="rn-name" value="${escapeHtml(x.name)}" required></label>
        <label class="field"><span>分类</span><input type="text" id="rn-cat" value="${escapeHtml(x.category || '')}" list="ex-cat-list2">
          <datalist id="ex-cat-list2">${EXTRA_CATEGORIES.map(c => `<option value="${escapeHtml(c)}"></option>`).join('')}</datalist></label>
        <label class="field"><span>备注</span><textarea id="rn-note" rows="2">${escapeHtml(x.note || '')}</textarea></label>
        <div class="dlg-actions">
          <button type="button" class="btn" id="rn-cancel">取消</button>
          <button type="submit" class="btn btn-primary">保存</button>
        </div>
      </form>`;
    dlg.showModal();
    $('#rn-cancel').onclick = () => dlg.close();
    $('#rename-form').onsubmit = async e => {
      e.preventDefault();
      x.name = $('#rn-name').value.trim() || x.name;
      x.category = $('#rn-cat').value.trim();
      x.note = $('#rn-note').value.trim();
      setLoading(true, '正在保存…');
      try {
        await commitMetaOnly(`[其他 ${x.name}] 更新条目信息`);
        // 仓库提交完成即关闭窗口；Supabase 辅助同步不阻塞窗口。
        setLoading(false);
        const dlg = $('#dialog'); if (dlg && dlg.open) dlg.close();
        toast('已保存', 'ok');
        renderAll();
        if (state.supa) {
          try {
            await state.supa.upsertExtra({ id, name: x.name, category: x.category, note: x.note });
            toast('Supabase 已同步', 'ok');
          } catch (err) { toast(`Supabase 同步失败：${err.message}`, 'error'); }
        }
      } catch (err) { toast(err.message, 'error'); } finally { setLoading(false); }
    };
  }

  async function deleteExtra(id) {
    const x = state.meta.extras[id];
    if (!x) return;
    const ok = await confirmDialog('删除其他材料', `将从仓库移除“${escapeHtml(x.name)}”的当前版本与全部历史版本（Git 历史仍可追溯），并删除云端备份。此操作不可撤销，确定继续？`, '确认删除');
    if (!ok) return;
    setLoading(true, '正在删除其他材料…');
    try {
      const slug = extraSlug(id);
      const paths = [];
      allVersionsOf(x).forEach(v => {
        if (v.historyPath) paths.push(v.historyPath);
        if (v.currentPath) paths.push(v.currentPath);
        if (v.cleanCurrentPath) paths.push(v.cleanCurrentPath);
      });
      delete state.meta.extras[id];
      state.meta.updatedAt = new Date().toISOString();
      const metaBase64 = bytesToBase64(new TextEncoder().encode(JSON.stringify(state.meta, null, 2)));
      await state.gh.commitFiles(
        [{ path: metaPath(state.cfg), contentBase64: metaBase64 }],
        Array.from(new Set(paths)),
        `[其他 ${x.name}] 删除材料条目`
      );
      if (state.supa) {
        try {
          await state.supa.deleteVersions(slug);
          await state.supa.deleteExtra(id);
          if (state.cfg.enableStorageBackup) {
            try { await state.supa.storageRemovePrefix(slug); } catch (e) { /* 备份清理失败不阻断 */ }
          }
        } catch (e) { toast(`Supabase 清理失败：${e.message}`, 'error'); }
      }
      toast(`已删除“${x.name}”`, 'ok');
      renderAll();
    } catch (e) { toast(e.message, 'error'); } finally { setLoading(false); }
  }

  // ------------------------------------------------------------- 校验
  async function verifyAll(deep) {
    if (!state.gh) { toast('请先配置 GitHub', 'error'); return; }
    setLoading(true, deep ? '正在进行深度校验（下载并比对三方文件）…' : '正在进行元数据交叉校验…');
    const results = [];
    try {
      const head = await state.gh.getBranchHead();
      let treeMap = null;
      if (deep && head) {
        const tree = await state.gh.getTree(head);
        treeMap = {};
        tree.filter(t => t.type === 'blob').forEach(t => { treeMap[t.path] = t.sha; });
      }
      let supaVersions = null;
      if (state.supa) {
        try { supaVersions = await state.supa.listVersions(); }
        catch (e) { results.push({ level: 'cloud', name: 'Supabase 版本表读取失败', ok: false, detail: e.message }); }
      }
      // Supabase 版本表的唯一键是 (slug, track, version_no)：同一材料的 Word v1 与 PDF v1 是两条独立记录。
      const supaMap = {};
      (supaVersions || []).forEach(r => { supaMap[`${r.slug}#${normalizeTrack(r.track) || 'other'}#${r.version_no}`] = r; });

      for (const entry of allEntries()) {
        for (const rec of allVersionsOf(entry.rec)) {
          const track = trackOfVersion(rec);
          const key = `${entry.slug}#${track}#${rec.versionNo}`;
          const item = { material: entry.name, code: entry.code, track, trackName: trackLabel(track), version: rec.versionNo, fileName: rec.fileName, checks: [] };

          const sv = supaMap[key];
          if (state.supa) {
            if (!sv) {
              item.checks.push({ side: 'Supabase 元数据', ok: false, detail: '版本表中缺少该版本记录，需同步' });
            } else {
              const metaOk = sv.sha1 === rec.sha1 && sv.git_blob_sha === rec.gitBlobSha && sv.file_name === rec.fileName;
              item.checks.push({
                side: 'Supabase 元数据',
                ok: metaOk,
                detail: metaOk ? `SHA-1 / blob SHA / 文件名一致（${shortSha(rec.sha1)}）`
                  : `不一致：云端 ${shortSha(sv.sha1)} / 记录 ${shortSha(rec.sha1)}`
              });
            }
          }

          if (deep) {
            const tr = entry.rec.tracks[track] || { currentVersion: 0 };
            const ghPath = rec.versionNo === tr.currentVersion ? rec.currentPath : rec.historyPath;
            try {
              const actualBlobSha = treeMap ? (treeMap[ghPath] || treeMap[rec.historyPath] || treeMap[rec.currentPath] || null) : null;
              if (!actualBlobSha) throw new Error('仓库中未找到该版本文件');
              const blobOk = actualBlobSha === rec.gitBlobSha;
              item.checks.push({
                side: 'GitHub blob',
                ok: blobOk,
                detail: blobOk ? `blob SHA 与记录一致（${shortSha(rec.gitBlobSha)}）`
                  : `blob SHA 不一致：仓库 ${shortSha(actualBlobSha)} / 记录 ${shortSha(rec.gitBlobSha)}`
              });
              const bytes = await state.gh.downloadBlob(actualBlobSha);
              const actualSha1 = await sha1Hex(bytes);
              item.checks.push({
                side: 'GitHub 文件内容',
                ok: actualSha1 === rec.sha1,
                detail: actualSha1 === rec.sha1
                  ? `内容 SHA-1 一致（${shortSha(rec.sha1)}），${formatBytes(bytes.byteLength)}`
                  : `内容 SHA-1 不一致：仓库 ${shortSha(actualSha1)} / 记录 ${shortSha(rec.sha1)}`
              });
            } catch (e) {
              item.checks.push({ side: 'GitHub 文件内容', ok: false, detail: e.message });
            }

            if (state.supa && state.cfg.enableStorageBackup && rec.storagePath) {
              try {
                const b = await state.supa.storageDownload(rec.storagePath);
                const s = await sha1Hex(b);
                item.checks.push({
                  side: 'Supabase 备份内容',
                  ok: s === rec.sha1,
                  detail: s === rec.sha1 ? `备份 SHA-1 一致（${shortSha(rec.sha1)}），${formatBytes(b.byteLength)}` : `备份 SHA-1 不一致：${shortSha(s)}`
                });
              } catch (e) {
                item.checks.push({ side: 'Supabase 备份内容', ok: false, detail: `${e.message}（可尝试“补传云端备份”）` });
              }
            }
          }
          results.push(item);
        }
      }
      renderVerifyResults(results, deep);
      const failCount = results.reduce((n, r) => n + (r.checks ? r.checks.filter(c => !c.ok).length : (r.ok ? 0 : 1)), 0);
      toast(failCount ? `校验完成：发现 ${failCount} 项异常` : '校验完成：全部一致', failCount ? 'error' : 'ok');
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }

  function renderVerifyResults(results, deep) {
    const box = $('#verify-results');
    if (!box) return;
    if (!results.length) {
      box.innerHTML = '<div class="empty">暂无任何版本，先去“材料清单”或“其他材料”上传文件。</div>';
      return;
    }
    const rows = results.map(r => {
      if (r.checks) {
        const lis = r.checks.map(c =>
          `<li class="${c.ok ? 'chk-ok' : 'chk-bad'}"><span class="dot"></span><b>${escapeHtml(c.side)}</b>：${escapeHtml(c.detail)}</li>`).join('');
        const bad = r.checks.some(c => !c.ok);
        return `<div class="verify-item ${bad ? 'verify-bad' : 'verify-ok'}">
          <div class="verify-head">${bad ? '⚠️' : '✅'} ${escapeHtml(r.code)} ${escapeHtml(r.material)}
            <span class="track-badge track-${r.track}">${escapeHtml(r.trackName)}</span> · v${r.version}
            <span class="verify-file">${escapeHtml(r.fileName)}</span></div>
          <ul class="chk-list">${lis}</ul></div>`;
      }
      return `<div class="verify-item verify-bad"><div class="verify-head">⚠️ ${escapeHtml(r.name)}</div>
        <ul class="chk-list"><li class="chk-bad"><span class="dot"></span>${escapeHtml(r.detail)}</li></ul></div>`;
    }).join('');
    box.innerHTML = `<div class="verify-meta">${deep ? '深度校验' : '元数据校验'} · ${results.length} 个版本 · ${todayStr()}</div>${rows}`;
  }

  // ------------------------------------------------------------- 仓库数据 → Supabase 全量补同步
  async function syncToSupa(includeFiles) {
    if (!state.supa) { toast('请先配置 Supabase', 'error'); return; }
    setLoading(true, '正在把仓库数据同步到 Supabase…');
    try {
      await state.supa.upsertProfile(profileToDb(state.meta.profile || {}));
      const head = await state.gh.getBranchHead();
      for (const entry of allEntries()) {
        const rec = entry.rec;
        const tracks = nonEmptyTracks(rec);
        // 条目行（pvm_materials / pvm_extras）只记录「最近一次上传」的轨与版本号作为概览；
        // 逐轨明细统一由 pvm_versions（含 track 列）承载，Word v1 与 PDF v1 各自独立落库。
        const last = latestOf(rec);
        if (last) {
          const lastTrack = trackOfVersion(last);
          const common = {
            current_track: lastTrack, current_version: last.versionNo, pages: rec.pages,
            current_sha1: last.sha1, current_git_blob_sha: last.gitBlobSha,
            current_file_name: last.fileName, current_size: last.size,
            current_github_path: last.currentPath,
            current_storage_path: last.storagePath,
            current_commit_sha: last.commitSha,
            current_uploaded_at: last.uploadedAt
          };
          if (entry.kind === 'extra') {
            await state.supa.upsertExtra(Object.assign({ id: entry.key, name: entry.name, category: rec.category || '', note: rec.note || '', created_at: rec.createdAt }, common));
          } else {
            await state.supa.upsertMaterial(Object.assign({ slug: entry.slug, code: entry.code, name: entry.name, required: entry.required }, common));
          }
        }
        for (const t of tracks) {
          for (const v of t.versions) {
            await state.supa.addVersion({
              kind: entry.kind === 'extra' ? 'extra' : 'material',
              slug: entry.slug, track: t.track, version_no: v.versionNo, file_name: v.fileName, size: v.size,
              sha1: v.sha1, git_blob_sha: v.gitBlobSha,
              github_current_path: v.currentPath, github_history_path: v.historyPath,
              storage_path: v.storagePath, commit_sha: v.commitSha,
              uploaded_at: v.uploadedAt, note: v.note
            });
            if (includeFiles && state.cfg.enableStorageBackup && v.storagePath) {
              const blobSha = await state.gh.findBlobShaByPath(head, v.historyPath);
              if (blobSha) {
                const bytes = await state.gh.downloadBlob(blobSha);
                await state.supa.storageUpload(v.storagePath, bytes, 'application/octet-stream');
              }
            }
          }
        }
      }
      toast('已同步到 Supabase' + (includeFiles ? '（含文件备份）' : '（元数据）'), 'ok');
      verifyAll(false);
    } catch (e) {
      toast(e.message, 'error');
    } finally {
      setLoading(false);
    }
  }

  // ------------------------------------------------------------- 渲染：总览
  function stats() {
    let uploaded = 0, totalVersions = 0, totalSize = 0;
    MATERIALS.forEach(m => {
      const mat = state.meta.materials[m.slug];
      const vers = allVersionsOf(mat);
      if (vers.length) uploaded++;
      totalVersions += vers.length;
      const latest = latestOf(mat);
      if (latest) totalSize += latest.size;
    });
    const extras = Object.values(state.meta.extras);
    extras.forEach(x => {
      const vers = allVersionsOf(x);
      totalVersions += vers.length;
      const latest = latestOf(x);
      if (latest) totalSize += latest.size;
    });
    return { uploaded, total: MATERIALS.length, totalVersions, totalSize, extraCount: extras.length };
  }

  function renderOverview(view) {
    const s = stats();
    const pct = Math.round(s.uploaded / s.total * 100);
    const requiredMissing = MATERIALS.filter(m => m.required && !allVersionsOf(state.meta.materials[m.slug]).length);
    const recent = allEntries()
      .map(e => {
        const latest = latestOf(e.rec);
        return latest ? Object.assign({ entry: e }, latest, { track: trackOfVersion(latest) }) : null;
      })
      .filter(Boolean)
      .sort((a, b) => Date.parse(b.uploadedAt || '') - Date.parse(a.uploadedAt || ''))
      .slice(0, 6);

    const profile = state.meta.profile || {};
    view.innerHTML = `
      <div class="page-head"><h2>总览</h2>
        <p>材料袋档案：${escapeHtml(profile.studentName || '未填写姓名')} · ${escapeHtml(profile.studentId || '未填写学号')} · ${escapeHtml(profile.thesisTitle || '未填写论文题目')}</p></div>
      ${!state.gh ? `<div class="banner">还没有连接数据仓库：点右上角<b>「连接」</b>填写 GitHub 令牌与仓库位置（只保存在本机浏览器，不会随页面发布）。需要云端校验与文件备份，可在同一面板填入 Supabase 项目 URL 与 Publishable key。</div>` : ''}
      <div class="stat-grid">
        <div class="stat-card"><div class="stat-num">${s.uploaded}<small>/${s.total}</small></div><div class="stat-label">已归档材料</div>
          <div class="progress"><i style="width:${pct}%"></i></div></div>
        <div class="stat-card"><div class="stat-num">${s.extraCount}</div><div class="stat-label">其他材料条目</div></div>
        <div class="stat-card"><div class="stat-num">${s.totalVersions}</div><div class="stat-label">累计版本数</div></div>
        <div class="stat-card"><div class="stat-num">${formatBytes(s.totalSize)}</div><div class="stat-label">当前版本总大小</div></div>
      </div>
      <div class="two-col">
        <section class="panel">
          <h3>最近上传</h3>
          ${recent.length ? '<ul class="recent-list">' + recent.map(r => `
            <li><span class="tag">${escapeHtml(trackLabel(r.track))} v${r.versionNo}</span>
              <div class="recent-main"><b>${escapeHtml(r.entry.name)}</b><span>${escapeHtml(r.fileName)} · ${formatBytes(r.size)}</span></div>
              <time>${formatDate(r.uploadedAt)}</time></li>`).join('') + '</ul>' : '<div class="empty">还没有上传记录。</div>'}
        </section>
        <section class="panel">
          <h3>待办提醒</h3>
          ${requiredMissing.length ? '<ul class="todo-list">' + requiredMissing.map(m =>
            `<li><b>${escapeHtml(m.code)}</b> ${escapeHtml(m.name)}<a href="#materials" class="link-go">去上传 →</a></li>`).join('') + '</ul>'
            : '<div class="empty ok-empty">🎉 全部必交材料均已归档。</div>'}
          <div class="todo-extra">
            <a href="#extras" class="link-go">管理其他材料 →</a>
          </div>
          ${!profile.studentName ? '<div class="empty">材料袋封面信息尚未填写，<a href="#cover">前往填写</a>。</div>' : ''}
        </section>
      </div>`;
  }

  // ------------------------------------------------------------- 渲染：材料清单
  function renderMaterials(view) {
    view.innerHTML = `
      <div class="page-head"><h2>材料清单</h2>
        <p>对应《长春电子科技学院毕业论文（设计）材料袋》9 项材料。上传即生成新版本，文件本体提交至 GitHub。</p></div>
      <div class="material-grid" id="material-grid"></div>`;
    const grid = $('#material-grid', view);
    MATERIALS.forEach(m => {
      const mat = state.meta.materials[m.slug];
      const versions = allVersionsOf(mat);
      const idAttr = `pages-material-${m.slug}`;
      const card = el(`
        <article class="mat-card ${versions.length ? 'has-file' : ''}">
          <header><span class="mat-code">${m.code}</span>${m.required ? '' : '<span class="mat-opt">可选</span>'}
            <h3>${escapeHtml(m.name)}</h3></header>
          <div class="mat-body">
            ${versions.length ? trackRowsHtml(mat) : `
              <div class="mat-empty">尚未归档${m.required ? '（必交）' : '（可选）'} · Word 与 PDF 分别独立计版本</div>`}
          </div>
          <footer>
            <label class="pages-inline">页数
              <input type="number" min="0" id="${idAttr}" value="${mat.pages ?? ''}" placeholder="—">
              <button type="button" class="btn btn-mini" data-act="pages">保存</button>
            </label>
            <span class="mat-actions">
              <button type="button" class="btn btn-mini" data-act="history" ${versions.length ? '' : 'disabled'}>历史版本<span class="btn-count">${versions.length}</span></button>
              <button type="button" class="btn btn-primary btn-mini" data-act="upload">上传新版本</button>
            </span>
          </footer>
        </article>`);
      $$('button[data-act]', card).forEach(btn => {
        btn.addEventListener('click', () => {
          const act = btn.dataset.act;
          if (act === 'upload') openUploadDialog('material', m.slug, btn.dataset.track);
          if (act === 'download') downloadVersion('material', m.slug, btn.dataset.track);
          if (act === 'history') openHistoryDialog('material', m.slug);
          if (act === 'pages') savePages('material', m.slug);
        });
      });
      grid.appendChild(card);
    });
  }

  // ------------------------------------------------------------- 渲染：其他材料
  function renderExtras(view) {
    view.innerHTML = `
      <div class="page-head"><h2>其他材料</h2>
        <p>管理材料袋 9 项之外的文件（答辩 PPT、图纸、光盘目录、补充资料等）。同样支持多版本、历史留存与三方校验。</p>
        <div class="head-actions"><button class="btn btn-primary" id="btn-add-extra" ${state.gh ? '' : 'disabled'}>＋ 新增其他材料</button></div></div>
      ${state.gh ? '' : '<div class="banner soft">连接数据仓库后即可新增与上传。</div>'}
      <div class="material-grid" id="extra-grid"></div>`;
    const addBtn = $('#btn-add-extra', view);
    if (addBtn) addBtn.onclick = () => openAddExtraDialog();

    const grid = $('#extra-grid', view);
    const list = Object.values(state.meta.extras);
    if (!list.length) {
      grid.innerHTML = '<div class="empty extra-empty">还没有其他材料。点击“新增其他材料”添加答辩 PPT、图纸、光盘目录等文件。</div>';
      return;
    }
    list.forEach(x => {
      const versions = allVersionsOf(x);
      const card = el(`
        <article class="mat-card ${versions.length ? 'has-file' : ''}">
          <header><span class="mat-code">其他</span>${x.category ? `<span class="mat-cat">${escapeHtml(x.category)}</span>` : ''}
            <h3>${escapeHtml(x.name)}</h3></header>
          <div class="mat-body">
            ${versions.length ? trackRowsHtml(x) : `<div class="mat-empty">尚未上传${x.note ? ` · ${escapeHtml(x.note)}` : ''}</div>`}
          </div>
          <footer>
            <span class="mat-actions">
              <button type="button" class="btn btn-mini" data-act="edit">编辑</button>
              <button type="button" class="btn btn-mini btn-danger-ghost" data-act="delete">删除</button>
              <button type="button" class="btn btn-mini" data-act="history" ${versions.length ? '' : 'disabled'}>历史版本<span class="btn-count">${versions.length}</span></button>
              <button type="button" class="btn btn-primary btn-mini" data-act="upload">上传新版本</button>
            </span>
          </footer>
        </article>`);
      $$('button[data-act]', card).forEach(btn => {
        btn.addEventListener('click', () => {
          const act = btn.dataset.act;
          if (act === 'upload') openUploadDialog('extra', x.id, btn.dataset.track);
          if (act === 'download') downloadVersion('extra', x.id, btn.dataset.track);
          if (act === 'history') openHistoryDialog('extra', x.id);
          if (act === 'edit') openRenameExtraDialog(x.id);
          if (act === 'delete') deleteExtra(x.id);
        });
      });
      grid.appendChild(card);
    });
  }

  // ------------------------------------------------------------- 渲染：版本与校验
  /**
   * 某个版本的签名标记：下载时注入的签名会记在本机，这里只显示「是否已签名 + 签名日期」，
   * 悬停可看签名值 / 算法 / 密钥标识（Office 文件的证书签名写在包的 _xmlsignatures 部件内，其余格式写在不可见元数据或随文件附带的同名签名文件中）。
   */
  function sigBadge(kind, key, track, versionNo) {
    const s = Signature.getSignature(Signature.sigRecordKey(kind, key, track, versionNo));
    if (!s) return '<span class="sig-none">未签名</span>';
    const tip = `签名值 ${s.signature}｜算法 ${s.algo}｜密钥 ${s.keyId}｜${s.signedAt || ''}`;
    return `<span class="sig-badge" title="${escapeHtml(tip)}">已签名 ${escapeHtml(String(s.signedAt || '').slice(0, 10))}</span>`;
  }

  function renderVersions(view) {
    const all = [];
    allEntries().forEach(e => {
      allVersionsOf(e.rec).forEach(r => all.push(Object.assign({ entry: e }, r, { track: trackOfVersion(r) })));
    });
    all.sort((a, b) => Date.parse(b.uploadedAt || '') - Date.parse(a.uploadedAt || ''));

    view.innerHTML = `
      <div class="page-head"><h2>版本与校验</h2>
        <p>所有版本只增不改，历史文件随每次 commit 永久保存在仓库 history 目录；Word 与 PDF 各自独立编号，可与 Supabase 元数据 / 备份做交叉校验。下载任一版本时会自动写入数字签名：Office 文件（docx / xlsx / pptx）写入符合 ECMA-376 的数字证书签名，会出现在 Windows 文件属性「数字签名」标签页（嵌入式签名 + 目录签名），正文部件一个字节都不改；PDF / 图片 / 压缩包等则写入不可见元数据签名（原文件字节不改，打开文件看不到多余页面或批注）。签名留痕记录在 Supabase，拿到文件的人可在「签名核验」页就地复核内容有没有被改过。</p></div>
      <div class="verify-toolbar">
        <button class="btn" id="btn-verify-quick">元数据校验</button>
        <button class="btn" id="btn-verify-deep">深度校验（下载比对三方文件）</button>
        <button class="btn" id="btn-sync-meta" ${state.supa ? '' : 'disabled'}>同步元数据到 Supabase</button>
        <button class="btn" id="btn-sync-files" ${state.supa && state.cfg.enableStorageBackup ? '' : 'disabled'}>补传云端备份文件</button>
      </div>
      ${state.supa ? '' : '<div class="banner soft">未填写 Supabase：仅使用 GitHub 版本控制；在「连接」面板填入项目 URL 与 Publishable key 后，可启用元数据与文件备份的三方校验。</div>'}
      <div id="verify-results"></div>
      <section class="panel" style="margin-top:18px">
        <h3>全部版本时间线（${all.length}）</h3>
        ${all.length ? `<div class="table-wrap"><table class="vtable"><thead><tr>
          <th>版本轨</th><th>版本</th><th>材料</th><th>文件名</th><th>大小</th><th>SHA-1</th><th>commit</th><th>时间</th><th>签名</th><th>备注</th><th></th></tr></thead>
          <tbody>` + all.map(r => `<tr>
            <td><span class="track-badge track-${r.track}">${escapeHtml(trackLabel(r.track))}</span></td>
            <td><span class="ver-pill">v${r.versionNo}</span></td>
            <td>${r.entry.kind === 'extra' ? '其他 · ' : r.entry.code + ' '}${escapeHtml(r.entry.name)}</td>
            <td class="cell-file" title="${escapeHtml(r.fileName)}">${escapeHtml(r.fileName)}</td>
            <td>${formatBytes(r.size)}</td>
            <td><code title="${r.sha1}">${shortSha(r.sha1)}</code></td>
            <td>${r.commitSha ? `<a href="https://github.com/${state.cfg.owner}/${state.cfg.repo}/commit/${r.commitSha}" target="_blank" rel="noopener">${shortSha(r.commitSha)}</a>` : '—'}</td>
            <td class="cell-nowrap">${formatDate(r.uploadedAt)}</td>
            <td class="cell-sig">${sigBadge(r.entry.kind, r.entry.key, r.track, r.versionNo)}</td>
            <td class="cell-note">${escapeHtml(r.note || '')}</td>
            <td class="cell-acts"><button class="btn btn-mini" data-dl-kind="${r.entry.kind}" data-dl-key="${escapeHtml(r.entry.key)}" data-dl-track="${r.track}" data-v="${r.versionNo}">下载</button>
              <button class="btn btn-mini" data-hist-kind="${r.entry.kind}" data-hist-key="${escapeHtml(r.entry.key)}" data-hist-file="${escapeHtml(r.fileName)}">同名历史</button></td>
          </tr>`).join('') + '</tbody></table></div>'
          : '<div class="empty">暂无版本。</div>'}
      </section>`;

    $('#btn-verify-quick', view).onclick = () => verifyAll(false);
    $('#btn-verify-deep', view).onclick = () => verifyAll(true);
    $('#btn-sync-meta', view).onclick = () => syncToSupa(false);
    $('#btn-sync-files', view).onclick = () => syncToSupa(true);
    $$('button[data-dl-kind]', view).forEach(b => b.onclick = () => downloadVersion(b.dataset.dlKind, b.dataset.dlKey, b.dataset.dlTrack, Number(b.dataset.v)));
    $$('button[data-hist-kind]', view).forEach(b => b.onclick = () => openHistoryDialog(b.dataset.histKind, b.dataset.histKey, b.dataset.histFile));
  }

  // ------------------------------------------------------------- 渲染：材料袋封面
  function renderCover(view) {
    const p = state.meta.profile || {};
    view.innerHTML = `
      <div class="page-head"><h2>材料袋信息</h2>
        <p>对应材料袋封面的学生信息，可一键打印成封面页；页数在“材料清单”中填写。</p></div>
      <div class="two-col cover-cols">
        <form class="panel" id="profile-form">
          <h3>基本信息</h3>
          ${PROFILE_FIELDS.filter(f => f.key !== 'grade').map(f => `
            <label class="field"><span>${f.label}</span>
              <input type="text" id="pf-${f.key}" value="${escapeHtml(p[f.key] || '')}" placeholder="${f.label}"></label>`).join('')}
          <label class="field"><span>成绩（材料袋底部“成绩”栏）</span>
            <input type="text" id="pf-grade" value="${escapeHtml(p.grade || '')}" placeholder="例如：良好"></label>
          <div class="dlg-actions"><button type="submit" class="btn btn-primary" ${state.gh ? '' : 'disabled'}>保存到仓库</button>
            <button type="button" class="btn" id="btn-print">打印 / 另存为 PDF</button></div>
          ${state.gh ? '' : '<p class="dlg-hint">连接数据仓库后才能保存。</p>'}
        </form>
        <div>
          <div class="paper-bag" id="paper-bag">
            <div class="bag-serial">编号：${escapeHtml(p.serialNo || '')}</div>
            <h2 class="bag-school">长春电子科技学院</h2>
            <h3 class="bag-title">毕业论文（设计）材料袋</h3>
            <table class="bag-info">
              <tr><td colspan="4" class="bag-year">长春电子科技学院　${escapeHtml(p.graduateYear || '　　　')} 届毕业生</td></tr>
              <tr><th>学　院</th><td>${escapeHtml(p.college || '')}</td><th>专　业</th><td>${escapeHtml(p.major || '')}</td></tr>
              <tr><th>班　级</th><td>${escapeHtml(p.className || '')}</td><th>学　号</th><td>${escapeHtml(p.studentId || '')}</td></tr>
              <tr><th>姓　名</th><td>${escapeHtml(p.studentName || '')}</td><th>性　别</th><td>${escapeHtml(p.gender || '')}</td></tr>
              <tr><th>论文题目</th><td colspan="3">${escapeHtml(p.thesisTitle || '')}</td></tr>
              <tr><th>指导教师</th><td colspan="3">${escapeHtml(p.advisor || '')}</td></tr>
            </table>
            <table class="bag-list">
              <thead><tr><th style="width:14%">序号</th><th>材料名称</th><th style="width:18%">页数</th></tr></thead>
              <tbody>${MATERIALS.map(m => `<tr><td>${m.code.slice(1)}</td><td class="bag-mat-name">${escapeHtml(m.name)}${m.required ? '' : '（可选）'}</td>
                <td>${state.meta.materials[m.slug].pages ?? ''}</td></tr>`).join('')}</tbody>
            </table>
            <div class="bag-grade">成绩：${escapeHtml(p.grade || '')}</div>
            <div class="bag-foot">长春电子科技学院教务处</div>
          </div>
        </div>
      </div>`;
    $('#profile-form', view).onsubmit = e => { e.preventDefault(); saveProfile(); };
    $('#btn-print', view).onclick = () => window.print();
  }

  // ------------------------------------------------------------- 路由与总渲染
  const VIEWS = {
    '#overview': renderOverview,
    '#materials': renderMaterials,
    '#extras': renderExtras,
    '#versions': renderVersions,
    '#cover': renderCover,
  };

  function renderAll() {
    const hash = VIEWS[location.hash] ? location.hash : '#overview';
    if (!VIEWS[location.hash]) location.hash = '#overview';
    $$('.nav-item').forEach(a => a.classList.toggle('active', a.getAttribute('href') === hash));
    const view = $('#view');
    view.className = 'view view-' + hash.slice(1);
    VIEWS[hash](view);
    updateConnectionBadges();
  }

  window.addEventListener('hashchange', renderAll);

  function bindTopbar() {
    const btn = $('#btn-connect');
    if (btn) btn.onclick = () => openConnectDialog();
  }

  async function boot() {
    await initStores();
    bindTopbar();
    renderAll();
    tickCooldown(); // 刷新页面后若冷却尚未结束，继续可视化倒数
    refresh();
  }

  document.addEventListener('DOMContentLoaded', boot);
})();
