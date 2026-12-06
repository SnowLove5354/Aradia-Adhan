/**
 * GitHub REST API 封装。
 * 文件本体通过 Git Database API 提交：blobs（支持大文件，单 blob 上限 100MB）
 * → tree → commit → 更新分支引用。每次 commit 即一个不可变版本，历史由 Git 永久保存。
 * 当前版本固定路径覆盖更新；历史版本写入 history 目录只增不改。
 *
 * 凭据说明：GitHub 令牌只保存在使用者本机浏览器，由页面右上角「连接」面板填写，
 * 因此所有错误提示统一引导到「连接」面板，而非已移除的「设置」页。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});
  const API = 'https://api.github.com';

  /** 网络层失败（fetch 抛错）时的统一提示。 */
  const NETWORK_ERROR_MESSAGE = '无法连接 GitHub：网络异常，或请求被浏览器 / 插件拦截（离线、跨域、代理均可能）。';
  const SCOPE_HINT = 'fine-grained 令牌需对该仓库勾选 Contents: Read and write；classic 令牌需 repo 权限。';
  const RATE_HINT = '未认证请求每小时仅 60 次，认证后为 5000 次；可稍等约一小时，或确认令牌已生效。';

  /**
   * 把 GitHub API 的失败响应翻译成可操作的中文提示。
   * 纯函数，不发起任何请求，便于离线单元测试。
   * @param {number} status  HTTP 状态码（0 表示网络层失败）
   * @param {string} bodyMsg GitHub 返回的原始 message
   * @param {object} headers 关注的首部（x-ratelimit-remaining / retry-after），键名小写
   * @returns {{status:number, message:string, hint:string}}
   */
  function describeGithubError(status, bodyMsg, headers) {
    const h = headers || {};
    const raw = bodyMsg || `HTTP ${status}`;
    const remaining = h['x-ratelimit-remaining'];
    if (status === 0) {
      return { status, message: NETWORK_ERROR_MESSAGE, hint: '' };
    }
    if (status === 401) {
      return { status, message: 'GitHub 令牌无效或已过期（401）。请点右上角「连接」重新填写令牌。', hint: SCOPE_HINT };
    }
    if (status === 403) {
      if (String(remaining) === '0' || /rate limit|abuse|secondary/i.test(raw)) {
        return { status, message: '已触发 GitHub API 速率限制（403），请稍后再试。', hint: RATE_HINT };
      }
      return { status, message: 'GitHub 拒绝访问（403）：令牌权限不足，或对仓库所有者 / 名称没有访问权。', hint: SCOPE_HINT };
    }
    if (status === 404) {
      return { status, message: '未找到仓库（404）：请核对「连接」面板里的仓库所有者与仓库名，或令牌无权访问私有仓库。', hint: '仓库名区分大小写；私有仓库须在令牌授权范围内。' };
    }
    if (status === 409) {
      if (/empty/i.test(raw)) {
        return {
          status,
          message: '数据仓库为空（409 Git Repository is empty）：仓库从没有过提交，Git 数据库尚未建立。平台会在本次上传时自动初始化，通常无需你手动处理。',
          hint: '若反复出现，请核对数据仓库所有者 / 名称是否填对；也可先到仓库新建一个 README 完成初始化。'
        };
      }
      return {
        status,
        message: '分支在提交期间被别处更新（409 非快进）：为避免覆盖他人提交，平台会自动重读分支并重做一次提交。',
        hint: '若仍失败请刷新页面重试；多人或同一账号多标签页同时上传时更易触发。'
      };
    }
    if (status === 422) {
      return { status, message: `GitHub 拒绝了本次请求（422）：${raw}`, hint: '常见于提交内容为空、文件路径非法、分支名非法或文件超过 100MB。' };
    }
    if (status === 429) {
      return { status, message: '请求过于频繁（429），请稍后再试。', hint: RATE_HINT };
    }
    if (status >= 500) {
      return { status, message: `GitHub 服务暂时不可用（${status}），请稍后重试。`, hint: raw };
    }
    return { status, message: `GitHub 接口错误：${raw}`, hint: '' };
  }

  /**
   * 判断一个 409 是否由「空仓库」引起。
   * 依据：GitHub 官方说明，Git 仓库为空或不可用时，Git Database 系接口（blobs / trees / commits / refs）
   * 一律返回 409，body 形如 {"message":"Git Repository is empty."}。这种情况必须改用 Contents API 建首个提交来初始化仓库。
   * 纯函数，不发起请求，便于离线单元测试。
   */
  function isEmptyRepoError(err) {
    if (!err || err.status !== 409) return false;
    const raw = (err.body && err.body.message) || err.message || '';
    return /empty/i.test(String(raw));
  }

  class GithubStore {
    constructor(cfg) {
      this.cfg = cfg;
    }

    get base() {
      return `${API}/repos/${encodeURIComponent(this.cfg.owner)}/${encodeURIComponent(this.cfg.repo)}`;
    }

    _headers() {
      return {
        Authorization: `Bearer ${this.cfg.githubToken}`,
        Accept: 'application/vnd.github+json',
        'X-GitHub-Api-Version': '2022-11-28',
        'Content-Type': 'application/json'
      };
    }

    async _request(method, url, body) {
      let res;
      try {
        res = await fetch(url, {
          method,
          headers: this._headers(),
          body: body === undefined ? undefined : JSON.stringify(body)
        });
      } catch (e) {
        const err = new Error(NETWORK_ERROR_MESSAGE);
        err.status = 0;
        err.cause = e;
        throw err;
      }
      if (res.status === 204) return null;
      let json = null;
      const text = await res.text();
      if (text) {
        try { json = JSON.parse(text); } catch (e) { json = { message: text }; }
      }
      if (!res.ok) {
        const raw = (json && json.message) || `HTTP ${res.status}`;
        const info = describeGithubError(res.status, raw, {
          'x-ratelimit-remaining': res.headers.get('x-ratelimit-remaining'),
          'retry-after': res.headers.get('retry-after')
        });
        const err = new Error(info.message);
        err.status = res.status;
        err.hint = info.hint;
        err.body = json;
        throw err;
      }
      return json;
    }

    /** 校验令牌：GET /user。 */
    async verify() {
      const u = await this._request('GET', `${API}/user`);
      return { login: u.login, name: u.name || u.login, avatar: u.avatar_url };
    }

    /** 获取分支最新 commit SHA；分支不存在（空仓库）时返回 null。 */
    async getBranchHead() {
      try {
        const ref = await this._request('GET', `${this.base}/git/ref/heads/${encodeURIComponent(this.cfg.branch)}`);
        return ref.object.sha;
      } catch (e) {
        if (e.status === 404 || e.status === 409 || e.status === 422) return null;
        throw e;
      }
    }

    async getCommit(sha) {
      return this._request('GET', `${this.base}/git/commits/${sha}`);
    }

    /** 递归获取整棵文件树，返回 [{path, type, sha, size}]。 */
    async getTree(commitSha) {
      const t = await this._request('GET', `${this.base}/git/trees/${commitSha}?recursive=1`);
      return Array.isArray(t.tree) ? t.tree : [];
    }

    async createBlobBase64(base64) {
      const b = await this._request('POST', `${this.base}/git/blobs`, { content: base64, encoding: 'base64' });
      return b.sha;
    }

    async createTree(baseTreeSha, entries) {
      const t = await this._request('POST', `${this.base}/git/trees`, {
        base_tree: baseTreeSha || undefined,
        tree: entries
      });
      return t.sha;
    }

    async createCommit(message, treeSha, parents) {
      const payload = { message, tree: treeSha };
      if (parents && parents.length) payload.parents = parents;
      const c = await this._request('POST', `${this.base}/git/commits`, payload);
      return { sha: c.sha, tree: c.tree.sha };
    }

    /** 分支已存在则快进更新；空仓库（unborn）则创建分支引用。 */
    async pointBranch(commitSha, existed) {
      if (existed) {
        // 非快进（409）由 _request 统一翻译为可读提示，这里不再重复包装。
        await this._request('PATCH', `${this.base}/git/refs/heads/${encodeURIComponent(this.cfg.branch)}`, {
          sha: commitSha,
          force: false
        });
      } else {
        await this._request('POST', `${this.base}/git/refs`, {
          ref: `refs/heads/${this.cfg.branch}`,
          sha: commitSha
        });
      }
    }

    /**
     * 空仓库初始化：空仓库下 Git Database 接口一律 409，无法直接建 blob/tree/commit。
     * 按官方指引改用 Contents API 写入首个文件（产生初始提交），从而建立 Git 数据库与默认分支引用；
     * 若目标分支不是仓库的默认分支，再以默认分支最新提交为起点补建目标分支引用。
     */
    async initializeEmptyRepo(message) {
      const dir = this.cfg.materialsDir || 'thesis-materials';
      const initPath = `${dir}/README.md`;
      const text = '# 论文材料仓库\n\n本目录由论文材料版本管理平台自动维护，请勿手动改动其中的文件。\n';
      const contentBase64 = PVM.bytesToBase64(new TextEncoder().encode(text));
      await this._request('PUT', `${this.base}/contents/${initPath}`, {
        message: message || '初始化仓库（建立 Git 数据库）',
        content: contentBase64
      });
      // 目标分支不是默认分支时，默认分支上已有初始提交，按其 SHA 补建目标分支引用。
      let head = await this.getBranchHead();
      if (!head) {
        const repo = await this.getRepo();
        const defBranch = repo.defaultBranch || 'main';
        const ref = await this._request('GET', `${this.base}/git/ref/heads/${encodeURIComponent(defBranch)}`);
        await this._request('POST', `${this.base}/git/refs`, {
          ref: `refs/heads/${this.cfg.branch}`,
          sha: ref.object.sha
        });
        head = ref.object.sha;
      }
      return head;
    }

    /** 单次提交尝试：blobs → tree → commit → 更新分支引用。 */
    async _commitOnce(files, deletePaths, message) {
      const headSha = await this.getBranchHead();
      const existed = Boolean(headSha);
      const baseTreeSha = headSha ? (await this.getCommit(headSha)).tree.sha : undefined;

      const entries = [];
      for (const f of files) {
        const blobSha = await this.createBlobBase64(f.contentBase64);
        entries.push({ path: f.path, mode: '100644', type: 'blob', sha: blobSha });
      }
      for (const p of deletePaths || []) {
        entries.push({ path: p, mode: '100644', type: 'blob', sha: null });
      }
      const treeSha = await this.createTree(baseTreeSha, entries);
      const commit = await this.createCommit(message, treeSha, existed ? [headSha] : []);
      await this.pointBranch(commit.sha, existed);
      return { commitSha: commit.sha, treeSha: commit.tree };
    }

    /**
     * 原子提交一批文件。files: [{ path, contentBase64 }]；deletePaths 中的文件将从树中移除。
     * 遇到 409 自动处理：空仓库先初始化后重做；非快进则重读分支后重做一次（不会丢弃你的内容）。
     * 返回 { commitSha, treeSha }。
     */
    async commitFiles(files, deletePaths, message) {
      try {
        return await this._commitOnce(files, deletePaths, message);
      } catch (e) {
        if (e.status !== 409) throw e;
        if (isEmptyRepoError(e)) {
          await this.initializeEmptyRepo(message);
        }
        // 空仓库初始化完成或分支被别处更新，都重读分支后重做一次。
        return await this._commitOnce(files, deletePaths, message);
      }
    }

    /** 读取某个路径当前的 blob SHA；不存在返回 null。 */
    async findBlobShaByPath(commitSha, path) {
      if (!commitSha) return null;
      const tree = await this.getTree(commitSha);
      const hit = tree.find(t => t.path === path && t.type === 'blob');
      return hit ? hit.sha : null;
    }

    /** 通过 Git Data blobs 接口读取文件，返回 Uint8Array（不受 Contents 接口 1MB 限制）。 */
    async downloadBlob(blobSha) {
      const b = await this._request('GET', `${this.base}/git/blobs/${blobSha}`);
      if (b.encoding !== 'base64') throw new Error(`暂不支持的 blob 编码：${b.encoding}`);
      return PVM.base64ToBytes(b.content);
    }

    /** 某路径的提交历史（含作者、时间、提交说明），用于版本时间线。 */
    async listPathCommits(path, perPage = 100) {
      const q = `per_page=${perPage}${path ? `&path=${encodeURIComponent(path)}` : ''}`;
      return this._request('GET', `${this.base}/commits?${q}`);
    }

    /**
     * 读取仓库信息（GET /repos/{owner}/{repo}），供「连接」面板的连接检测使用：
     * 能取到即说明仓库存在、且令牌对该仓库有访问权。
     */
    async getRepo() {
      const r = await this._request('GET', this.base);
      return {
        fullName: r.full_name || `${this.cfg.owner}/${this.cfg.repo}`,
        defaultBranch: r.default_branch || null,
        isPrivate: Boolean(r.private),
        canPush: Boolean(r.permissions && r.permissions.push)
      };
    }
  }

  PVM.GithubStore = GithubStore;
  PVM.describeGithubError = describeGithubError;
  PVM.isEmptyRepoError = isEmptyRepoError;
  PVM.NETWORK_ERROR_MESSAGE = NETWORK_ERROR_MESSAGE;
  if (typeof module !== 'undefined' && module.exports) module.exports = { GithubStore, describeGithubError, isEmptyRepoError };
})(typeof window !== 'undefined' ? window : globalThis);
