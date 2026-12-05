/**
 * GitHub REST API 封装。
 * 文件本体通过 Git Database API 提交：blobs（支持大文件，单 blob 上限 100MB）
 * → tree → commit → 更新分支引用。每次 commit 即一个不可变版本，历史由 Git 永久保存。
 * 当前版本固定路径覆盖更新；历史版本写入 history 目录只增不改。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});
  const API = 'https://api.github.com';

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
      const res = await fetch(url, {
        method,
        headers: this._headers(),
        body: body === undefined ? undefined : JSON.stringify(body)
      });
      if (res.status === 204) return null;
      let json = null;
      const text = await res.text();
      if (text) {
        try { json = JSON.parse(text); } catch (e) { json = { message: text }; }
      }
      if (!res.ok) {
        const msg = (json && json.message) || `HTTP ${res.status}`;
        const err = new Error(`GitHub 接口错误：${msg}`);
        err.status = res.status;
        err.body = json;
        if (res.status === 401) err.message = 'GitHub 令牌无效或已过期（401），请检查“设置”中的 Token。';
        if (res.status === 403) {
          if (res.headers.get('x-ratelimit-remaining') === '0') {
            err.message = '已触发 GitHub API 每小时速率限制，请稍后再试。';
          } else {
            err.message = 'GitHub 拒绝访问（403）：请确认令牌拥有该仓库的 Contents 读写权限，且仓库所有者/名称填写正确。';
          }
        }
        if (res.status === 404) err.message = `未找到仓库 ${this.cfg.owner}/${this.cfg.repo}（404），或令牌无权访问私有仓库。`;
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
        try {
          await this._request('PATCH', `${this.base}/git/refs/heads/${encodeURIComponent(this.cfg.branch)}`, {
            sha: commitSha,
            force: false
          });
        } catch (e) {
          if (e.status === 409) {
            const conflict = new Error('仓库分支在此期间被更新（409），为避免覆盖他人提交已中止，请刷新后重试。');
            conflict.status = 409;
            throw conflict;
          }
          throw e;
        }
      } else {
        await this._request('POST', `${this.base}/git/refs`, {
          ref: `refs/heads/${this.cfg.branch}`,
          sha: commitSha
        });
      }
    }

    /**
     * 原子提交一批文件。files: [{ path, contentBase64 }]；deletePaths 中的文件将从树中移除。
     * 返回 { commitSha, treeSha }。
     */
    async commitFiles(files, deletePaths, message) {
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
  }

  PVM.GithubStore = GithubStore;
  if (typeof module !== 'undefined' && module.exports) module.exports = { GithubStore };
})(typeof window !== 'undefined' ? window : globalThis);
