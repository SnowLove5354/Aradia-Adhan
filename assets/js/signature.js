/**
 * 下载数字签名模块（PVM.Signature）
 * ---------------------------------------------------------------
 * 下载任一版本时自动完成三件事：
 *   1. 对**原始文件字节**计算 SHA-256（内容指纹）；
 *   2. 用本机签名密钥（HMAC-SHA256）对「内容指纹 + 材料/版本/时间」等字段串签名；
 *   3. 把签名块注入文件本体，使其随文件一起流转、脱离平台也能看见。
 *
 * 注入方式（按文件真实类型判定，不看扩展名）：
 *   · PDF        → 追加一页「签名页」（整块中文渲染为图片后嵌入），并把签名写入文档元数据；
 *   · Word(docx) → 在正文末尾追加灰色小字签名段（Word XML 为 UTF-8，中文原样可读）；
 *   · 其它压缩包（pptx/xlsx/zip 等）→ 在包内新增 PVM-SIGNATURE.txt；
 *   · 其余二进制（图片、老式 .doc、.rar…）→ 无法就地注入，改为随文件一起下载
 *     「<文件名>.签名.txt」同名签名文件。
 * 大文件（> INJECT_MAX_BYTES）为避免整包重压导致卡顿，一律走同名签名文件。
 *
 * 校验口径（任何人拿到文件都能复核）：
 *   对原始文件复算 SHA-256，与签名块中的「原始文件 SHA-256」一致 ⇒ 内容未被改动；
 *   用同一密钥按同一字段串复算 HMAC-SHA256，与「签名值」一致 ⇒ 签名未被伪造/篡改。
 *
 * 安全：签名密钥只保存在使用者本机浏览器（localStorage），不进入代码、构建产物与仓库。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const SIGN_TAG = 'PVM-SIGNATURE/1';
  const SIGNING_KEY_STORAGE = 'pvm.signing.v1';   // 本机签名密钥
  const RECORD_STORAGE = 'pvm.signatures.v1';     // 本机签名记录（用于界面标记「已签名」）
  const MAX_RECORDS = 300;
  const SIDECAR_SUFFIX = '.签名.txt';
  const ZIP_ENTRY = 'PVM-SIGNATURE.txt';
  const INJECT_MAX_BYTES = 48 * 1024 * 1024;      // 超过此大小不再重打包，改用同名签名文件
  const PDFLIB_CDN = 'https://cdn.jsdelivr.net/npm/pdf-lib@1.17.1/dist/pdf-lib.min.js';
  const JSZIP_CDN = 'https://cdn.jsdelivr.net/npm/jszip@3.10.2/dist/jszip.min.js';

  /** 注入方式 → 中文说明（界面提示用）。 */
  const MODE_LABELS = {
    pdf: 'PDF 签名页',
    docx: 'Word 文档签名段',
    zip: '压缩包内签名文件',
    sidecar: '同名签名文件'
  };

  // ------------------------------------------------------------- 本机签名密钥
  function _storage() {
    try {
      const ls = global.localStorage;
      return ls && typeof ls.getItem === 'function' ? ls : null;
    } catch (e) { return null; }
  }

  let _memKey = null; // localStorage 不可用时的会话内密钥

  function randomHex(bytes) {
    const n = Math.max(1, Number(bytes) || 16);
    const arr = new Uint8Array(n);
    const c = global.crypto || (typeof globalThis !== 'undefined' ? globalThis.crypto : null);
    if (c && typeof c.getRandomValues === 'function') c.getRandomValues(arr);
    else for (let i = 0; i < n; i++) arr[i] = Math.floor(Math.random() * 256);
    return PVM.toHex(arr);
  }

  function makeKey() {
    return { keyId: randomHex(4), secret: randomHex(32), createdAt: new Date().toISOString() };
  }

  function _readKey() {
    const ls = _storage();
    if (!ls) return _memKey;
    let raw = null;
    try { raw = ls.getItem(SIGNING_KEY_STORAGE); } catch (e) { raw = null; }
    if (!raw) return null;
    try {
      const o = JSON.parse(raw);
      if (o && typeof o.secret === 'string' && o.secret) {
        return { keyId: o.keyId || o.secret.slice(0, 8), secret: o.secret, createdAt: o.createdAt || null };
      }
    } catch (e) { /* 损坏的密钥记录按未生成处理 */ }
    return null;
  }

  /** 读取本机签名密钥；首次使用时自动生成并保存。 */
  function getSigningKey() {
    const existing = _readKey();
    if (existing) return existing;
    return regenerateSigningKey();
  }

  /** 重新生成签名密钥（旧签名的复核需用旧密钥，界面已提示）。 */
  function regenerateSigningKey() {
    const made = makeKey();
    const ls = _storage();
    if (ls) {
      try { ls.setItem(SIGNING_KEY_STORAGE, JSON.stringify(made)); _memKey = null; return made; }
      catch (e) { /* 存储写入失败则退回会话内密钥 */ }
    }
    _memKey = made;
    return made;
  }

  /** 当前签名密钥标识（未生成时返回空串，不触发生成）。 */
  function signingKeyId() {
    const k = _readKey();
    return k ? k.keyId : '';
  }

  // ------------------------------------------------------------- 纯函数：签名内容
  /**
   * 规范化的签名字段串（唯一事实来源）。
   * 固定字段与顺序，任何一方都能按同样规则复算，避免「算出来对不上」。
   */
  function canonicalManifest(r) {
    const rec = r || {};
    return JSON.stringify({
      tag: SIGN_TAG,
      kind: rec.kind || '',
      material: rec.material || '',
      code: rec.code || '',
      track: rec.track || '',
      version: Number(rec.versionNo) || 0,
      file: rec.fileName || '',
      size: Number(rec.size) || 0,
      sha256: rec.contentSha256 || '',
      algo: rec.algo || '',
      keyId: rec.keyId || '',
      signedAt: rec.signedAt || ''
    });
  }

  /** 注入文件 / 同名签名文件里的可读签名块。 */
  function signatureBlockText(r) {
    const rec = r || {};
    const lines = [
      '════════════ 论文材料数字签名（PVM） ════════════',
      `材料：${rec.material || '—'}`,
      `条目：${rec.kind === 'extra' ? '其他材料' : '材料袋材料'}${rec.code ? '（' + rec.code + '）' : ''}`,
      `版本轨：${rec.trackLabel || rec.track || '—'} · 版本 v${rec.versionNo || '—'}`,
      `文件名：${rec.fileName || '—'}`,
      `原始文件大小：${Number(rec.size) || 0} 字节`,
      `原始文件 SHA-256：${rec.contentSha256 || '—'}`,
      `签名算法：${rec.algo || '—'}`,
      `签名密钥标识：${rec.keyId || '—'}`,
      `签名时间：${rec.signedAt || '—'}`,
      `签名值：${rec.signature || '—'}`,
      '──────── 复核方法 ────────',
      '1) 对未注入签名的原始文件复算 SHA-256，与上行「原始文件 SHA-256」一致，即证明内容未被改动；',
      '2) 用同一签名密钥对上方字段串复算 HMAC-SHA256，与「签名值」一致，即证明签名未被伪造或篡改。',
      '════════════════════════════════════════════════'
    ];
    return lines.join('\n');
  }

  /** 二进制格式无法就地注入时的同名签名文件名。 */
  function sidecarName(fileName) {
    return `${fileName}${SIDECAR_SUFFIX}`;
  }

  /** 签名值短显示（界面徽标 / 提示用）。 */
  function shortSignature(s) {
    return String(s || '').slice(0, 12);
  }

  // ------------------------------------------------------------- 本机签名记录
  let _recCache = null; // 时间线逐行查询签名时避免重复解析 localStorage

  function _readRecords() {
    if (_recCache) return _recCache;
    const ls = _storage();
    if (!ls) { _recCache = {}; return _recCache; }
    let raw = null;
    try { raw = ls.getItem(RECORD_STORAGE); } catch (e) { raw = null; }
    if (!raw) { _recCache = {}; return _recCache; }
    try {
      const o = JSON.parse(raw);
      _recCache = o && typeof o === 'object' ? o : {};
    } catch (e) { _recCache = {}; }
    return _recCache;
  }

  function _writeRecords(obj) {
    _recCache = obj;
    const ls = _storage();
    if (!ls) return;
    try { ls.setItem(RECORD_STORAGE, JSON.stringify(obj)); } catch (e) { /* 配额不足时忽略 */ }
  }

  /** 签名记录的定位键：同一材料的 Word v1 与 PDF v1 各记一条。 */
  function sigRecordKey(kind, key, track, versionNo) {
    return `${kind || ''}#${key || ''}#${track || ''}#${Number(versionNo) || 0}`;
  }

  /** 取某版本的签名记录（没有则返回 null）。 */
  function getSignature(id) {
    const all = _readRecords();
    return all[String(id)] || null;
  }

  /** 记住某版本的签名（用于界面标记「已签名」，超出上限时丢弃最早的记录）。 */
  function rememberSignature(id, rec) {
    const all = _readRecords();
    all[String(id)] = {
      signedAt: rec.signedAt || null,
      signature: rec.signature || '',
      algo: rec.algo || '',
      keyId: rec.keyId || '',
      contentSha256: rec.contentSha256 || '',
      injectMode: rec.injectMode || ''
    };
    const keys = Object.keys(all);
    if (keys.length > MAX_RECORDS) {
      keys
        .sort((a, b) => Date.parse(all[a].signedAt || '') - Date.parse(all[b].signedAt || ''))
        .slice(0, keys.length - MAX_RECORDS)
        .forEach(k => { delete all[k]; });
    }
    _writeRecords(all);
    return all[String(id)];
  }

  // ------------------------------------------------------------- 文件类型判定
  function sniff(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return 'pdf'; // %PDF
    if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4b && [0x03, 0x05, 0x07].includes(b[2])) return 'zip'; // PK..
    return 'binary';
  }

  const DOCX_EXT = /\.(docx|docm|dotx|dotm)$/i;

  // ------------------------------------------------------------- 异步：签名
  /**
   * 计算签名记录。
   * @param {Uint8Array} bytes 原始文件字节（未注入签名）
   * @param {object} info { kind, material, code, track, trackLabel, versionNo, fileName, size }
   */
  async function sign(bytes, info) {
    const contentSha256 = await PVM.sha256Hex(bytes);
    const key = getSigningKey();
    const signedAt = new Date().toISOString();
    const rec = Object.assign({}, info || {}, { contentSha256, signedAt, keyId: key.keyId });
    let signature = '';
    let algo = 'HMAC-SHA256';
    try {
      rec.algo = algo;
      signature = await PVM.hmacSha256Hex(PVM.hexToBytes(key.secret), canonicalManifest(rec));
    } catch (e) {
      // 极少数环境缺少 Web Crypto 的 HMAC：退回无密钥摘要，仍能验证内容完整性
      algo = 'SHA-256';
      rec.algo = algo;
      signature = await PVM.sha256Hex(canonicalManifest(rec));
    }
    rec.signature = signature;
    rec.manifest = canonicalManifest(rec);
    return rec;
  }

  // ------------------------------------------------------------- 注入实现
  /** 按需加载外部脚本（已存在全局变量时直接复用，避免重复下载）。 */
  function loadScript(globalName, url) {
    if (global[globalName]) return Promise.resolve(global[globalName]);
    return new Promise((resolve, reject) => {
      if (typeof document === 'undefined' || !document.createElement) { reject(new Error('当前环境不支持动态加载脚本')); return; }
      const s = document.createElement('script');
      s.src = url;
      s.async = true;
      s.onload = () => (global[globalName] ? resolve(global[globalName]) : reject(new Error('脚本已加载但未暴露全局变量：' + globalName)));
      s.onerror = () => reject(new Error('脚本加载失败（可能被网络或插件拦截）：' + url));
      document.head.appendChild(s);
    });
  }

  /** 宽度计算：CJK 全角按 2 个单位，其余按 1。 */
  function unitWidth(ch) {
    return /[\u1100-\u115F\u2E80-\uA4CF\uA960-\uA97F\uAC00-\uD7A3\uF900-\uFAFF\uFE30-\uFE4F\uFF00-\uFF60\uFFE0-\uFFE6\u3000-\u303F]/.test(ch) ? 2 : 1;
  }

  /** 按显示宽度折行，避免签名块超出画布。 */
  function wrapForWidth(text, maxUnits) {
    const out = [];
    String(text || '').split('\n').forEach(line => {
      let cur = '';
      let w = 0;
      for (const ch of line) {
        const cw = unitWidth(ch);
        if (w + cw > maxUnits && cur) { out.push(cur); cur = ''; w = 0; }
        cur += ch; w += cw;
      }
      out.push(cur);
    });
    return out;
  }

  /** 把签名块渲染成 PNG 图片（用画布绘制，中文不依赖 PDF 内置字体）。 */
  async function renderBlockPng(text, opts) {
    if (typeof document === 'undefined' || !document.createElement) return null;
    const o = opts || {};
    const cssWidth = o.width || 720;
    const fontPx = o.fontPx || 11;
    const lines = wrapForWidth(text, o.maxUnits || 88);
    const lineH = Math.round(fontPx * 1.6);
    const pad = 14;
    const dpr = 2;
    const canvas = document.createElement('canvas');
    if (!canvas.getContext) return null;
    canvas.width = cssWidth * dpr;
    canvas.height = (lines.length * lineH + pad * 2) * dpr;
    const ctx = canvas.getContext('2d');
    if (!ctx) return null;
    ctx.scale(dpr, dpr);
    ctx.fillStyle = '#ffffff';
    ctx.fillRect(0, 0, cssWidth, lines.length * lineH + pad * 2);
    ctx.fillStyle = '#333333';
    ctx.font = `${fontPx}px "Microsoft YaHei", "PingFang SC", "Hiragino Sans GB", "Noto Sans CJK SC", "Source Han Sans SC", sans-serif`;
    ctx.textBaseline = 'top';
    lines.forEach((ln, i) => ctx.fillText(ln, pad, pad + i * lineH));
    const blob = await new Promise(res => { try { canvas.toBlob(res, 'image/png'); } catch (e) { res(null); } });
    if (!blob) return null;
    return new Uint8Array(await blob.arrayBuffer());
  }

  /** PDF：追加签名页（整块中文渲染为图片）+ 写入文档元数据。 */
  async function injectPdf(bytes, rec, blockText) {
    const PDFLib = await loadScript('PDFLib', PDFLIB_CDN);
    const { PDFDocument, StandardFonts, rgb } = PDFLib;
    const doc = await PDFDocument.load(bytes, { ignoreEncryption: true, updateMetadata: false });

    const page = doc.addPage([595.28, 841.89]); // A4 纵向
    const bold = await doc.embedFont(StandardFonts.HelveticaBold);
    const plain = await doc.embedFont(StandardFonts.Helvetica);
    page.drawText('PVM DIGITAL SIGNATURE', { x: 56, y: 786, size: 15, font: bold, color: rgb(0.12, 0.12, 0.12) });
    page.drawText('injected automatically on download', { x: 56, y: 768, size: 8.5, font: plain, color: rgb(0.45, 0.45, 0.45) });

    const png = await renderBlockPng(blockText, { width: 700, fontPx: 11, maxUnits: 86 });
    if (png) {
      const img = await doc.embedPng(png);
      const w = 483;
      const h = w * (img.height / img.width);
      page.drawImage(img, { x: 56, y: 750 - h, width: w, height: h });
    } else {
      page.drawText('signature block see metadata (Subject / Keywords)', { x: 56, y: 736, size: 9, font: plain, color: rgb(0.3, 0.3, 0.3) });
    }

    // 元数据支持中文：pdf-lib 以 UTF-16BE 的 PDFHexString 写入
    try {
      doc.setTitle(`${rec.material || 'PVM'} · ${rec.trackLabel || rec.track || ''} v${rec.versionNo || ''}`);
      doc.setSubject(`PVM 数字签名；原始文件 SHA-256 ${rec.contentSha256}；签名值 ${rec.signature}；算法 ${rec.algo}；密钥标识 ${rec.keyId}；签名时间 ${rec.signedAt}`);
      doc.setKeywords(['PVM', 'digital-signature', rec.track || '', 'v' + (rec.versionNo || ''), rec.keyId || '']);
      doc.setProducer('Thesis Vault · PVM');
      doc.setCreator('Thesis Vault · PVM');
    } catch (e) { /* 元数据写入失败不影响签名页 */ }

    return doc.save({ useObjectStreams: false });
  }

  function docxXmlEscape(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F]/g, '');
  }

  /** Word 段落：灰色小字、左对齐、行距压紧。 */
  function docxParagraph(text) {
    const esc = docxXmlEscape(text);
    return '<w:p><w:pPr><w:spacing w:before="0" w:after="0" w:line="240" w:lineRule="auto"/><w:jc w:val="left"/></w:pPr>'
      + '<w:r><w:rPr><w:color w:val="808080"/><w:sz w:val="16"/><w:szCs w:val="16"/></w:rPr>'
      + `<w:t xml:space="preserve">${esc}</w:t></w:r></w:p>`;
  }

  /** 压缩包（zip / docx / pptx / xlsx）：docx 追加正文签名段，其余在包内加签名文件。 */
  async function injectZip(bytes, fileName, blockText) {
    const JSZip = await loadScript('JSZip', JSZIP_CDN);
    const zip = await JSZip.loadAsync(bytes);
    const docEntry = zip.file('word/document.xml');
    if (docEntry && DOCX_EXT.test(fileName)) {
      const xml = await docEntry.async('string');
      const paras = String(blockText).split('\n').map(docxParagraph).join('');
      let next;
      const sectIdx = xml.lastIndexOf('<w:sectPr');
      if (sectIdx > -1) next = xml.slice(0, sectIdx) + paras + xml.slice(sectIdx);
      else if (xml.includes('</w:body>')) next = xml.replace('</w:body>', paras + '</w:body>');
      else next = xml + paras;
      zip.file('word/document.xml', next);
      return { bytes: await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' }), mode: 'docx' };
    }
    zip.file(ZIP_ENTRY, blockText);
    return { bytes: await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' }), mode: 'zip' };
  }

  /**
   * 把签名块注入文件。
   * @returns {{bytes:Uint8Array, mode:string, reason?:string}}
   */
  async function inject(bytes, fileName, blockText, rec) {
    if (bytes.byteLength > INJECT_MAX_BYTES) {
      return { bytes, mode: 'sidecar', reason: '文件较大，改为随文件附带同名签名文件' };
    }
    const kind = sniff(bytes);
    if (kind === 'binary') return { bytes, mode: 'sidecar', reason: '该格式无法就地注入' };
    try {
      if (kind === 'pdf') {
        const out = await injectPdf(bytes, rec || {}, blockText);
        if (out && out.byteLength) return { bytes: out, mode: 'pdf' };
      } else if (kind === 'zip') {
        const out = await injectZip(bytes, fileName, blockText);
        if (out && out.bytes && out.bytes.byteLength) return { bytes: out.bytes, mode: out.mode };
      }
    } catch (e) {
      return { bytes, mode: 'sidecar', reason: '注入未能完成（' + (e && e.message ? e.message : '未知原因') + '）' };
    }
    return { bytes, mode: 'sidecar', reason: '该格式未能就地注入' };
  }

  /**
   * 一站式：签名 + 注入。
   * @returns {{record:object, bytes:Uint8Array, mode:string, modeLabel:string, sidecar:?{name:string,text:string}, blockText:string}}
   */
  async function signAndInject(bytes, info) {
    const record = await sign(bytes, info);
    const blockText = signatureBlockText(record);
    const injected = await inject(bytes, record.fileName, blockText, record);
    record.injectMode = injected.mode;
    const sidecar = injected.mode === 'sidecar'
      ? { name: sidecarName(record.fileName), text: blockText }
      : null;
    const label = (MODE_LABELS[injected.mode] || MODE_LABELS.sidecar) + (injected.reason ? `（${injected.reason}）` : '');
    return { record, bytes: injected.bytes, mode: injected.mode, modeLabel: label, sidecar, blockText };
  }

  Object.assign(PVM, {
    Signature: {
      SIGN_TAG, SIDECAR_SUFFIX, ZIP_ENTRY, INJECT_MAX_BYTES, MODE_LABELS, RECORD_STORAGE, SIGNING_KEY_STORAGE,
      getSigningKey, regenerateSigningKey, signingKeyId, randomHex,
      canonicalManifest, signatureBlockText, sidecarName, shortSignature, sniff, wrapForWidth, unitWidth,
      sigRecordKey, getSignature, rememberSignature,
      sign, inject, signAndInject, loadScript
    }
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = PVM.Signature;
})(typeof window !== 'undefined' ? window : globalThis);
