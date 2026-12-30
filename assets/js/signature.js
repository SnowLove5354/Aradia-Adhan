/**
 * 下载数字签名模块（PVM.Signature）—— 不可见签名
 * ---------------------------------------------------------------
 * 下载任一版本时自动完成三件事：
 *   1. 对**原始文件字节**计算 SHA-256（内容指纹）；
 *   2. 用本机签名密钥（HMAC-SHA256）对「内容指纹 + 材料 / 版本轨 / 版本 / 时间」等字段串签名；
 *   3. 把签名写进文件内部的**不可见元数据**，让它随文件一起流转，而打开文件看不到任何签名痕迹。
 *
 * 不可见注入位置（按文件真实头部判定，不看扩展名；页面 / 正文 / 像素一律不变）：
 *   · PDF                 → 文档信息字典（/Info 的 Subject / Keywords / Producer），以「增量追加」方式写入：
 *                           原文件字节一个不改，只在文件末尾追加新对象与交叉引用，页数必然不变；
 *   · Word / Excel / PPT  → 包内 docProps/core.xml 的文档属性，word/document.xml 一字不改；
 *   · 其它压缩包（zip…）  → 压缩包「存档注释」（archive comment），成员原样保留、不重压；
 *   · JPEG                → XMP 元数据段（APP1），像素与画质不变；
 *   · PNG                 → iTXt 文本块，像素不变；
 *   · 其余二进制（老式 .doc、.rar、超大文件…）→ 不改动原文件，随文件一起下载
 *     「<文件名>.签名.txt」同名签名文件。
 *
 * 校验口径（拿到文件的人都能复核）：
 *   对**未经签名的原始文件**复算 SHA-256，与签名块中的「原始文件 SHA-256」一致 ⇒ 内容未被改动；
 *   用同一密钥按同一字段串复算 HMAC-SHA256，与「签名值」一致 ⇒ 签名未被伪造 / 篡改。
 *   原始文件可从本平台对应版本的下载记录或数据仓库 history 目录取回。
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
  const INJECT_MAX_BYTES = 48 * 1024 * 1024;      // 超过此大小不再处理，改用同名签名文件
  const JSZIP_CDN = 'https://cdn.jsdelivr.net/npm/jszip@3.10.2/dist/jszip.min.js';
  const CORE_XML = 'docProps/core.xml';
  const XMP_NS = 'http://ns.adobe.com/xap/1.0/';
  const PNG_ITXT_KEYWORD = 'PVM-Signature';

  /** 注入方式 → 中文说明（界面提示用）。 */
  const MODE_LABELS = {
    opc: 'Office 数字证书签名（文件属性「数字签名」标签页可见）',
    pdf: 'PDF 文档信息字典签名（不可见 · 原文件字节零改动）',
    ooxml: 'Office 文档属性签名（不可见）',
    zip: '压缩包注释签名（不可见）',
    jpeg: '图片 XMP 元数据签名（不可见）',
    png: '图片文本块签名（不可见）',
    sidecar: '同名签名文件'
  };

  /** 签名块中的统一说明（与具体格式无关，避免先生成签名块后才知道注入方式的先有鸡后有蛋问题）。 */
  const WRITE_HINT = '注入方式：文件内部不可见元数据（页面 / 正文 / 像素均不变，打开文件看不到签名）';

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

  /** 写进文件元数据 / 同名签名文件里的可读签名块。 */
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
      WRITE_HINT,
      '──────── 复核方法 ────────',
      '1) 对未注入签名的原始文件复算 SHA-256，与上行「原始文件 SHA-256」一致，即证明内容未被改动；',
      '2) 用同一签名密钥对上方字段串复算 HMAC-SHA256，与「签名值」一致，即证明签名未被伪造或篡改；',
      '3) 查看位置：PDF 看「文档属性」，Word/Excel/PPT 看「文件 → 信息 → 属性 → 备注 / 关键字」，压缩包看「存档注释」，图片看 XMP / 文本元数据。',
      '════════════════════════════════════════════════'
    ];
    return lines.join('\n');
  }

  /** 无法写入元数据的二进制格式（老式 .doc、.rar 等）所用的同名签名文件名。 */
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
  /** 按真实文件头判定类型（返回 pdf / zip / jpeg / png / binary）。 */
  function sniff(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (b.length >= 4 && b[0] === 0x25 && b[1] === 0x50 && b[2] === 0x44 && b[3] === 0x46) return 'pdf';  // %PDF
    if (b.length >= 4 && b[0] === 0x50 && b[1] === 0x4B && [0x03, 0x05, 0x07].includes(b[2])) return 'zip'; // PK..
    if (b.length >= 3 && b[0] === 0xFF && b[1] === 0xD8 && b[2] === 0xFF) return 'jpeg';                    // SOI + 标记
    if (b.length >= 8 && b[0] === 0x89 && b[1] === 0x50 && b[2] === 0x4E && b[3] === 0x47
      && b[4] === 0x0D && b[5] === 0x0A && b[6] === 0x1A && b[7] === 0x0A) return 'png';
    return 'binary';
  }

  // ------------------------------------------------------------- 字节 / 文本小工具
  function utf8Encode(s) {
    const str = String(s == null ? '' : s);
    if (typeof TextEncoder === 'function') return new TextEncoder().encode(str);
    const bytes = [];
    for (let i = 0; i < str.length; i++) {
      let c = str.charCodeAt(i);
      if (c < 0x80) bytes.push(c);
      else if (c < 0x800) { bytes.push(0xC0 | (c >> 6), 0x80 | (c & 0x3F)); }
      else { bytes.push(0xE0 | (c >> 12), 0x80 | ((c >> 6) & 0x3F), 0x80 | (c & 0x3F)); }
    }
    return new Uint8Array(bytes);
  }

  /** 文本 / 属性值转义（含控制字符清理），供 XML 类元数据使用。 */
  function xmlEscape(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&apos;')
      .replace(/[\u0000-\u0008\u000B\u000C\u000E-\u001F\u007F]/g, '');
  }

  /** 多行文本压成一行（压缩包注释 / 属性值等单行字段用）。 */
  function oneLine(text) {
    return String(text == null ? '' : text)
      .split('\n')
      .map(s => s.replace(/\s+/g, ' ').trim())
      .filter(Boolean)
      .join(' | ');
  }

  function crcTable() {
    if (crcTable._t) return crcTable._t;
    const t = new Uint32Array(256);
    for (let n = 0; n < 256; n++) {
      let c = n;
      for (let k = 0; k < 8; k++) c = (c & 1) ? (0xEDB88320 ^ (c >>> 1)) : (c >>> 1);
      t[n] = c >>> 0;
    }
    crcTable._t = t;
    return t;
  }

  /** PNG / ZIP 通用 CRC-32（多项式 0xEDB88320）。 */
  function crc32(bytes) {
    const t = crcTable();
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    let c = 0xFFFFFFFF;
    for (let i = 0; i < b.length; i++) c = t[(c ^ b[i]) & 0xFF] ^ (c >>> 8);
    return (c ^ 0xFFFFFFFF) >>> 0;
  }

  function concatBytes(list) {
    const parts = Array.from(list || []).map(p => (p instanceof Uint8Array ? p : new Uint8Array(p || 0)));
    let total = 0;
    parts.forEach(p => { total += p.length; });
    const out = new Uint8Array(total);
    let at = 0;
    parts.forEach(p => { out.set(p, at); at += p.length; });
    return out;
  }

  function u32be(n) {
    return new Uint8Array([(n >>> 24) & 0xFF, (n >>> 16) & 0xFF, (n >>> 8) & 0xFF, n & 0xFF]);
  }

  // ------------------------------------------------------------- 纯函数：Office 文档属性
  /**
   * 把签名写进 OOXML 包内 docProps/core.xml（文档属性，正文不可见）。
   * 只动属性：keywords 追加一行、description 追加签名块、subject 写一句摘要；
   * word/document.xml 等正文部件完全不碰。
   */
  function setCoreXmlSignature(xml, rec, blockText) {
    const r = rec || {};
    const shortLine = `PVM ${SIGN_TAG} · sha256 ${r.contentSha256 || ''} · sig ${r.signature || ''}`
      + ` · algo ${r.algo || ''} · key ${r.keyId || ''} · at ${r.signedAt || ''}`;
    let out = upsertXmlText(String(xml || ''), 'cp:keywords', shortLine, true);
    out = upsertXmlText(out, 'dc:description', blockText, true);
    out = upsertXmlText(out, 'dc:subject', `PVM 数字签名 · ${r.material || ''} · ${r.trackLabel || r.track || ''} v${r.versionNo || ''}`, false);
    return out;
  }

  /**
   * 写入 / 追加 XML 文本元素。
   * 已有值且 append=true 时按分隔符追加，保留原内容；自闭合标签与缺失标签都能处理。
   */
  function upsertXmlText(xml, tag, text, append) {
    const src = String(xml || '');
    const esc = xmlEscape(text);
    const open = new RegExp(`<${tag}([^>]*?)>([\\s\\S]*?)</${tag}>`);
    const selfClosed = new RegExp(`<${tag}([^>]*?)/>`);
    const hit = open.exec(src);
    if (hit) {
      const attrs = hit[1] || '';
      const old = hit[2] || '';
      const next = (append && old.trim())
        ? `${old.trimEnd()} &#124; ${esc}`
        : esc;
      return src.replace(open, `<${tag}${attrs}>${next}</${tag}>`);
    }
    const sc = selfClosed.exec(src);
    if (sc) {
      const attrs = sc[1] || '';
      return src.replace(selfClosed, `<${tag}${attrs}>${esc}</${tag}>`);
    }
    if (src.includes('</cp:coreProperties>')) {
      return src.replace('</cp:coreProperties>', `<${tag}>${esc}</${tag}></cp:coreProperties>`);
    }
    throw new Error('文档属性结构异常：未找到 coreProperties 结束标记');
  }

  // ------------------------------------------------------------- 纯函数：压缩包存档注释
  /**
   * 往压缩包的「存档注释」写入签名：只改目录结束记录（EOCD）的注释字段，
   * 包内所有成员字节原样保留（不重压、不新增成员）。
   */
  function appendZipComment(bytes, text) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const comment = utf8Encode(oneLine(text));
    if (comment.length > 0xFFFF) throw new Error('压缩包注释过长，无法写入');
    if (b.length < 22) throw new Error('压缩包结构异常：长度不足');
    const back = Math.min(b.length, 0xFFFF + 22);
    let eocd = -1;
    for (let i = b.length - 22; i >= b.length - back; i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4B && b[i + 2] === 0x05 && b[i + 3] === 0x06) { eocd = i; break; }
    }
    if (eocd < 0) throw new Error('未找到压缩包目录结束标记');
    const oldLen = b[eocd + 20] | (b[eocd + 21] << 8);
    if (eocd + 22 + oldLen !== b.length) throw new Error('压缩包尾部结构异常（注释位置对不上）');
    const out = new Uint8Array(eocd + 22 + comment.length);
    out.set(b.subarray(0, eocd + 20), 0);
    out[eocd + 20] = comment.length & 0xFF;
    out[eocd + 21] = (comment.length >>> 8) & 0xFF;
    out.set(comment, eocd + 22);
    return out;
  }

  /** 读取压缩包的存档注释（复核 / 自检用）。 */
  function readZipComment(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const back = Math.min(b.length, 0xFFFF + 22);
    for (let i = b.length - 22; i >= b.length - back; i--) {
      if (b[i] === 0x50 && b[i + 1] === 0x4B && b[i + 2] === 0x05 && b[i + 3] === 0x06) {
        const len = b[i + 20] | (b[i + 21] << 8);
        if (len <= 0 || i + 22 + len !== b.length) continue;
        const raw = b.subarray(i + 22, i + 22 + len);
        if (typeof TextDecoder === 'function') return new TextDecoder('utf-8', { fatal: false }).decode(raw);
        return Array.from(raw).map(c => String.fromCharCode(c)).join('');
      }
    }
    return '';
  }

  // ------------------------------------------------------------- 纯函数：PNG 文本块
  /** 组装一个 PNG 数据块（长度 + 类型 + 数据 + CRC）。 */
  function pngChunk(type, data) {
    const t = utf8Encode(type);
    if (t.length !== 4) throw new Error('PNG 块类型必须是 4 个字符');
    const d = data instanceof Uint8Array ? data : new Uint8Array(data || 0);
    const out = new Uint8Array(12 + d.length);
    out.set(u32be(d.length), 0);
    out.set(t, 4);
    out.set(d, 8);
    out.set(u32be(crc32(concatBytes([t, d]))), 8 + d.length);
    return out;
  }

  /** iTXt 块数据：keyword \0 + 压缩标志 + 压缩方法 + 语言标签 \0 + 译名 \0 + UTF-8 文本。 */
  function pngItxtData(keyword, text) {
    const kw = utf8Encode(keyword);
    if (!kw.length || kw.length > 79) throw new Error('PNG 文本关键字长度必须在 1–79 字节之间');
    return concatBytes([
      kw,
      new Uint8Array([0x00, 0x00, 0x00, 0x00, 0x00]),
      utf8Encode(text)
    ]);
  }

  /** 往 PNG 的 IEND 之前插入 iTXt 文本块（像素完全不变）。 */
  function injectPngText(bytes, blockText) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (sniff(b) !== 'png') throw new Error('不是有效的 PNG 文件');
    const iend = b.length - 12;
    if (iend < 8) throw new Error('PNG 结构异常：长度不足');
    if (!(b[iend + 4] === 0x49 && b[iend + 5] === 0x45 && b[iend + 6] === 0x4E && b[iend + 7] === 0x44)) {
      throw new Error('PNG 结构异常：未找到结尾 IEND 块');
    }
    const chunk = pngChunk('iTXt', pngItxtData(PNG_ITXT_KEYWORD, blockText));
    return concatBytes([b.subarray(0, iend), chunk, b.subarray(iend)]);
  }

  /** 从 PNG 里读出我们写入的文本（复核 / 自检用）。 */
  function readPngText(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const decode = u8 => (typeof TextDecoder === 'function'
      ? new TextDecoder('utf-8', { fatal: false }).decode(u8)
      : Array.from(u8).map(c => String.fromCharCode(c)).join(''));
    let at = 8;
    while (at + 12 <= b.length) {
      const len = ((b[at] << 24) >>> 0) + (b[at + 1] << 16) + (b[at + 2] << 8) + b[at + 3];
      const type = String.fromCharCode(b[at + 4], b[at + 5], b[at + 6], b[at + 7]);
      const data = b.subarray(at + 8, at + 8 + len);
      if (type === 'iTXt') {
        // keyword \0 压缩标志(1) 压缩方法(1) 语言标签 \0 译名 \0 文本
        const kwEnd = data.indexOf(0x00);
        let p = kwEnd + 1 + 2;
        p = data.indexOf(0x00, p) + 1;   // 语言标签结束
        p = data.indexOf(0x00, p) + 1;   // 译名结束
        return decode(data.subarray(p));
      }
      if (type === 'tEXt') {
        const zero = data.indexOf(0x00);
        return decode(data.subarray(zero + 1));
      }
      if (type === 'IEND') break;
      at += 12 + len;
    }
    return '';
  }

  // ------------------------------------------------------------- 纯函数：JPEG XMP
  /** 组装 XMP 数据包（UTF-8 XML，字段独立命名空间，避免与图片原有 XMP 冲突）。 */
  function xmpPacket(rec, blockText) {
    const r = rec || {};
    const attrs = [
      ['xmlns:dc', 'http://purl.org/dc/elements/1.1/'],
      ['xmlns:pvm', 'https://thesis-vault.pvm/ns/1.0/'],
      ['pvm:tag', SIGN_TAG],
      ['pvm:material', r.material || ''],
      ['pvm:track', r.track || ''],
      ['pvm:version', String(Number(r.versionNo) || 0)],
      ['pvm:file', r.fileName || ''],
      ['pvm:sha256', r.contentSha256 || ''],
      ['pvm:algo', r.algo || ''],
      ['pvm:keyId', r.keyId || ''],
      ['pvm:signedAt', r.signedAt || ''],
      ['pvm:signature', r.signature || '']
    ].map(kv => `    ${kv[0]}="${xmlEscape(kv[1])}"`).join('\n');
    return '<?xpacket begin="\uFEFF" id="W5M0MpCehiHzreSzNTczkc9d"?>\n'
      + '<x:xmpmeta xmlns:x="adobe:ns:meta/" x:xmptk="Thesis Vault PVM 1">\n'
      + ' <rdf:RDF xmlns:rdf="http://www.w3.org/1999/02/22-rdf-syntax-ns#">\n'
      + '  <rdf:Description rdf:about=""\n' + attrs + '>\n'
      + '   <dc:description><rdf:Alt><rdf:li xml:lang="x-default">'
      + xmlEscape(oneLine(blockText)) + '</rdf:li></rdf:Alt></dc:description>\n'
      + '   <pvm:block>' + xmlEscape(blockText) + '</pvm:block>\n'
      + '  </rdf:Description>\n'
      + ' </rdf:RDF>\n'
      + '</x:xmpmeta>\n'
      + '<?xpacket end="w"?>';
  }

  /** 在 JPEG 的 SOI 之后插入 XMP 段（APP1），像素与画质不变。 */
  function injectJpegXmp(bytes, rec, blockText) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (sniff(b) !== 'jpeg') throw new Error('不是有效的 JPEG 文件');
    const payload = utf8Encode(XMP_NS + '\u0000' + xmpPacket(rec, blockText));
    const segLen = payload.length + 2;                       // 段长度字段含自身 2 字节
    if (segLen > 0xFFFF) throw new Error('图片元数据过长，无法写入 XMP 段');
    const seg = new Uint8Array(4 + payload.length);
    seg[0] = 0xFF; seg[1] = 0xE1;
    seg[2] = (segLen >>> 8) & 0xFF; seg[3] = segLen & 0xFF;
    seg.set(payload, 4);
    return concatBytes([b.subarray(0, 2), seg, b.subarray(2)]);
  }

  /** 从 JPEG 段里读出我们写入的 XMP（复核 / 自检用）。 */
  function readJpegXmp(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    let at = 2;
    while (at + 4 <= b.length && b[at] === 0xFF) {
      if (b[at + 1] === 0xD8 || b[at + 1] === 0x01 || (b[at + 1] >= 0xD0 && b[at + 1] <= 0xD7)) { at += 2; continue; }
      if (b[at + 1] === 0xDA) break;                          // 进入图像数据，不再往后找
      const len = (b[at + 2] << 8) + b[at + 3];
      const payload = b.subarray(at + 4, at + 2 + len);
      if (b[at + 1] === 0xE1) {
        const text = typeof TextDecoder === 'function'
          ? new TextDecoder('utf-8', { fatal: false }).decode(payload)
          : String.fromCharCode.apply(null, payload);
        if (text.indexOf('pvm:signature') >= 0) return text;
      }
      at += 2 + len;
    }
    return '';
  }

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

  // ------------------------------------------- PDF：增量追加式文档信息字典（不可见）
  // 设计要点：**原始字节一个不改**——只在文件末尾追加
  //   ① 一个新的文档信息字典（/Info）对象（保留原有属性并在其后追加签名）；
  //   ② 一张只登记该对象的交叉引用表；
  //   ③ 一个新的 trailer（复制原 trailer 的键，/Prev 指回原交叉引用偏移）。
  // 因此页数、页面内容、字体与图像数据必然一个字节都不变，签名只存在于文档属性中；
  // 也不需要任何外部 PDF 库，离线可用。

  const PDF_WS = [0x00, 0x09, 0x0A, 0x0C, 0x0D, 0x20];

  function pdfIsWs(b) { return PDF_WS.indexOf(b) >= 0; }

  function pdfSkipWs(bytes, i) {
    let j = Number(i) || 0;
    while (j < bytes.length && pdfIsWs(bytes[j])) j++;
    return j;
  }

  function pdfStartsWith(bytes, i, text) {
    const nb = utf8Encode(text);
    if (i < 0 || i + nb.length > bytes.length) return false;
    for (let k = 0; k < nb.length; k++) if (bytes[i + k] !== nb[k]) return false;
    return true;
  }

  /** 从后向前查找 ASCII 关键字（limit 可限定查找结束位置）。 */
  function pdfFindBytes(bytes, needle, limit) {
    const nb = utf8Encode(needle);
    const from = Math.min(bytes.length, limit == null ? bytes.length : limit) - nb.length;
    for (let i = from; i >= 0; i--) {
      let ok = true;
      for (let k = 0; k < nb.length; k++) if (bytes[i + k] !== nb[k]) { ok = false; break; }
      if (ok) return i;
    }
    return -1;
  }

  /** 读取一段十进制数字（startxref / Size / 对象号用）。 */
  function pdfReadNumber(bytes, i) {
    let j = Number(i) || 0, s = '';
    while (j < bytes.length && bytes[j] >= 0x30 && bytes[j] <= 0x39) { s += String.fromCharCode(bytes[j]); j++; }
    return { text: s, end: j };
  }

  /** 字节区间 → 文本（latin1 往返安全，PDF 字典体处理用）。 */
  function pdfText(bytes, a, b) {
    let s = '';
    const end = b == null ? bytes.length : b;
    for (let i = Number(a) || 0; i < end; i++) s += String.fromCharCode(bytes[i]);
    return s;
  }

  /** 文本 → 字节（本项目写入的字典内容都是 ASCII 或已转义内容）。 */
  function pdfBytes(str) {
    const s = String(str == null ? '' : str);
    const out = new Uint8Array(s.length);
    for (let i = 0; i < s.length; i++) out[i] = s.charCodeAt(i) & 0xFF;
    return out;
  }

  function pdfScanLiteralBytes(bytes, i) {
    let depth = 0, j = Number(i) || 0;
    while (j < bytes.length) {
      const c = bytes[j];
      if (c === 0x5C) { j += 2; continue; }
      if (c === 0x28) depth++;
      else if (c === 0x29) { depth--; if (!depth) return j + 1; }
      j++;
    }
    throw new Error('PDF 结构异常：字符串未闭合');
  }

  function pdfScanHexBytes(bytes, i) {
    let j = Number(i) || 0;
    while (j < bytes.length && bytes[j] !== 0x3E) j++;
    if (j >= bytes.length) throw new Error('PDF 结构异常：十六进制串未闭合');
    return j + 1;
  }

  /** 扫描一个 PDF 对象（字典 / 数组 / 串 / 名字 / 数字 / 引用），返回结束下标。 */
  function pdfScanValue(bytes, i) {
    let j = pdfSkipWs(bytes, i);
    const b = bytes[j];
    if (b === 0x3C && bytes[j + 1] === 0x3C) {
      let depth = 0;
      while (j < bytes.length) {
        if (bytes[j] === 0x3C && bytes[j + 1] === 0x3C) { depth++; j += 2; continue; }
        if (bytes[j] === 0x3E && bytes[j + 1] === 0x3E) { depth--; j += 2; if (!depth) return j; continue; }
        if (bytes[j] === 0x28) { j = pdfScanLiteralBytes(bytes, j); continue; }
        if (bytes[j] === 0x3C) { j = pdfScanHexBytes(bytes, j); continue; }
        if (bytes[j] === 0x25) { while (j < bytes.length && bytes[j] !== 0x0A && bytes[j] !== 0x0D) j++; continue; }
        j++;
      }
      throw new Error('PDF 结构异常：字典未闭合');
    }
    if (b === 0x5B) {
      let depth = 0;
      while (j < bytes.length) {
        const c = bytes[j];
        if (c === 0x28) { j = pdfScanLiteralBytes(bytes, j); continue; }
        if (c === 0x3C && bytes[j + 1] !== 0x3C) { j = pdfScanHexBytes(bytes, j); continue; }
        if (c === 0x5B) { depth++; j++; continue; }
        if (c === 0x5D) { depth--; j++; if (!depth) return j; continue; }
        j++;
      }
      throw new Error('PDF 结构异常：数组未闭合');
    }
    if (b === 0x28) return pdfScanLiteralBytes(bytes, j);
    if (b === 0x3C) return pdfScanHexBytes(bytes, j);
    const start = j;
    while (j < bytes.length && !pdfIsWs(bytes[j]) && bytes[j] !== 0x2F && bytes[j] !== 0x3E && bytes[j] !== 0x5D) j++;
    // 数字后面若跟「生成号 R」，整体是一个间接引用（如 7 0 R），需一起吞掉
    if (/^[0-9]+$/.test(pdfText(bytes, start, j))) {
      const gen = pdfReadNumber(bytes, pdfSkipWs(bytes, j));
      if (gen.text) {
        const rAt = pdfSkipWs(bytes, gen.end);
        if (bytes[rAt] === 0x52) return rAt + 1;   // 'R'
      }
    }
    return j;
  }

  /** 文本版值扫描（字典体是文本，键替换时用；与字节版下标一一对应）。 */
  function pdfScanTextValue(s, i) {
    return pdfScanValue(pdfBytes(s), Number(i) || 0);
  }

  /** 读取字典中某键的原始值文本（找不到返回空串）。 */
  function pdfDictValue(dictText, key) {
    const src = String(dictText || '');
    const re = new RegExp('\\/' + key + '(?![A-Za-z0-9])');
    const m = re.exec(src);
    if (!m) return '';
    const at = m.index + m[0].length;
    return src.slice(at, pdfScanTextValue(src, at));
  }

  /** 字典中写入 / 覆盖一个键值，返回新的字典文本。 */
  function pdfDictUpsert(dictText, key, valueText) {
    const src = String(dictText || '');
    const re = new RegExp('\\/' + key + '(?![A-Za-z0-9])');
    const m = re.exec(src);
    if (!m) {
      const close = src.lastIndexOf('>>');
      if (close < 0) throw new Error('PDF 结构异常：字典未闭合');
      return src.slice(0, close) + `/${key} ${valueText} ` + src.slice(close);
    }
    const at = m.index + m[0].length;
    return src.slice(0, m.index) + `/${key} ${valueText}` + src.slice(pdfScanTextValue(src, at));
  }

  /** 从字典中移除若干键（交叉引用流字典的专有键清理用）。 */
  function pdfDictRemove(dictText, keys) {
    let out = String(dictText || '');
    for (const key of keys || []) {
      const re = new RegExp('\\/' + key + '(?![A-Za-z0-9])');
      const m = re.exec(out);
      if (!m) continue;
      const at = m.index + m[0].length;
      out = out.slice(0, m.index) + out.slice(pdfScanTextValue(out, at));
    }
    return out;
  }

  /** PDF 字符串 token 解码为普通文本（兼容括号串与十六进制 UTF-16 串）。 */
  function pdfDecodeString(token) {
    const t = String(token || '').trim();
    if (!t) return '';
    if (t[0] === '(') {
      // 先按 PDF 转义规则还原为原始字节，再判断是否为带 BOM 的 UTF-16BE（中文串常见形态）
      const inner = t.slice(1, t.lastIndexOf(')'));
      const raw = [];
      for (let i = 0; i < inner.length; i++) {
        const c = inner[i];
        if (c === '\\') {
          const m = /^([0-7]{1,3}|n|r|t|b|f|\(|\)|\\)/.exec(inner.slice(i + 1));
          if (m) {
            const e = m[1];
            i += e.length;
            if (e === 'n') raw.push(0x0A);
            else if (e === 'r') raw.push(0x0D);
            else if (e === 't') raw.push(0x09);
            else if (e === 'b') raw.push(0x08);
            else if (e === 'f') raw.push(0x0C);
            else if (/^[0-7]+$/.test(e)) raw.push(parseInt(e, 8) & 0xFF);
            else raw.push(e.charCodeAt(0) & 0xFF);
          }
          continue;
        }
        raw.push(c.charCodeAt(0) & 0xFF);
      }
      if (raw[0] === 0xFE && raw[1] === 0xFF) {
        let s = '';
        for (let i = 2; i + 1 < raw.length; i += 2) s += String.fromCharCode((raw[i] << 8) | raw[i + 1]);
        return s;
      }
      return raw.map(b => String.fromCharCode(b)).join('');
    }
    if (t[0] === '<') {
      const hex = t.slice(1, t.lastIndexOf('>')).replace(/[^0-9A-Fa-f]/g, '');
      const pairs = [];
      for (let i = 0; i + 1 < hex.length; i += 2) pairs.push(parseInt(hex.slice(i, i + 2), 16));
      if (pairs[0] === 0xFE && pairs[1] === 0xFF) {      // 带 BOM 的 UTF-16BE
        let s = '';
        for (let i = 2; i + 1 < pairs.length; i += 2) s += String.fromCharCode((pairs[i] << 8) | pairs[i + 1]);
        return s;
      }
      let s = '';
      for (let i = 0; i < pairs.length; i++) s += String.fromCharCode(pairs[i]);
      return s;
    }
    return '';
  }

  /** PDF 字符串字面量：纯 ASCII 用括号串，含中文等非 ASCII 用 UTF-16BE 十六进制串。 */
  function pdfTextString(text) {
    const s = String(text == null ? '' : text);
    let ascii = s.length > 0;
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      if (c < 0x20 || c > 0x7E) { ascii = false; break; }
    }
    if (ascii) {
      return '(' + s.replace(/\\/g, '\\\\').replace(/\(/g, '\\(').replace(/\)/g, '\\)') + ')';
    }
    let hex = 'FEFF';
    for (let i = 0; i < s.length; i++) {
      const c = s.charCodeAt(i);
      hex += ((c >> 8) & 0xFF).toString(16).padStart(2, '0') + (c & 0xFF).toString(16).padStart(2, '0');
    }
    return '<' + hex.toUpperCase() + '>';
  }

  /** 文件末尾 startxref 指向的偏移（增量更新链的上一环）。 */
  function pdfLastStartXref(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const at = pdfFindBytes(b, 'startxref');
    if (at < 0) throw new Error('PDF 结构异常：未找到 startxref');
    const num = pdfReadNumber(b, pdfSkipWs(b, at + 9));
    if (!num.text) throw new Error('PDF 结构异常：startxref 偏移无法解析');
    return Number(num.text);
  }

  /** 跳过交叉引用表的一条条目（先跳过空白，再按行结束符推进，容忍 CR / LF / CRLF）。 */
  function pdfSkipXrefEntry(bytes, i) {
    let j = pdfSkipWs(bytes, i);
    const from = j;
    while (j < bytes.length && bytes[j] !== 0x0A && bytes[j] !== 0x0D) j++;
    if (j === from) throw new Error('PDF 结构异常：交叉引用条目无法解析');
    if (bytes[j] === 0x0D) j++;
    if (bytes[j] === 0x0A) j++;
    return j;
  }

  /** 解析交叉引用段（传统表或交叉引用流对象），返回 trailer 字典文本。 */
  function pdfReadTrailer(bytes, offset) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (!(offset >= 0 && offset < b.length)) throw new Error('PDF 结构异常：交叉引用偏移越界');
    let i = pdfSkipWs(b, offset);
    if (pdfStartsWith(b, i, 'xref')) {
      i = pdfSkipWs(b, i + 4);
      while (!pdfStartsWith(b, i, 'trailer')) {
        const start = pdfReadNumber(b, i);
        if (!start.text) throw new Error('PDF 结构异常：交叉引用子段无法解析');
        const count = pdfReadNumber(b, pdfSkipWs(b, start.end));
        if (!count.text) throw new Error('PDF 结构异常：交叉引用条目数无法解析');
        let j = count.end;
        for (let n = 0; n < Number(count.text); n++) j = pdfSkipXrefEntry(b, j);
        i = pdfSkipWs(b, j);
      }
      const at = pdfSkipWs(b, i + 7);
      if (!(b[at] === 0x3C && b[at + 1] === 0x3C)) throw new Error('PDF 结构异常：trailer 字典缺失');
      return pdfText(b, at, pdfScanValue(b, at));
    }
    const num = pdfReadNumber(b, i);
    if (!num.text) throw new Error('PDF 结构异常：交叉引用流对象号无法解析');
    const gen = pdfReadNumber(b, pdfSkipWs(b, num.end));
    const at = pdfSkipWs(b, gen.end);
    if (!pdfStartsWith(b, at, 'obj')) throw new Error('PDF 结构异常：交叉引用流缺少 obj 关键字');
    const dictAt = pdfSkipWs(b, at + 3);
    if (!(b[dictAt] === 0x3C && b[dictAt + 1] === 0x3C)) throw new Error('PDF 结构异常：交叉引用流缺少字典');
    return pdfText(b, dictAt, pdfScanValue(b, dictAt));
  }

  /** 在文件里定位某个对象号的字典体（找不到返回空串）。 */
  function pdfObjectDict(bytes, objNum) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    const target = String(Number(objNum));
    for (let i = 0; i + 3 < b.length; i++) {
      if (!(b[i] === 0x6F && b[i + 1] === 0x62 && b[i + 2] === 0x6A)) continue;  // 'obj'
      if (i > 0 && !pdfIsWs(b[i - 1])) continue;                                  // 排除 endobj
      let j = i - 1;
      while (j >= 0 && pdfIsWs(b[j])) j--;
      const genEnd = j + 1;
      while (j >= 0 && b[j] >= 0x30 && b[j] <= 0x39) j--;
      const genStart = j + 1;
      if (genStart >= genEnd) continue;
      while (j >= 0 && pdfIsWs(b[j])) j--;
      const numEnd = j + 1;
      while (j >= 0 && b[j] >= 0x30 && b[j] <= 0x39) j--;
      const numStart = j + 1;
      if (numStart >= numEnd) continue;
      if (pdfText(b, numStart, numEnd) !== target) continue;
      const at = pdfSkipWs(b, i + 3);
      if (!(b[at] === 0x3C && b[at + 1] === 0x3C)) continue;
      return pdfText(b, at, pdfScanValue(b, at));
    }
    return '';
  }

  /**
   * PDF：增量追加式写入文档信息字典（不可见）。
   * 原始字节一个不改，只在文件末尾追加新 /Info 对象 + 交叉引用 + trailer（/Prev 指回原交叉引用）。
   * 页数、页面内容、字体与图像数据必然不变。
   * @returns {Uint8Array}
   */
  function injectPdfMetadata(bytes, rec, blockText) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (pdfText(b, 0, Math.min(5, b.length)).indexOf('%PDF-') !== 0) throw new Error('不是有效的 PDF 文件');
    const prevXref = pdfLastStartXref(b);
    const trailerText = pdfReadTrailer(b, prevXref);
    if (pdfDictValue(trailerText, 'Encrypt').trim()) throw new Error('PDF 已加密，放弃注入');

    const rootRef = pdfDictValue(trailerText, 'Root').trim();
    if (!rootRef) throw new Error('PDF 结构异常：trailer 中缺少 Root');
    const sizeNum = Number((pdfDictValue(trailerText, 'Size').match(/[0-9]+/) || [''])[0]);
    if (!(sizeNum > 0)) throw new Error('PDF 结构异常：trailer 中缺少 Size');

    const r = rec || {};
    let infoDict = '<< >>';
    const infoRef = pdfDictValue(trailerText, 'Info').trim();
    if (infoRef) {
      const infoNum = Number((infoRef.match(/[0-9]+/) || [''])[0]);
      const found = infoNum > 0 ? pdfObjectDict(b, infoNum) : '';
      if (found) infoDict = found;
    }
    infoDict = pdfDictRemove(infoDict, ['Type', 'W', 'Index', 'Filter', 'DecodeParms', 'Length', 'DL']);

    const mark = 'Thesis Vault · PVM（不可见签名）';
    const keywordLine = [
      pdfDecodeString(pdfDictValue(infoDict, 'Keywords')),
      'PVM', SIGN_TAG, 'digital-signature',
      'track:' + (r.track || ''), 'v' + (Number(r.versionNo) || 0),
      'key:' + (r.keyId || ''), 'sha256:' + (r.contentSha256 || ''), 'sig:' + (r.signature || '')
    ].filter(Boolean).join(', ');
    infoDict = pdfDictUpsert(infoDict, 'Keywords', pdfTextString(keywordLine));

    const prevSubject = pdfDecodeString(pdfDictValue(infoDict, 'Subject'));
    infoDict = pdfDictUpsert(infoDict, 'Subject', pdfTextString((prevSubject ? prevSubject + '\n' : '') + (blockText || '')));

    const prevProducer = pdfDecodeString(pdfDictValue(infoDict, 'Producer'));
    infoDict = pdfDictUpsert(infoDict, 'Producer',
      pdfTextString(prevProducer && prevProducer.indexOf(mark) < 0 ? prevProducer + ' | ' + mark : (prevProducer || mark)));

    const prevCreator = pdfDecodeString(pdfDictValue(infoDict, 'Creator'));
    infoDict = pdfDictUpsert(infoDict, 'Creator',
      pdfTextString(prevCreator && prevCreator.indexOf('Thesis Vault') < 0 ? prevCreator + ' | Thesis Vault · PVM' : (prevCreator || 'Thesis Vault · PVM')));

    // 新对象号取原 /Size（即当前最大对象号 + 1，必未被占用）
    const objNum = sizeNum;
    const objBytes = concatBytes([pdfBytes('\n' + objNum + ' 0 obj\n'), pdfBytes(infoDict), pdfBytes('\nendobj\n')]);
    const objOffset = b.length + 1;                     // 开头那个换行之后
    const xrefOffset = objOffset + objBytes.length - 1;

    let trailerDict = pdfDictRemove(trailerText, ['Type', 'W', 'Index', 'Filter', 'DecodeParms', 'Length', 'DL', 'XRefStm']);
    trailerDict = pdfDictUpsert(trailerDict, 'Size', String(objNum + 1));
    trailerDict = pdfDictUpsert(trailerDict, 'Info', objNum + ' 0 R');
    trailerDict = pdfDictUpsert(trailerDict, 'Prev', String(prevXref));

    const pad10 = n => String(n).padStart(10, '0');
    const tail = pdfBytes('xref\n0 1\n0000000000 65535 f \n' + objNum + ' 1\n' + pad10(objOffset) + ' 00000 n \n'
      + 'trailer\n' + trailerDict + '\nstartxref\n' + xrefOffset + '\n%%EOF\n');
    return concatBytes([b, objBytes, tail]);
  }

  /** 读回 PDF 里的签名文本（复核 / 自检用）。 */
  function readPdfSignature(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    try {
      const trailerText = pdfReadTrailer(b, pdfLastStartXref(b));
      const infoRef = pdfDictValue(trailerText, 'Info').trim();
      const num = Number((infoRef.match(/[0-9]+/) || [''])[0]);
      if (!(num > 0)) return '';
      const dict = pdfObjectDict(b, num);
      if (!dict) return '';
      const subject = pdfDecodeString(pdfDictValue(dict, 'Subject'));
      const at = subject.indexOf('论文材料数字签名');
      return at >= 0 ? subject.slice(at) : subject;
    } catch (e) { return ''; }
  }

  /**
   * 压缩包：内含 docProps/core.xml 的 OOXML 包 → 写文档属性（正文不改）；
   * 其它压缩包 → 写存档注释（成员原样保留，不重压）。
   */
  async function injectZipPackage(bytes, rec, blockText) {
    let JSZipLib = null;
    try { JSZipLib = await loadScript('JSZip', JSZIP_CDN); } catch (e) { JSZipLib = null; }
    if (JSZipLib) {
      try {
        const zip = await JSZipLib.loadAsync(bytes);
        const core = zip.file(CORE_XML);
        if (core) {
          const xml = await core.async('string');
          zip.file(CORE_XML, setCoreXmlSignature(xml, rec, blockText));
          const out = await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' });
          if (out && out.byteLength) return { bytes: new Uint8Array(out), mode: 'ooxml' };
        }
      } catch (e) { /* 包结构不标准 → 退回存档注释 */ }
    }
    return { bytes: appendZipComment(bytes, blockText), mode: 'zip' };
  }

  /** 按 UTF-8 字节数截断字符串（不切断多字节字符）。 */
  function truncateUtf8Bytes(s, maxBytes) {
    const enc = new TextEncoder().encode(String(s || ''));
    if (enc.byteLength <= maxBytes) return String(s || '');
    let bytes = 0;
    let out = '';
    for (const ch of String(s)) {
      const n = new TextEncoder().encode(ch).byteLength;
      if (bytes + n > maxBytes) break;
      bytes += n; out += ch;
    }
    return out;
  }

  /**
   * 对可签名的 OOXML（docx/xlsx/pptx 及其宏版本）写入 OPC 真·X.509 数字签名。
   * 成功返回 {bytes, mode:'opc'}；非 OOXML 或缺少依赖/失败时返回 null（交调用方回退）。
   */
  async function tryOpcSignature(bytes, fileName, rec) {
    try {
      if (!PVM.OPC || !PVM.OPC.isSignableOoxml || !PVM.X509 || !PVM.X509.ensureIdentity) return null;
      if (!PVM.OPC.isSignableOoxml(fileName, bytes)) return null;

      // 签名者显示名：优先材料名 + 平台后缀（出现在属性面板「签名者姓名」列），
      // 其次去扩展名文件名；截断防止证书 CN 过长。
      const base = String(fileName || '').replace(/\.[a-z0-9]+$/i, '');
      const rawCn = (rec && (rec.material || rec.materialTitle || rec.title))
        ? `${rec.material || rec.materialTitle || rec.title}（论文版本管理平台）`
        : (base || '论文材料') + '（论文版本管理平台）';
      // X.520 commonName 上限 64 字节，按 UTF-8 字节截断（中文 3 字节/字），保证 DER 合法
      const cn = truncateUtf8Bytes(rawCn.replace(/[<>"/\\|*?:\n\r\t]/g, ' ').replace(/\s+/g, ' ').trim(), 60) || '论文材料数字签名';

      const identity = await PVM.X509.ensureIdentity({ cn, o: '论文版本管理平台' });
      const out = await PVM.OPC.signPackage(bytes, identity, { fileName, cn });
      if (out && out.bytes && out.bytes.byteLength) {
        // 记录签名方式与时间，便于 UI 徽标展示
        if (rec) {
          rec.opcSigned = true;
          rec.opcSignedAt = out.signedAt || new Date().toISOString();
          rec.opcSigner = cn;
        }
        return { bytes: out.bytes, mode: 'opc' };
      }
      return null;
    } catch (e) {
      // OPC 签名失败不致命，回退到文档属性注入
      return null;
    }
  }

  /**
   * 把签名写进文件的不可见元数据。
   * @returns {{bytes:Uint8Array, mode:string, reason?:string}}
   */
  async function inject(bytes, fileName, blockText, rec) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    if (b.byteLength > INJECT_MAX_BYTES) {
      return { bytes: b, mode: 'sidecar', reason: '文件较大，改为随文件附带同名签名文件' };
    }
    const kind = sniff(b);
    try {
      if (kind === 'pdf') {
        const out = injectPdfMetadata(b, rec || {}, blockText);
        if (out && out.byteLength) return { bytes: out, mode: 'pdf' };
      } else if (kind === 'zip') {
        // 优先走 OPC 真·X.509 数字签名（出现在文件属性「数字签名」标签页）
        const opcOut = await tryOpcSignature(b, fileName, rec);
        if (opcOut) return opcOut;
        // 回退：写 docProps/core.xml 文档属性或压缩包注释
        return await injectZipPackage(b, rec || {}, blockText);
      } else if (kind === 'jpeg') {
        return { bytes: injectJpegXmp(b, rec || {}, blockText), mode: 'jpeg' };
      } else if (kind === 'png') {
        return { bytes: injectPngText(b, blockText), mode: 'png' };
      }
    } catch (e) {
      return { bytes: b, mode: 'sidecar', reason: '不可见注入未能完成（' + (e && e.message ? e.message : '未知原因') + '）' };
    }
    return { bytes: b, mode: 'sidecar', reason: '该格式暂不支持不可见注入' };
  }

  /**
   * 一站式：签名 + 不可见注入。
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
      SIGN_TAG, SIDECAR_SUFFIX, INJECT_MAX_BYTES, MODE_LABELS, RECORD_STORAGE, SIGNING_KEY_STORAGE,
      CORE_XML, XMP_NS, PNG_ITXT_KEYWORD, WRITE_HINT,
      getSigningKey, regenerateSigningKey, signingKeyId, randomHex,
      canonicalManifest, signatureBlockText, sidecarName, shortSignature, sniff,
      sigRecordKey, getSignature, rememberSignature,
      utf8Encode, xmlEscape, oneLine, crc32, concatBytes, pngChunk, pngItxtData,
      setCoreXmlSignature, upsertXmlText, appendZipComment, readZipComment,
      injectPngText, readPngText, xmpPacket, injectJpegXmp, readJpegXmp,
      pdfText, pdfBytes, pdfDictValue, pdfDictUpsert, pdfDictRemove, pdfDecodeString, pdfTextString,
      pdfScanValue, pdfLastStartXref, pdfReadTrailer, pdfObjectDict,
      injectPdfMetadata, readPdfSignature, sign, inject, signAndInject, loadScript, tryOpcSignature
    }
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = PVM.Signature;
})(typeof window !== 'undefined' ? window : globalThis);
