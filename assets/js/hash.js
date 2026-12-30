/**
 * 编码、哈希与通用格式化工具。
 * - SHA-1 使用浏览器原生 crypto.subtle（Node 18+ / 现代浏览器均支持）。
 * - gitBlobSha 与 GitHub 为文件生成的 blob SHA 一致：SHA-1("blob " + 字节数 + NUL + 文件字节)。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const hasBuffer = typeof Buffer !== 'undefined' && typeof Buffer.from === 'function';

  function bytesToBase64(bytes) {
    if (hasBuffer) {
      return Buffer.from(bytes).toString('base64');
    }
    let binary = '';
    const chunkSize = 0x8000;
    for (let i = 0; i < bytes.length; i += chunkSize) {
      binary += String.fromCharCode.apply(null, bytes.subarray(i, i + chunkSize));
    }
    return global.btoa(binary);
  }

  function base64ToBytes(base64) {
    const clean = base64.replace(/\s+/g, '');
    if (hasBuffer) {
      return new Uint8Array(Buffer.from(clean, 'base64'));
    }
    const binary = global.atob(clean);
    const len = binary.length;
    const bytes = new Uint8Array(len);
    for (let i = 0; i < len; i++) bytes[i] = binary.charCodeAt(i);
    return bytes;
  }

  async function readFileBytes(file) {
    return new Uint8Array(await file.arrayBuffer());
  }

  async function sha1Hex(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const subtle = (global.crypto || globalThis.crypto).subtle;
    const digest = await subtle.digest('SHA-1', bytes);
    return Array.from(new Uint8Array(digest))
      .map(b => b.toString(16).padStart(2, '0'))
      .join('');
  }

  /** 字节数组 → 小写十六进制字符串。 */
  function toHex(bytes) {
    const arr = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let out = '';
    for (let i = 0; i < arr.length; i++) out += arr[i].toString(16).padStart(2, '0');
    return out;
  }

  /** 十六进制字符串 → 字节数组（长度奇数时忽略末尾半字节）。 */
  function hexToBytes(hex) {
    const clean = String(hex || '').replace(/[^0-9a-fA-F]/g, '');
    const len = clean.length - (clean.length % 2);
    const out = new Uint8Array(len / 2);
    for (let i = 0; i < len; i += 2) out[i / 2] = parseInt(clean.slice(i, i + 2), 16);
    return out;
  }

  /** SHA-256 十六进制摘要，用于给文件内容做指纹。 */
  async function sha256Hex(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const subtle = (global.crypto || globalThis.crypto).subtle;
    const digest = await subtle.digest('SHA-256', bytes);
    return toHex(new Uint8Array(digest));
  }

  /**
   * HMAC-SHA256 十六进制签名。
   * @param {Uint8Array|ArrayBuffer} keyBytes 原始密钥字节
   * @param {Uint8Array|ArrayBuffer|string} data 待签名数据（字符串按 UTF-8 编码）
   */
  async function hmacSha256Hex(keyBytes, data) {
    const subtle = (global.crypto || globalThis.crypto).subtle;
    const key = keyBytes instanceof Uint8Array ? keyBytes : new Uint8Array(keyBytes);
    const msg = typeof data === 'string' ? new TextEncoder().encode(data)
      : (data instanceof Uint8Array ? data : new Uint8Array(data));
    const cryptoKey = await subtle.importKey('raw', key, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    const sig = await subtle.sign('HMAC', cryptoKey, msg);
    return toHex(new Uint8Array(sig));
  }

  /** 计算与 GitHub blob 对象一致的 SHA-1，用于和 API 返回的 blob.sha 交叉校验。 */
  async function gitBlobSha(data) {
    const bytes = data instanceof Uint8Array ? data : new Uint8Array(data);
    const head = new TextEncoder().encode(`blob ${bytes.byteLength}\0`);
    const merged = new Uint8Array(head.length + bytes.byteLength);
    merged.set(head, 0);
    merged.set(bytes, head.length);
    return sha1Hex(merged);
  }

  const shortSha = (sha, n) => String(sha || '').slice(0, n || 7);

  /** 恒定时间字节比较，避免比较过程中的时序差异。长度不一致直接判否。 */
  function bytesEqual(a, b) {
    const x = a instanceof Uint8Array ? a : new Uint8Array(a);
    const y = b instanceof Uint8Array ? b : new Uint8Array(b);
    if (x.length !== y.length) return false;
    let diff = 0;
    for (let i = 0; i < x.length; i++) diff |= x[i] ^ y[i];
    return diff === 0;
  }

  function formatBytes(bytes) {
    const n = Number(bytes);
    if (!Number.isFinite(n) || n < 0) return '—';
    if (n === 0) return '0 B';
    const units = ['B', 'KB', 'MB', 'GB'];
    const i = Math.min(units.length - 1, Math.floor(Math.log(n) / Math.log(1024)));
    return `${(n / Math.pow(1024, i)).toFixed(i === 0 ? 0 : 1)} ${units[i]}`;
  }

  function formatDate(iso) {
    if (!iso) return '—';
    const d = new Date(iso);
    if (Number.isNaN(d.getTime())) return String(iso);
    const p = x => String(x).padStart(2, '0');
    return `${d.getFullYear()}-${p(d.getMonth() + 1)}-${p(d.getDate())} ${p(d.getHours())}:${p(d.getMinutes())}`;
  }

  function todayStr() {
    return formatDate(new Date()).slice(0, 10);
  }

  function escapeHtml(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function triggerDownload(blobOrBytes, fileName) {
    const blob = blobOrBytes instanceof Blob
      ? blobOrBytes
      : new Blob([blobOrBytes instanceof Uint8Array ? blobOrBytes : new Uint8Array(blobOrBytes)]);
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = fileName;
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(() => URL.revokeObjectURL(url), 4000);
  }

  Object.assign(PVM, {
    bytesToBase64, base64ToBytes, readFileBytes,
    toHex, hexToBytes, sha1Hex, sha256Hex, hmacSha256Hex, gitBlobSha, shortSha, bytesEqual,
    formatBytes, formatDate, todayStr, escapeHtml, triggerDownload
  });

  if (typeof module !== 'undefined' && module.exports) {
    module.exports = {
      bytesToBase64, base64ToBytes, sha1Hex, sha256Hex, hmacSha256Hex, toHex, hexToBytes,
      gitBlobSha, bytesEqual, shortSha, formatBytes, formatDate, escapeHtml
    };
  }
})(typeof window !== 'undefined' ? window : globalThis);
