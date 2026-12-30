/**
 * 本机 X.509 签名身份模块（PVM.X509）
 * ---------------------------------------------------------------
 * 为 Office（docx / xlsx / pptx）下载时生成「真正的数字证书签名」做支撑，
 * 让签名能出现在 Windows 文件属性 →「数字签名」标签页的「嵌入式签名」里，
 * 与 Word「文件 → 信息 → 保护文档 → 添加数字签名」产生的签名同属 OPC/XML-DSig。
 *
 * 做的事：
 *   · WebCrypto 生成 RSA-2048 密钥对（RSASSA-PKCS1-v1_5 + SHA-256）；
 *   · 手写 ASN.1 DER 编码，生成自签 X.509 v3 证书（CN=签名者姓名 / O / OU / 有效期）；
 *   · 私钥签名、公钥验签；
 *   · 签名身份只保存在使用者本机：浏览器优先 IndexedDB 存「不可导出」私钥，
 *     localStorage 只存证书等公开材料；IndexedDB 不可用（隐私模式 / Node 测试）
 *     才退回 PKCS#8 落本机存储，绝不进入代码、仓库与构建产物。
 *
 * 说明：自签证书不由受信任 CA 签发，Windows 会把签名列出来（签名者 / sha256 / 时间），
 * 但信任状态显示为「无法验证发布者 / 不受信任」——这正是所有自建文档签名的默认状态，
 * 不影响防篡改能力；需要受信任状态时，把自签证书导入本机「受信任的人」即可。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const IDENTITY_STORAGE = 'pvm.x509.identity.v1'; // 证书等公开材料（localStorage）
  const KEYDB_NAME = 'pvm-x509';
  const KEYDB_STORE = 'keys';
  const KEYDB_KEY = 'signer';
  const RSA_BITS = 2048;
  const YEARS_VALID = 10;
  const OID = {
    rsaEncryption: '1.2.840.113549.1.1.1',
    sha256WithRSA: '1.2.840.113549.1.1.11',
    sha256: '2.16.840.1.101.3.4.2.1',
    subjectKeyIdentifier: '2.5.29.14',
    keyUsage: '2.5.29.15',
    basicConstraints: '2.5.29.19',
    extKeyUsage: '2.5.29.37',
    kpCodeSigning: '1.3.6.1.5.5.7.3.3',
    cn: '2.5.4.3',
    o: '2.5.4.10',
    ou: '2.5.4.11'
  };

  function subtle() {
    return (global.crypto || globalThis.crypto).subtle;
  }

  // ============================================================= ASN.1 DER
  function derLen(len) {
    if (len < 0x80) return new Uint8Array([len]);
    const bytes = [];
    let n = len;
    while (n > 0) { bytes.unshift(n & 0xFF); n >>>= 8; }
    return new Uint8Array([0x80 | bytes.length].concat(bytes));
  }

  function derTlv(tag, value) {
    const v = value instanceof Uint8Array ? value : new Uint8Array(value || 0);
    const l = derLen(v.length);
    const out = new Uint8Array(1 + l.length + v.length);
    out[0] = tag;
    out.set(l, 1);
    out.set(v, 1 + l.length);
    return out;
  }

  const derInteger = n => derTlv(0x02, n instanceof Uint8Array ? derPosInt(n) : derEncodeInt(n));
  const derSeq = items => derTlv(0x30, derConcat(items));
  const derSet = items => derTlv(0x31, derConcat(items));
  const derNull = () => new Uint8Array([0x05, 0x00]);
  const derOid = oid => derTlv(0x06, derEncodeOid(oid));
  const derBitString = bytes => derTlv(0x03, derConcat([new Uint8Array([0x00]), bytes])); // unused bits = 0
  const derUtf8String = s => derTlv(0x0C, PVM_SIGNATURE_utf8(s));
  const derPrintableOrUtf8 = s => derTlv(isPrintable(s) ? 0x13 : 0x0C, PVM_SIGNATURE_utf8(s));
  const derUtcTime = d => derTlv(0x17, PVM_SIGNATURE_utf8(derUtcTimeText(d)));
  const derGeneralizedTime = d => derTlv(0x18, PVM_SIGNATURE_utf8(derGeneralizedTimeText(d)));
  const derOctetString = bytes => derTlv(0x04, bytes);
  const derExplicit = (tag, content) => derTlv(0xA0 + tag, content);

  function derConcat(items) {
    const arr = Array.from(items || []).map(i => (i instanceof Uint8Array ? i : new Uint8Array(i)));
    let total = 0;
    arr.forEach(a => { total += a.length; });
    const out = new Uint8Array(total);
    let at = 0;
    arr.forEach(a => { out.set(a, at); at += a.length; });
    return out;
  }

  function derEncodeInt(n) {
    let v = Number(n);
    if (!Number.isFinite(v)) throw new Error('DER 整数无效');
    const bytes = [];
    do { bytes.unshift(v & 0xFF); v = Math.floor(v / 256); } while (v > 0);
    return derPosInt(new Uint8Array(bytes));
  }

  /** 去除前导零，并在最高位为 1 时补 0x00，保证是正数。 */
  function derPosInt(bytes) {
    let b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes);
    let i = 0;
    while (i < b.length - 1 && b[i] === 0) i++;
    b = b.subarray(i);
    if (b[0] & 0x80) {
      const out = new Uint8Array(b.length + 1);
      out[0] = 0x00;
      out.set(b, 1);
      return out;
    }
    return b;
  }

  function derEncodeOid(oid) {
    const parts = String(oid).split('.').map(p => parseInt(p, 10));
    const out = [parts[0] * 40 + parts[1]];
    for (let i = 2; i < parts.length; i++) {
      let v = parts[i];
      const stack = [v & 0x7F];
      v >>>= 7;
      while (v > 0) { stack.push((v & 0x7F) | 0x80); v >>>= 7; }
      while (stack.length) out.push(stack.pop());
    }
    return new Uint8Array(out);
  }

  function isPrintable(s) {
    return /^[A-Za-z0-9 '()+,./:=?-]*$/.test(String(s == null ? '' : s));
  }

  // 若 signature.js 先加载则复用其 UTF-8 编码器，否则本地兜底
  function PVM_SIGNATURE_utf8(s) {
    if (PVM.Signature && typeof PVM.Signature.utf8Encode === 'function') return PVM.Signature.utf8Encode(s);
    return new TextEncoder().encode(String(s == null ? '' : s));
  }

  // UTCTime: YYMMDDHHMMSSZ（年份 < 2050 时 X.509 要求用 UTCTime）
  function derUtcTimeText(d) {
    const p = timeParts(d);
    return `${p.yy}${p.MM}${p.dd}${p.HH}${p.mm}${p.ss}Z`;
  }
  function derGeneralizedTimeText(d) {
    const p = timeParts(d);
    return `${p.yyyy}${p.MM}${p.dd}${p.HH}${p.mm}${p.ss}Z`;
  }
  function timeParts(d) {
    const x = n => String(n).padStart(2, '0');
    return {
      yyyy: String(d.getUTCFullYear()),
      yy: String(d.getUTCFullYear() % 100).padStart(2, '0'),
      MM: x(d.getUTCMonth() + 1), dd: x(d.getUTCDate()),
      HH: x(d.getUTCHours()), mm: x(d.getUTCMinutes()), ss: x(d.getUTCSeconds())
    };
  }

  /** X.500 Name（CN / O / OU）。 */
  function derName(rdns) {
    const r = rdns || {};
    const attrs = [];
    if (r.cn) attrs.push(attrSeq(OID.cn, derPrintableOrUtf8(r.cn)));
    if (r.o) attrs.push(attrSeq(OID.o, derPrintableOrUtf8(r.o)));
    if (r.ou) attrs.push(attrSeq(OID.ou, derPrintableOrUtf8(r.ou)));
    return derSeq(attrs);
    function attrSeq(type, valDer) {
      return derSet([derSeq([derOid(type), valDer])]);
    }
  }

  function algId(oid) {
    return derSeq([derOid(oid), derNull()]);
  }

  function extValidity(notBefore, notAfter) {
    // 覆盖 2050 年时结束时间用 GeneralizedTime
    return derSeq([derUtcTime(notBefore), derGeneralizedTime(notAfter)]);
  }

  function derExtensions(spkiBytes) {
    // subjectKeyIdentifier = 公钥 BIT STRING 内容（即 SPKI 去掉封装后的 subjectPublicKey 位串）
    // 简化：直接对 SPKI 做 SHA-1 作为 SKI（RFC 5280 method 1），一致性好、无需二次解析。
    // 为保持纯函数可测，SKI 由调用方传入或在此同步不可得 → 采用外部传入。
    throw new Error('internal: use buildExtensions');
  }

  function extCritical(oidDer, critical, value) {
    const items = [oidDer, derBoolean(critical), derOctetString(value)];
    return derSeq(items);
  }
  function derBoolean(v) { return derTlv(0x01, new Uint8Array([v ? 0xFF : 0x00])); }

  function buildExtensions(ski) {
    // 1) subjectKeyIdentifier（非关键）：OCTET STRING(OCTET STRING(KEYID))
    const skiExt = derSeq([
      derOid(OID.subjectKeyIdentifier),
      derOctetString(derOctetString(ski))
    ]);
    // 2) keyUsage（关键）：digitalSignature(0) | nonRepudiation(1) → bit 0,1 = 0b11000000 = C0
    const kuBits = new Uint8Array([0xC0]);
    const kuExt = derSeq([
      derOid(OID.keyUsage),
      derBoolean(true),
      derOctetString(derBitString(kuBits))
    ]);
    // 3) extKeyUsage（非关键）：codeSigning
    const ekuExt = derSeq([
      derOid(OID.extKeyUsage),
      derOctetString(derSeq([derOid(OID.kpCodeSigning)]))
    ]);
    // 4) basicConstraints（关键，非 CA）：SEQUENCE { cA BOOLEAN FALSE(默认，省略) }
    const bcExt = derSeq([
      derOid(OID.basicConstraints),
      derBoolean(true),
      derOctetString(derSeq([]))
    ]);
    return derSeq([skiExt, kuExt, ekuExt, bcExt]);
  }

  /** 生成一个正的证书序列号（随机 16 字节，最高位清零）。 */
  function randomSerial() {
    const s = new Uint8Array(16);
    (global.crypto || globalThis.crypto).getRandomValues(s);
    s[0] &= 0x7F;
    s[0] |= 0x40;
    return s;
  }

  // ============================================================= 证书生成
  /**
   * 生成自签 X.509 证书。
   * @param {CryptoKey} publicKey WebCrypto 公钥（可导出）
   * @param {CryptoKey} privateKey 对应私钥
   * @param {{cn:string,o?:string,ou?:string,serial?:Uint8Array,notBefore?:Date,notAfter?:Date}} subj
   * @returns {Promise<{der:Uint8Array, base64:string, serialHex:string, skiHex:string, notBefore:string, notAfter:string, subject:object}>}
   */
  async function createSelfSignedCertificate(publicKey, privateKey, subj) {
    const spkiRaw = new Uint8Array(await subtle().exportKey('spki', publicKey));
    const ski = new Uint8Array(await subtle().digest('SHA-1', spkiRaw));
    const serial = subj.serial || randomSerial();
    const notBefore = subj.notBefore || new Date(Date.now() - 5 * 60 * 1000);
    const notAfter = subj.notAfter || new Date(Date.now() + YEARS_VALID * 365 * 24 * 60 * 60 * 1000);
    const subjectName = { cn: subj.cn, o: subj.o || 'Thesis Vault PVM', ou: subj.ou || '本机文档签名' };

    const spki = spkiRaw; // exportKey('spki') 本身就是完整 SubjectPublicKeyInfo
    const tbs = derSeq([
      derExplicit(0, derInteger(2)),                                   // [0] version v3
      derInteger(derPosInt(serial)),                                  // serialNumber
      algId(OID.sha256WithRSA),                                       // signature
      derName(subjectName),                                           // issuer（自签=主体）
      extValidity(notBefore, notAfter),                               // validity
      derName(subjectName),                                           // subject
      spki,                                                           // subjectPublicKeyInfo
      derExplicit(3, buildExtensions(ski))                            // [3] extensions
    ]);

    const sigRaw = new Uint8Array(await subtle().sign('RSASSA-PKCS1-v1_5', privateKey, tbs));
    const cert = derSeq([
      tbs,
      algId(OID.sha256WithRSA),
      derBitString(sigRaw)
    ]);

    return {
      der: cert,
      base64: toBase64(cert),
      serialHex: PVM.toHex ? PVM.toHex(derPosInt(serial)) : hex(derPosInt(serial)),
      skiHex: hex(ski),
      thumbprint256: hex(new Uint8Array(await subtle().digest('SHA-256', cert))),
      notBefore: notBefore.toISOString(),
      notAfter: notAfter.toISOString(),
      subject: subjectName
    };
  }

  // ============================================================= 密钥与身份
  async function generateKeyPair(extractable) {
    return subtle().generateKey(
      { name: 'RSASSA-PKCS1-v1_5', modulusLength: RSA_BITS, publicExponent: new Uint8Array([1, 0, 1]), hash: 'SHA-256' },
      !!extractable,
      ['sign', 'verify']
    );
  }

  function idbAvailable() {
    try { return typeof indexedDB !== 'undefined' && indexedDB && typeof indexedDB.open === 'function'; }
    catch (e) { return false; }
  }

  function idbOpen() {
    return new Promise((resolve, reject) => {
      if (!idbAvailable()) { reject(new Error('no-indexeddb')); return; }
      const req = indexedDB.open(KEYDB_NAME, 1);
      req.onupgradeneeded = () => {
        if (!req.result.objectStoreNames.contains(KEYDB_STORE)) req.result.createObjectStore(KEYDB_STORE);
      };
      req.onsuccess = () => resolve(req.result);
      req.onerror = () => reject(req.error || new Error('indexedDB 打开失败'));
    });
  }
  function idbPut(db, value) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(KEYDB_STORE, 'readwrite');
      tx.objectStore(KEYDB_STORE).put(value, KEYDB_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }
  function idbGet(db) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(KEYDB_STORE, 'readonly');
      const rq = tx.objectStore(KEYDB_STORE).get(KEYDB_KEY);
      rq.onsuccess = () => resolve(rq.result || null);
      rq.onerror = () => reject(rq.error);
    });
  }
  function idbDelete(db) {
    return new Promise((resolve, reject) => {
      const tx = db.transaction(KEYDB_STORE, 'readwrite');
      tx.objectStore(KEYDB_STORE).delete(KEYDB_KEY);
      tx.oncomplete = () => resolve();
      tx.onerror = () => reject(tx.error);
    });
  }

  function ls() {
    try {
      const s = global.localStorage;
      return s && typeof s.getItem === 'function' ? s : null;
    } catch (e) { return null; }
  }
  function readPublicIdentity() {
    const store = ls();
    if (!store) return null;
    let raw = null;
    try { raw = store.getItem(IDENTITY_STORAGE); } catch (e) { raw = null; }
    if (!raw) return null;
    try { const o = JSON.parse(raw); return (o && o.certBase64) ? o : null; } catch (e) { return null; }
  }
  function writePublicIdentity(o) {
    const store = ls();
    if (store) { try { store.setItem(IDENTITY_STORAGE, JSON.stringify(o)); } catch (e) { /* 配额满忽略 */ } }
  }
  function clearPublicIdentity() {
    const store = ls();
    if (store) { try { store.removeItem(IDENTITY_STORAGE); } catch (e) { /* ignore */ } }
  }

  let _memKeyPair = null; // 无任何持久化时的会话内密钥

  /**
   * 取得（必要时新建）本机签名身份。
   * @param {{cn?:string,o?:string,ou?:string,force?:boolean}} opts
   */
  async function ensureIdentity(opts) {
    const opt = opts || {};
    const existing = opt.force ? null : await getIdentity(false);
    if (existing) return existing;

    const cn = (opt.cn || '').trim() || defaultCn();
    // 只有确实能用 IndexedDB 存放「不可导出」私钥时才生成不可导出密钥；
    // 否则要走 PKCS#8 本机存储，密钥必须可导出。
    const useIdb = idbAvailable();
    const keyPair = await generateKeyPair(!useIdb);
    const cert = await createSelfSignedCertificate(keyPair.publicKey, keyPair.privateKey, { cn, o: opt.o, ou: opt.ou });

    const identity = {
      cn,
      o: cert.subject.o,
      ou: cert.subject.ou,
      certBase64: cert.base64,
      serialHex: cert.serialHex,
      skiHex: cert.skiHex,
      thumbprint256: cert.thumbprint256,
      notBefore: cert.notBefore,
      notAfter: cert.notAfter,
      createdAt: new Date().toISOString(),
      storage: ''
    };

    // 私钥优先存 IndexedDB（不可导出）；失败才退回 PKCS#8 本机存储
    let stored = false;
    if (idbAvailable()) {
      try {
        const db = await idbOpen();
        await idbPut(db, keyPair.privateKey);
        try { db.close(); } catch (e) { /* ignore */ }
        identity.storage = 'indexeddb';
        stored = true;
      } catch (e) { stored = false; }
    }
    if (!stored) {
      // 无法用 IndexedDB：私钥以 PKCS#8 存进本机 localStorage（仅本机，不进仓库），
      // 同时保留在会话里，保证本次下载的签名与证书公钥配对。
      const pkcs8 = new Uint8Array(await subtle().exportKey('pkcs8', keyPair.privateKey));
      identity.pkcs8Base64 = toBase64(pkcs8);
      identity.storage = 'localstorage';
      _memKeyPair = keyPair;
    }

    writePublicIdentity(identity);
    return identity;
  }

  /** 默认签名者姓名：论文元数据里没有时用机器占位名。 */
  function defaultCn() {
    try {
      const platformAgent = (global.navigator && global.navigator.userAgent) ? '' : '';
      return '论文材料签名（本机）';
    } catch (e) { return '论文材料签名（本机）'; }
  }

  /**
   * 读取当前签名身份（返回公开材料 + 可用私钥）。不存在返回 null。
   */
  async function getIdentity(withPrivateKey) {
    const pub = readPublicIdentity();
    if (!pub) {
      if (withPrivateKey && _memKeyPair) return wrapMem(_memKeyPair, 'memory');
      return null;
    }
    let privateKey = null;
    let storage = pub.storage || '';

    // 1) IndexedDB 不可导出私钥
    if (pub.storage === 'indexeddb' && idbAvailable()) {
      try {
        const db = await idbOpen();
        privateKey = await idbGet(db);
        try { db.close(); } catch (e) { /* ignore */ }
      } catch (e) { privateKey = null; }
    }
    // 2) 退回 PKCS#8
    if (!privateKey && pub.pkcs8Base64) {
      try {
        privateKey = await subtle().importKey(
          'pkcs8', fromBase64(pub.pkcs8Base64),
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['sign']
        );
      } catch (e) { privateKey = null; }
    }
    // 3) 会话内
    if (!privateKey && _memKeyPair) { privateKey = _memKeyPair.privateKey; storage = storage || 'memory'; }

    if (withPrivateKey && !privateKey) return null;
    return {
      cn: pub.cn, o: pub.o, ou: pub.ou,
      certBase64: pub.certBase64, serialHex: pub.serialHex, skiHex: pub.skiHex,
      thumbprint256: pub.thumbprint256, notBefore: pub.notBefore, notAfter: pub.notAfter,
      createdAt: pub.createdAt, storage,
      privateKey,
      async getPublicKey() {
        return subtle().importKey(
          'spki', extractSpkiFromCert(this.certBase64),
          { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']
        );
      }
    };
  }

  function wrapMem(kp, storage) {
    const pub = readPublicIdentity() || {};
    return Object.assign({}, pub, { storage, privateKey: kp.privateKey });
  }

  /** 重新生成签名身份（旧证书签名的文件仍可用旧证书验证，只是新下载换新身份）。 */
  async function regenerateIdentity(opts) {
    // 清掉旧私钥
    if (idbAvailable()) {
      try { const db = await idbOpen(); await idbDelete(db); try { db.close(); } catch (e) {} } catch (e) { /* ignore */ }
    }
    _memKeyPair = null;
    clearPublicIdentity();
    return ensureIdentity(Object.assign({ force: true }, opts || {}));
  }

  /** 仅取签名者姓名等公开信息（不触发私钥读取，界面用）。 */
  function identityInfo() {
    return readPublicIdentity();
  }

  /** 用当前私钥对数据做 RSA-SHA256 签名，返回原始签名字节。 */
  async function signBytes(data) {
    const id = await getIdentity(true);
    if (!id || !id.privateKey) throw new Error('尚未生成签名证书或私钥不可用');
    const msg = data instanceof Uint8Array ? data : new Uint8Array(data);
    return new Uint8Array(await subtle().sign('RSASSA-PKCS1-v1_5', id.privateKey, msg));
  }

  /** 用证书公钥验签（拿到文件的人可离线复核）。 */
  async function verifyBytes(data, signature, certBase64) {
    try {
      const spkiDer = extractSpkiFromCert(certBase64);
      const pub = await subtle().importKey('spki', spkiDer, { name: 'RSASSA-PKCS1-v1_5', hash: 'SHA-256' }, false, ['verify']);
      const sig = signature instanceof Uint8Array ? signature : new Uint8Array(signature);
      const msg = data instanceof Uint8Array ? data : new Uint8Array(data);
      return await subtle().verify('RSASSA-PKCS1-v1_5', pub, sig, msg);
    } catch (e) { return false; }
  }

  // ============================================================= 证书解析（取 SPKI）
  /**
   * 极简 DER 遍历：从 X.509 Certificate → tbsCertificate → subjectPublicKeyInfo
   * 取出公钥 SPKI 字节，用于验签，不依赖完整 ASN.1 库。
   */
  function extractSpkiFromCert(certBase64) {
    const der = fromBase64(certBase64);
    const cert = derParse(der, 0);                 // Certificate SEQUENCE
    const tbs = derChild(cert, 0);                 // tbsCertificate
    const hasVersion = derChild(tbs, 0).tag === 0xA0;
    // 含 [0] version 时：version=0 serial=1 sig=2 issuer=3 validity=4 subject=5 SPKI=6
    // 不含 version 时整体前移一位，SPKI=5
    const spkiIndex = hasVersion ? 6 : 5;
    return derChild(tbs, spkiIndex).raw;
  }

  /**
   * 解析一个 TLV，返回 {tag, headerLen, content, raw}，所有字段都是**相对自身 content**
   * 的视图，便于在任意子 TLV 上直接顺序遍历子元素。
   */
  function derParse(buf, pos) {
    const start = pos || 0;
    const tag = buf[start];
    let p = start + 1;
    const first = buf[p];
    p++;
    let len = first;
    if (first & 0x80) {
      const n = first & 0x7F;
      len = 0;
      for (let i = 0; i < n; i++) len = (len << 8) | buf[p + i];
      p += n;
    }
    const headerLen = p - start;
    return { tag, headerLen, contentLen: len, content: buf.subarray(p, p + len), raw: buf.subarray(start, p + len) };
  }

  /** 取某 TLV 内容中的第 n 个直接子 TLV（坐标全部相对该 content）。 */
  function derChild(tlv, n) {
    const buf = tlv.content;
    let p = 0;
    let idx = 0;
    while (p < buf.length) {
      const c = derParse(buf, p);
      if (idx === n) return c;
      p += c.raw.length;
      idx++;
    }
    throw new Error('DER 子元素越界：' + n);
  }

  // ============================================================= base64 / hex
  function toBase64(bytes) { return PVM.bytesToBase64(bytes); }
  function fromBase64(b64) { return PVM.base64ToBytes(b64); }
  function hex(bytes) {
    let s = '';
    for (let i = 0; i < bytes.length; i++) s += bytes[i].toString(16).padStart(2, '0');
    return s;
  }

  Object.assign(PVM, {
    X509: {
      OID, RSA_BITS, IDENTITY_STORAGE,
      // DER 纯函数（供测试）
      der: {
        tlv: derTlv, seq: derSeq, set: derSet, integer: derInteger, oid: derOid,
        bitString: derBitString, octetString: derOctetString, utf8: derUtf8String,
        utcTime: derUtcTime, generalizedTime: derGeneralizedTime, name: derName,
        algId, buildExtensions, derPosInt, derEncodeOid, parse: derParse, child: derChild,
        extractSpkiFromCert
      },
      createSelfSignedCertificate, generateKeyPair,
      ensureIdentity, getIdentity, regenerateIdentity, identityInfo,
      signBytes, verifyBytes,
      toBase64, fromBase64
    }
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = PVM.X509;
})(typeof window !== 'undefined' ? window : globalThis);
