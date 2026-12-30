/**
 * OPC 数字签名核验模块（PVM.Verify）—— 纯本机验签，不上传任何数据
 * ---------------------------------------------------------------
 * 把平台下载的 Office 文件（docx / xlsx / pptx / docm / pptm…）拖进「签名核验」页，
 * 在浏览器里就地解包复核，得到与 Windows 文件属性「数字签名」标签页、Word
 * 「签名详细信息」同一套结论：签名者是谁、签名时间、摘要算法、内容有没有被改动。
 *
 * 核验步骤（对齐 ECMA-376 §13 / W3C XML-DSig）：
 *   1) 定位签名部件：_xmlsignatures/origin.sigs → _xmlsignatures/_rels/origin.sigs.rels → sig1.xml
 *   2) 用签名部件内嵌的 X.509 证书公钥，验 SignedInfo 的 RSA-SHA256 签名值
 *   3) 逐条重算 Manifest 中各 Reference 的摘要：
 *        · 内容部件：原始部件字节直接 SHA-256
 *        · 关系部件：按 RelationshipTransform 的 SourceId 选出关系，规范化后 SHA-256
 *        · Object 引用（URI 以 # 开头）：Object 元素字节 SHA-256
 *   4) 比对包内未被签名覆盖的部件，提示可能被追加的内容
 *
 * 判定口径：摘要一致 = 内容未被改动，与证书是否被系统信任无关。自签证书未装入
 * 系统受信任根时，Windows 显示「无法验证发布者」属正常，不影响防篡改结论。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const ORIGIN_PATH = '_xmlsignatures/origin.sigs';
  const ORIGIN_RELS_PATH = '_xmlsignatures/_rels/origin.sigs.rels';
  const SIGS_PREFIX = '_xmlsignatures/';
  const CONTENT_TYPES_PATH = '[Content_Types].xml';
  const SIG_REL_SUFFIX = 'digital-signature/signature';
  const REL_TRANSFORM = 'RelationshipTransform';
  const C14N_ALGO = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';

  const OID_IN_NAME = { '2.5.4.3': 'cn', '2.5.4.10': 'o', '2.5.4.11': 'ou', '2.5.4.6': 'c', '2.5.4.7': 'l', '2.5.4.8': 'st' };

  function getJSZip() {
    if (PVM.__jszip) return PVM.__jszip;
    if (typeof require === 'function') { try { return require('jszip'); } catch (e) { /* fallthrough */ } }
    if (global.JSZip) return global.JSZip;
    throw new Error('未加载 JSZip，无法解包核验');
  }

  function toBytes(x) { return x instanceof Uint8Array ? x : new Uint8Array(x || 0); }
  function utf8(bytes) { return new TextDecoder('utf-8').decode(toBytes(bytes)); }
  function textBytes(s) { return new TextEncoder().encode(String(s == null ? '' : s)); }
  function subtle() { return (global.crypto || globalThis.crypto).subtle; }

  async function sha256B64(bytes) {
    const d = await subtle().digest('SHA-256', toBytes(bytes));
    return PVM.bytesToBase64(new Uint8Array(d));
  }

  // ------------------------------------------------------------- XML 片段定位
  // 只做"元素级"取用，不引入 DOM 依赖，浏览器与 Node 测试环境都能跑。
  function elementAt(xml, start, localName) {
    const gt = xml.indexOf('>', start);
    if (gt < 0) return null;
    if (xml[gt - 1] === '/') return { xml: xml.slice(start, gt + 1), start: start, end: gt + 1, selfClosed: true };
    const closeRe = new RegExp('</(?:[A-Za-z_][\\w.-]*:)?' + localName + '\\s*>');
    const cm = closeRe.exec(xml.slice(gt + 1));
    if (!cm) return null;
    const end = gt + 1 + cm.index + cm[0].length;
    return { xml: xml.slice(start, end), start: start, end: end, selfClosed: false };
  }

  function elementXml(xml, localName) {
    const re = new RegExp('<(?:[A-Za-z_][\\w.-]*:)?' + localName + '(?=[\\s/>])');
    const m = re.exec(xml);
    if (!m) return null;
    return elementAt(xml, m.index, localName);
  }

  function elementsOf(xml, localName) {
    const out = [];
    const re = new RegExp('<(?:[A-Za-z_][\\w.-]*:)?' + localName + '(?=[\\s/>])', 'g');
    let m;
    while ((m = re.exec(xml))) {
      const el = elementAt(xml, m.index, localName);
      if (!el) break;
      out.push(el);
      re.lastIndex = el.end;
    }
    return out;
  }

  function innerText(elXml) {
    if (!elXml) return '';
    const gt = elXml.indexOf('>');
    const lt = elXml.lastIndexOf('<');
    return lt > gt ? elXml.slice(gt + 1, lt) : '';
  }

  function attrsOf(elXml) {
    const o = {};
    if (!elXml) return o;
    const head = elXml.slice(0, elXml.indexOf('>') + 1);
    const re = /([A-Za-z_:][\w:.-]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
    let m;
    while ((m = re.exec(head))) o[m[1]] = m[3] !== undefined ? m[3] : m[4];
    return o;
  }

  /** 宽松 C14n：折叠元素间空白、把自闭合展开成成对标签（用于非本平台产签名时的兜底）。 */
  function lightC14n(xml) {
    let out = String(xml).replace(/>\s+</g, '><');
    out = out.replace(/<([A-Za-z_][\w.:-]*)((?:[^<>"']|"[^"]*"|'[^']*')*?)\s*\/>/g, '<$1$2></$1>');
    return out;
  }

  // ------------------------------------------------------------- DER 取值
  function derTimeText(tlv) {
    const s = utf8(tlv.content).trim();
    if (/^\d{14}Z$/.test(s)) {
      return `${s.slice(0, 4)}-${s.slice(4, 6)}-${s.slice(6, 8)}T${s.slice(8, 10)}:${s.slice(10, 12)}:${s.slice(12, 14)}Z`;
    }
    if (/^\d{12}Z$/.test(s)) {
      const yy = parseInt(s.slice(0, 2), 10);
      const year = yy < 50 ? 2000 + yy : 1900 + yy;
      return `${year}-${s.slice(2, 4)}-${s.slice(4, 6)}T${s.slice(6, 8)}:${s.slice(8, 10)}:${s.slice(10, 12)}Z`;
    }
    return s;
  }

  function oidText(bytes) {
    const first = bytes[0];
    const parts = [Math.floor(first / 40), first % 40];
    let v = 0;
    for (let i = 1; i < bytes.length; i++) {
      v = v * 128 + (bytes[i] & 0x7F);
      if (!(bytes[i] & 0x80)) { parts.push(v); v = 0; }
    }
    return parts.join('.');
  }

  function decodeDerText(tlv) {
    if (tlv.tag === 0x0C || tlv.tag === 0x13 || tlv.tag === 0x16 || tlv.tag === 0x1E) {
      return utf8(tlv.content).trim();
    }
    return '';
  }

  /** 解析 X.501 Name（RDNSequence）→ {cn, o, ou, …}。 */
  function parseName(tlv) {
    const out = {};
    const buf = tlv.content;
    let p = 0;
    while (p < buf.length) {
      const set = PVM.X509.der.parse(buf, p);
      let q = 0;
      while (q < set.content.length) {
        const seq = PVM.X509.der.parse(set.content, q);
        const oid = PVM.X509.der.parse(seq.content, 0);
        const val = PVM.X509.der.parse(seq.content, oid.raw.length);
        const key = OID_IN_NAME[oidText(oid.content)] || oidText(oid.content);
        if (!out[key]) out[key] = decodeDerText(val);
        q += seq.raw.length;
      }
      p += set.raw.length;
    }
    return out;
  }

  /** 从证书 Base64 读出签名者信息（不校验证书链，仅取展示与验签所需字段）。 */
  async function readCertificate(certBase64) {
    try {
      const der = PVM.bytesToBase64 ? PVM.base64ToBytes(certBase64) : null;
      const cert = PVM.X509.der.parse(der, 0);
      const tbs = PVM.X509.der.child(cert, 0);
      const hasVersion = PVM.X509.der.child(tbs, 0).tag === 0xA0;
      const base = hasVersion ? 1 : 0;
      const serial = PVM.X509.der.child(tbs, base);
      const issuer = PVM.X509.der.child(tbs, base + 2);
      const validity = PVM.X509.der.child(tbs, base + 3);
      const subject = PVM.X509.der.child(tbs, base + 4);
      const notBefore = derTimeText(PVM.X509.der.child(validity, 0));
      const notAfter = derTimeText(PVM.X509.der.child(validity, 1));
      const subjectName = parseName(subject);
      const issuerName = parseName(issuer);
      const serialHex = Array.from(serial.content).map(b => b.toString(16).padStart(2, '0')).join('');
      const digest = new Uint8Array(await subtle().digest('SHA-256', der));
      const fingerprint = (PVM.toHex ? PVM.toHex(digest)
        : Array.from(digest).map(b => b.toString(16).padStart(2, '0')).join('')).toUpperCase();
      return {
        cn: subjectName.cn || '', o: subjectName.o || '', ou: subjectName.ou || '',
        issuerCn: issuerName.cn || '', issuerO: issuerName.o || '',
        notBefore: notBefore, notAfter: notAfter, serialHex: serialHex, fingerprint: fingerprint
      };
    } catch (e) {
      return null;
    }
  }

  // ------------------------------------------------------------- 签名部件定位
  async function findSignatureParts(zip, names) {
    const out = [];
    const relsFile = zip.file(ORIGIN_RELS_PATH);
    if (relsFile) {
      const relsXml = utf8(new Uint8Array(await relsFile.async('uint8array')));
      const rels = PVM.OPC.parseRelationships(relsXml);
      rels.forEach(r => {
        if (!(r.Type || '').endsWith(SIG_REL_SUFFIX)) return;
        const target = (r.Target || '').replace(/^\//, '');
        const full = target ? (target.indexOf('/') >= 0 ? target : SIGS_PREFIX + target) : '';
        if (full && names.some(n => n.toLowerCase() === full.toLowerCase()) && !out.includes(full)) out.push(full);
      });
    }
    if (!out.length) {
      names.forEach(n => {
        if (/^_xmlsignatures\/[^/]+\.xml$/i.test(n) && !/origin\.sigs$/i.test(n)) out.push(n);
      });
    }
    return out;
  }

  function isInfrastructure(name) {
    return name.toLowerCase().indexOf(SIGS_PREFIX) === 0;
  }

  function sourceIdsOf(transformsXml) {
    const ids = [];
    const re = /<(?:[A-Za-z_][\w.-]*:)?RelationshipReference\b[^>]*?\bSourceId\s*=\s*"([^"]*)"/g;
    let m;
    while ((m = re.exec(transformsXml || ''))) ids.push(m[1]);
    return ids;
  }

  // ------------------------------------------------------------- 单条签名核验
  async function verifyOne(zip, partPath, xml, index) {
    const res = {
      index: index, partPath: partPath, references: [], tampered: [], missing: [],
      errors: [], ok: false, signatureValueValid: false, usedC14nFallback: false
    };

    const signedInfoEl = elementXml(xml, 'SignedInfo');
    const sigValueEl = elementXml(xml, 'SignatureValue');
    const certEl = elementXml(xml, 'X509Certificate');

    // 签名包内可含多个 Object：包对象（Id=idPackageObject，内放 Manifest 部件清单）
    // 与 Office 预留对象（Id=idOfficeObject，内放 SignatureInfoV1 签名详情）。
    // SignedInfo 只引用这两个对象，真实部件/关系引用需从 Manifest 展开后逐条核验。
    const objectEls = elementsOf(xml, 'Object');
    const objectsById = {};
    for (const o of objectEls) {
      const oid = attrsOf(o.xml).Id || '';
      if (oid) objectsById[oid] = o;
    }
    const objectEl = objectsById['idPackageObject'] || (objectEls.length ? objectEls[0] : null);
    res.objectCount = objectEls.length;
    res.hasPackageObject = !!objectsById['idPackageObject'];
    res.hasOfficeObject = !!objectsById['idOfficeObject'];

    if (!signedInfoEl || !sigValueEl) {
      res.errors.push('签名部件缺少 SignedInfo / SignatureValue，结构不完整');
      return res;
    }

    const signedInfoXml = signedInfoEl.xml;
    const sigInfoAttrs = attrsOf(signedInfoEl.xml);
    const sigValueBytes = PVM.base64ToBytes(innerText(sigValueEl.xml).replace(/\s+/g, ''));
    const certB64 = certEl ? innerText(certEl.xml).replace(/\s+/g, '') : '';

    const sigMethodEl = elementXml(signedInfoXml, 'SignatureMethod');
    const c14nEl = elementXml(signedInfoXml, 'CanonicalizationMethod');
    res.signatureAlgorithm = attrsOf(sigMethodEl ? sigMethodEl.xml : '').Algorithm || '';
    res.canonicalization = attrsOf(c14nEl ? c14nEl.xml : '').Algorithm || '';
    res.digestAlgorithm = 'sha256';
    res.sigId = sigInfoAttrs.Id || '';

    res.certificate = certB64 ? await readCertificate(certB64) : null;
    res.signerName = (res.certificate && res.certificate.cn) || '';
    res.signedAt = '';
    if (objectEl) {
      const st = elementXml(objectEl.xml, 'SignatureTime');
      const v = st ? elementXml(st.xml, 'Value') : null;
      if (v) res.signedAt = innerText(v.xml).trim();
    }

    if (!certB64) {
      res.errors.push('签名部件内没有 X.509 证书，无法核验签名值');
    } else {
      res.signatureValueValid = await PVM.X509.verifyBytes(textBytes(signedInfoXml), sigValueBytes, certB64);
      if (!res.signatureValueValid) {
        const alt = lightC14n(signedInfoXml);
        if (alt !== signedInfoXml) {
          const retry = await PVM.X509.verifyBytes(textBytes(alt), sigValueBytes, certB64);
          if (retry) { res.signatureValueValid = true; res.usedC14nFallback = true; }
        }
      }
      if (!res.signatureValueValid) res.errors.push('签名值校验不通过：SignedInfo 与证书公钥不匹配（文件被改动或签名非本平台生成）');
    }

    // SignedInfo 的 Reference 只指向两个 Object；真实被签部件清单在 Object 的 Manifest 内。
    // 先核验 Object 引用（摘要 = 对象元素原文 SHA-256），同时展开 idPackageObject 的 Manifest。
    const refEls = elementsOf(signedInfoXml, 'Reference');
    const manifestRefEls = [];
    for (const refEl of refEls) {
      const attrs = attrsOf(refEl.xml);
      const uri = attrs.URI || '';
      const digestEl = elementXml(refEl.xml, 'DigestValue');
      const expected = innerText(digestEl ? digestEl.xml : '').replace(/\s+/g, '');
      const entry = { uri: uri, expected: expected, actual: null, ok: false, kind: '' };

      if (uri.charAt(0) === '#') {
        const oid = uri.slice(1);
        entry.kind = 'object';
        entry.isObjectRef = true;
        entry.objectId = oid;
        const target = objectsById[oid];
        if (target) {
          entry.actual = await sha256B64(textBytes(target.xml));
          if (oid === 'idPackageObject') {
            const mf = elementXml(target.xml, 'Manifest');
            if (mf) manifestRefEls.push(...elementsOf(mf.xml, 'Reference'));
          }
        } else {
          entry.kind = 'missing';
          res.missing.push(uri);
        }
      } else {
        // 兼容引用直接写在 SignedInfo 内的写法
        await verifyPartReference(zip, refEl, entry, res);
      }
      entry.ok = !!(entry.actual && entry.actual === entry.expected);
      if (!entry.ok) res.tampered.push(entry.uri);
      res.references.push(entry);
    }

    // 展开 Manifest：每条 Reference 对应一个内容部件或关系部件
    res.manifestReferences = [];
    for (const refEl of manifestRefEls) {
      const attrs = attrsOf(refEl.xml);
      const uri = attrs.URI || '';
      const digestEl = elementXml(refEl.xml, 'DigestValue');
      const expected = innerText(digestEl ? digestEl.xml : '').replace(/\s+/g, '');
      const entry = { uri: uri, expected: expected, actual: null, ok: false, kind: '' };
      await verifyPartReference(zip, refEl, entry, res);
      entry.ok = !!(entry.actual && entry.actual === entry.expected);
      if (!entry.ok) res.tampered.push(entry.uri);
      res.references.push(entry);
      res.manifestReferences.push(entry);
    }

    res.coveredParts = res.references.filter(r => r.partName).length;
    res.ok = res.signatureValueValid && res.references.length > 0 &&
      res.references.every(r => r.ok) && res.missing.length === 0;
    return res;
  }

  // 核验一条部件 / 关系引用：内容部件直接对字节摘要，关系部件按 RelationshipTransform 选集后规范化摘要
  async function verifyPartReference(zip, refEl, entry, res) {
    const parts = entry.uri.split('?')[0].replace(/^\//, '');
    entry.partName = parts;
    const f = zip.file(parts);
    if (!f) {
      entry.kind = 'missing';
      res.missing.push(parts);
      return;
    }
    const partBytes = new Uint8Array(await f.async('uint8array'));
    const transformsEl = elementXml(refEl.xml, 'Transforms');
    const transformsXml = transformsEl ? transformsEl.xml : '';
    if (transformsXml.indexOf(REL_TRANSFORM) >= 0) {
      entry.kind = 'relationships';
      const rels = PVM.OPC.parseRelationships(utf8(partBytes));
      const ids = sourceIdsOf(transformsXml);
      const chosen = rels.filter(r => ids.indexOf(r.Id) >= 0);
      entry.actual = await sha256B64(textBytes(PVM.OPC.relationshipsCanonical(chosen)));
      const absent = ids.filter(id => !rels.some(r => r.Id === id));
      if (absent.length) entry.missingSourceIds = absent;
    } else {
      entry.kind = 'part';
      entry.actual = await sha256B64(partBytes);
    }
  }

  // ------------------------------------------------------------- 对外入口
  /**
   * 核验一个 OPC（Office Open XML）文件的数字签名。
   * @param {Uint8Array|ArrayBuffer} bytes 文件字节
   * @returns {Promise<object>} 核验结果（见文件头说明）
   */
  async function verifyPackage(bytes) {
    const b = toBytes(bytes);
    let zip;
    try { zip = await getJSZip().loadAsync(b); }
    catch (e) {
      return { isPackage: false, hasSignature: false, signatures: [], error: '不是有效的 Office Open XML 包（zip 解析失败）：' + e.message };
    }

    const names = [];
    zip.forEach((p, entry) => { if (!entry.dir) names.push(p); });
    const isPackage = names.some(n => n.toLowerCase() === CONTENT_TYPES_PATH.toLowerCase());

    if (!names.some(n => n.toLowerCase() === ORIGIN_PATH.toLowerCase())) {
      return {
        isPackage: isPackage, hasSignature: false, signatures: [], packageParts: names.length,
        note: '包内没有数字签名部件，该文件未带本平台的数字证书签名。'
      };
    }

    const sigPaths = await findSignatureParts(zip, names);
    if (!sigPaths.length) {
      return {
        isPackage: isPackage, hasSignature: false, signatures: [], packageParts: names.length,
        note: '存在签名起源部件，但未找到签名部件，无法核验。'
      };
    }

    const signatures = [];
    for (let i = 0; i < sigPaths.length; i++) {
      const xml = utf8(new Uint8Array(await zip.file(sigPaths[i]).async('uint8array')));
      signatures.push(await verifyOne(zip, sigPaths[i], xml, i + 1));
    }

    // 包属性（docProps/core.xml，由 core-properties 关系指向）不纳入签名，也不算"漏签"
    const pkgProps = new Set(['docprops/core.xml']);
    const pkgRelsEntry = names.find(n => n.toLowerCase() === '_rels/.rels');
    if (pkgRelsEntry) {
      try {
        const px = utf8(new Uint8Array(await zip.file(pkgRelsEntry).async('uint8array')));
        for (const r of PVM.OPC.parseRelationships(px)) {
          if (r.Type !== 'http://schemas.openxmlformats.org/package/2006/relationships/metadata/core-properties') continue;
          const t = String(r.Target || '').replace(/^\/+/, '').replace(/^\.\//, '');
          if (t) pkgProps.add(t.toLowerCase());
        }
      } catch (e) { /* 解析失败时沿用兜底路径 */ }
    }

    const covered = {};
    signatures.forEach(s => s.references.forEach(r => { if (r.partName) covered[r.partName.toLowerCase()] = 1; }));
    const uncovered = names.filter(n => !covered[n.toLowerCase()] && !isInfrastructure(n) &&
      !pkgProps.has(n.toLowerCase()) && n.toLowerCase() !== CONTENT_TYPES_PATH.toLowerCase());

    return {
      isPackage: isPackage, hasSignature: true, signatures: signatures,
      packageParts: names.length, uncoveredParts: uncovered, note: ''
    };
  }

  /** 汇总判定：全部签名通过才算整体通过。 */
  function overall(result) {
    if (!result || !result.isPackage) return { level: 'error', text: '无法识别：这个文件不是 Office Open XML 包（.docx/.xlsx/.pptx 才是）' };
    if (!result.hasSignature) return { level: 'none', text: result.note || '这个文件没有数字证书签名' };
    const all = result.signatures.every(s => s.ok);
    if (all) return { level: 'ok', text: '签名有效，文件内容自签名后未被修改' };
    const anyTampered = result.signatures.some(s => s.tampered.length || s.missing.length);
    if (anyTampered) return { level: 'bad', text: '签名无效：文件内容与签名时不一致（已被修改或损坏）' };
    return { level: 'warn', text: '签名存在但无法确认有效，请看下方明细' };
  }

  Object.assign(PVM, {
    Verify: {
      verifyPackage: verifyPackage, overall: overall,
      lightC14n: lightC14n, readCertificate: readCertificate,
      elementXml: elementXml, elementsOf: elementsOf,
      findSignatureParts: findSignatureParts
    }
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = PVM.Verify;
})(typeof window !== 'undefined' ? window : globalThis);
