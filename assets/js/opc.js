/**
 * OPC 数字签名模块（PVM.OPC）—— 真·数字证书签名
 * ---------------------------------------------------------------
 * 按 ECMA-376（Open Packaging Conventions）§13 在 Office Open XML 包
 * （.docx / .xlsx / .pptx / .docm / .xlsm / .pptm）内写入标准数字签名，
 * 与 Word/Excel/PowerPoint「添加数字签名」、Windows 文件属性「数字签名」
 * 标签页识别的是同一套 X.509 + W3C XML-DSig 格式。
 *
 * 签名后包内新增（正文部件一个字节都不改，仅重压缩）：
 *   · _xmlsignatures/origin.sigs               数字签名起源部件
 *   · _xmlsignatures/sig1.xml                  XML-DSig 签名（含 X.509 证书）
 *   · _xmlsignatures/_rels/origin.sigs.rels    起源 → 签名部件的关系
 *   · 修改 [Content_Types].xml                  登记两类 Override
 *   · 修改 _rels/.rels                          包级关系指向 origin.sigs
 *
 * 安全：签名私钥来自 PVM.X509，只存本机；本模块不接触任何远端服务。
 * 时间：自签场景不接 RFC3161 时间戳服务器（纯前端无法跨域取得合规时间戳），
 *       属性面板「时间戳」列为空属正常；防篡改与签名者身份不受影响。
 */
(function (global) {
  'use strict';
  const PVM = global.PVM || (global.PVM = {});

  const XML_SIG_NS = 'http://www.w3.org/2000/09/xmldsig#';
  const OPC_DS_NS = 'http://schemas.openxmlformats.org/package/2006/digital-signature';
  const RELS_NS = 'http://schemas.openxmlformats.org/package/2006/relationships';
  const C14N_NS = 'http://www.w3.org/TR/2001/REC-xml-c14n-20010315';
  const SHA256_NS = 'http://www.w3.org/2001/04/xmlenc#sha256';
  const RELS_TYPE = 'application/vnd.openxmlformats-package.relationships+xml';

  const ORIGIN_PATH = '_xmlsignatures/origin.sigs';
  const SIG_PATH = '_xmlsignatures/sig1.xml';
  const ORIGIN_RELS_PATH = '_xmlsignatures/_rels/origin.sigs.rels';
  const CONTENT_TYPES_PATH = '[Content_Types].xml';
  const PKG_RELS_PATH = '_rels/.rels';
  const REL_ORIGIN_TYPE = 'http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/origin';
  const REL_SIG_TYPE = 'http://schemas.openxmlformats.org/package/2006/relationships/digital-signature/signature';
  const CT_ORIGIN = 'application/vnd.openxmlformats-package.digital-signature-origin';
  const CT_SIG = 'application/vnd.openxmlformats-package.digital-signature-xmlsignature+xml';

  const SIGNED_EXTS = { docx: 1, docm: 1, dotx: 1, dotm: 1, xlsx: 1, xlsm: 1, xltx: 1, xltm: 1, pptx: 1, pptm: 1, potm: 1, potx: 1, ppsx: 1, ppsm: 1 };

  function getJSZip() {
    // 浏览器由 signature.loadScript 注入 JSZip；Node 测试用 require
    if (PVM.__jszip) return PVM.__jszip;
    if (typeof require === 'function') { try { return require('jszip'); } catch (e) { /* fallthrough */ } }
    if (global.JSZip) return global.JSZip;
    throw new Error('未加载 JSZip，无法重打包 OOXML');
  }

  function extOf(name) {
    const m = /\.([a-z0-9]+)$/i.exec(name || '');
    return m ? m[1].toLowerCase() : '';
  }

  /** 是否为可做 OPC 数字签名的 Office Open XML 包。 */
  function isSignableOoxml(fileName, bytes) {
    if (!SIGNED_EXTS[extOf(fileName)]) return false;
    // 进一步用 zip 结构确认：含 [Content_Types].xml 才是 OPC 包
    return looksZip(bytes);
  }

  function looksZip(bytes) {
    const b = bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes || 0);
    return b.length >= 4 && b[0] === 0x50 && b[1] === 0x4B && (b[2] === 0x03 || b[2] === 0x05) && (b[3] === 0x04 || b[3] === 0x06);
  }

  function b64(bytes) { return PVM.bytesToBase64(bytes); }
  function sha256(bytes) {
    const c = (global.crypto || globalThis.crypto).subtle;
    return c.digest('SHA-256', bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  }
  async function sha256B64(bytes) { return b64(new Uint8Array(await sha256(bytes))); }
  function xmlEscape(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;').replace(/'/g, '&apos;');
  }

  // ------------------------------------------------------------- 包遍历
  /**
   * 读取 zip 内全部需要纳入签名的部件，按类型分组。
   * 排除：签名基础设施自身（_xmlsignatures/*）、[Content_Types].xml、包级 _rels/.rels
   *       （这三者在签名之后才写入/变更，按 OPC 规范不属于被签内容）。
   */
  async function collectParts(zip) {
    const normal = [];   // {name, bytes}
    const rels = [];     // {name, bytes, rels: [{Id,Type,Target,TargetMode?}]}
    const files = [];
    zip.forEach((relativePath, entry) => { if (!entry.dir) files.push(relativePath); });

    for (const name of files) {
      if (name === CONTENT_TYPES_PATH) continue;   // 内容类型流按 .NET 规则不进 Manifest
      if (name === ORIGIN_PATH || name === SIG_PATH || name === ORIGIN_RELS_PATH) continue;
      if (/^_xmlsignatures\//i.test(name)) continue;          // 旧签名一律清除后重签
      const bytes = new Uint8Array(await zip.file(name).async('uint8array'));
      // 关系部件：包级 _rels/.rels，或任意目录下 _rels/xxx.rels
      if (/(?:^|\/)_rels\/(?:[^/]+\.rels|\.rels)$/i.test(name)) {
        rels.push({ name, bytes, rels: parseRelationships(utf8(bytes)) });
      } else {
        normal.push({ name, bytes });
      }
    }
    return { normal, rels };
  }

  /**
   * 解析 [Content_Types].xml，得到 部件名 → ContentType 解析器。
   * Override 优先，其次按扩展名查 Default。
   */
  function parseContentTypes(xml) {
    const defaults = {};
    const overrides = {};
    const dRe = /<Default\b[^>]*>/gi;
    const oRe = /<Override\b[^>]*>/gi;
    let m;
    while ((m = dRe.exec(xml || ''))) {
      const a = parseAttrs(m[0]);
      if (a.Extension && a.ContentType) defaults[String(a.Extension).toLowerCase()] = a.ContentType;
    }
    while ((m = oRe.exec(xml || ''))) {
      const a = parseAttrs(m[0]);
      if (a.PartName && a.ContentType) overrides[a.PartName.replace(/^\//, '').toLowerCase()] = a.ContentType;
    }
    return function contentTypeOf(name) {
      const key = name.replace(/^\//, '').toLowerCase();
      if (overrides[key]) return overrides[key];
      const dot = key.lastIndexOf('.');
      const ext = dot >= 0 ? key.slice(dot + 1) : '';
      return defaults[ext] || '';
    };
  }

  function utf8(bytes) {
    return new TextDecoder('utf-8').decode(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));
  }

  // 不依赖 DOMParser（Node 测试环境没有），用正则解析关系项，足够处理 OPC 生成的规整 XML
  function parseRelationships(xml) {
    const out = [];
    const re = /<Relationship\b([^>]*?)\/?>/gi;
    let m;
    while ((m = re.exec(xml))) {
      const attrs = parseAttrs(m[1]);
      if (attrs.Id) {
        out.push({
          Id: attrs.Id,
          Type: attrs.Type || '',
          Target: attrs.Target || '',
          TargetMode: attrs.TargetMode || ''
        });
      }
    }
    return out;
  }

  function parseAttrs(s) {
    const o = {};
    const re = /([A-Za-z_:][\w:.-]*)\s*=\s*("([^"]*)"|'([^']*)')/g;
    let m;
    while ((m = re.exec(s))) o[m[1]] = m[3] !== undefined ? m[3] : m[4];
    return o;
  }

  // ----------------------------------------------------- Relationships Transform
  /**
   * 生成 Relationships Transform 的规范化输出。
   * 严格对齐 .NET InternalRelationshipCollection.WriteRelationshipsAsXml（alwaysWriteTargetMode=true）：
   *   <Relationships xmlns="…">
   *     <Relationship Type="…" Target="…" TargetMode="Internal" Id="…"></Relationship>
   *   </Relationships>
   * 规则：
   *   · 每个关系都写 TargetMode（签名流恒定写入，内部关系写 Internal，外部写 External）；
   *   · 属性顺序固定 Type / Target / TargetMode / Id（C14n 会按本地名再排为 Id,Target,TargetMode,Type，
   *     两者结果一致，这里直接给最终规范序以便纯字符串算摘要）；
   *   · 空元素成对 <Relationship …></Relationship>；
   *   · 关系集合的顺序沿用解析顺序（.NET 按 Id 选择器逐个取值，集合本身即文件内顺序）。
   * 调用方负责只传入"被选中的内部关系"（Id 选择器命中、且非 External）。
   */
  function relationshipsCanonical(rels) {
    let out = `<Relationships xmlns="${RELS_NS}">`;
    for (const r of rels) {
      const mode = r.TargetMode === 'External' ? 'External' : 'Internal';
      out += '<Relationship'
        + ` Id="${xmlEscape(r.Id)}"`
        + ` Target="${xmlEscape(r.Target)}"`
        + ` TargetMode="${mode}"`
        + ` Type="${xmlEscape(r.Type)}"`
        + '></Relationship>';
    }
    out += '</Relationships>';
    return out;
  }

  // ------------------------------------------------------------- URI 处理（.NET 金标准）
  // 所有 Reference URI 都以前导 / 开头，并带 ?ContentType= 查询串。
  //   · 内容部件：/word/document.xml?ContentType=application/vnd.openxmlformats-officedocument.wordprocessingml.document.main+xml
  //   · 关系部件：/_rels/.rels?ContentType=application/vnd.openxmlformats-package.relationships+xml
  function partRefUri(name, contentType) {
    const p = name.replace(/^\//, '');
    return '/' + p + '?ContentType=' + (contentType || '');
  }
  /** 关系部件的 Reference URI：前导 / + 部件名 + ?ContentType=relationships+xml。 */
  function relsRefUri(relsName) {
    return '/' + relsName.replace(/^\//, '') + '?ContentType=' + RELS_TYPE;
  }
  /** Reference URI 去掉查询串后用于在 zip 内定位部件名（去掉前导 /）。 */
  function refUriToPartName(uri) { return uri.split('?')[0].replace(/^\//, ''); }

  // ------------------------------------------------------------- [Content_Types]
  function ensureContentTypes(xml) {
    let out = xml || `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Types xmlns="http://schemas.openxmlformats.org/package/2006/content-types"></Types>`;
    const overrides = [
      { part: '/' + ORIGIN_PATH, ct: CT_ORIGIN },
      { part: '/' + SIG_PATH, ct: CT_SIG }
    ];
    for (const o of overrides) {
      const re = new RegExp('<Override\\b[^>]*PartName="' + escapeReg(o.part) + '"[^>]*/?>', 'i');
      const tag = `<Override PartName="${o.part}" ContentType="${o.ct}"/>`;
      if (re.test(out)) {
        out = out.replace(re, tag);
      } else {
        if (/<\/Types>\s*$/i.test(out)) out = out.replace(/<\/Types>\s*$/i, tag + '</Types>');
        else out = out.replace(/\/?>\s*$/, '/>' + tag);
      }
    }
    return out;
  }
  function escapeReg(s) { return s.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'); }

  // ------------------------------------------------------------- 包级关系
  /** 在 _rels/.rels 增加指向 origin.sigs 的关系；返回新 XML 与新关系 Id。 */
  function addOriginRelationship(xml) {
    const existing = parseRelationships(xml || '');
    let rid = existing.some(r => r.Id === 'rId100') ? null : 'rId100';
    if (!rid) {
      let n = 101;
      const ids = new Set(existing.map(r => r.Id));
      while (ids.has('rId' + n)) n++;
      rid = 'rId' + n;
    }
    const rel = `<Relationship Id="${rid}" Type="${REL_ORIGIN_TYPE}" Target="${ORIGIN_PATH}" />`;
    let out = xml && /<Relationships[\s\S]*<\/Relationships>/i.test(xml)
      ? xml
      : `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\n<Relationships xmlns="${RELS_NS}"></Relationships>`;
    if (new RegExp('Type="' + escapeReg(REL_ORIGIN_TYPE) + '"').test(out)) {
      // 已有起源关系，复用其 Id
      const m = /<Relationship\b[^>]*Type="[^"]*digital-signature\/origin"[^>]*>/i.exec(out);
      const idAttr = /Id="([^"]+)"/.exec(m ? m[0] : '');
      return { xml: out, rid: idAttr ? idAttr[1] : rid, reused: true };
    }
    out = out.replace(/<\/Relationships>\s*$/i, rel + '</Relationships>');
    return { xml: out, rid, reused: false };
  }

  /** origin.sigs.rels：起源 → sig1.xml。 */
  function originSigsRels() {
    return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<Relationships xmlns="${RELS_NS}"><Relationship Id="rId1" Type="${REL_SIG_TYPE}" Target="sig1.xml"></Relationship></Relationships>`;
  }
  function originSigsPart() {
    return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>
<ds:Origin xmlns:ds="${XML_SIG_NS}"/>`;
  }

  // ------------------------------------------------------------- 签名 XML
  function manifestTimeIso() {
    const d = new Date();
    const p = n => String(n).padStart(2, '0');
    return `${d.getUTCFullYear()}-${p(d.getUTCMonth() + 1)}-${p(d.getUTCDate())}T${p(d.getUTCHours())}:${p(d.getUTCMinutes())}:${p(d.getUTCSeconds())}Z`;
  }

  /**
   * 构造完整签名并写回 zip，输出新包字节。
   * @param {Uint8Array} bytes 原始 OOXML 字节
   * @param {object} identity PVM.X509.ensureIdentity 返回的身份
   * @param {object} meta {fileName, cn}
   */
  async function signPackage(bytes, identity, meta) {
    const JSZip = getJSZip();
    const zip = await JSZip.loadAsync(bytes instanceof Uint8Array ? bytes : new Uint8Array(bytes));

    // 0) 先写入签名基础设施（origin 关系、Content_Types），随后再收集被签内容，
    //    这样包级 _rels/.rels 被签名时不会把"刚加入的 origin 关系"算进去，
    //    与 .NET「先定被签集合、再加 origin」的顺序完全一致。
    try { zip.remove(ORIGIN_PATH); } catch (e) { /* ignore */ }
    try { zip.remove(SIG_PATH); } catch (e) { /* ignore */ }
    try { zip.remove(ORIGIN_RELS_PATH); } catch (e) { /* ignore */ }

    const ctFile = zip.file(CONTENT_TYPES_PATH);
    const ctXml = ctFile ? utf8(new Uint8Array(await ctFile.async('uint8array'))) : '';
    const ctNext = ensureContentTypes(ctXml);
    zip.file(CONTENT_TYPES_PATH, ctNext);

    const pkgRelsFile = zip.file(PKG_RELS_PATH);
    const pkgRelsXml = pkgRelsFile ? utf8(new Uint8Array(await pkgRelsFile.async('uint8array'))) : '';
    const added = addOriginRelationship(pkgRelsXml);
    zip.file(PKG_RELS_PATH, added.xml);

    // 1) 收集被签内容（此时 _rels/.rels 已含 origin 关系，下面会把它排除出签名）
    const { normal, rels } = await collectParts(zip);
    const contentTypeOf = parseContentTypes(ctNext);

    const refs = [];

    // 1a) 内容部件：摘要 = 原始部件字节直接 SHA-256（不做 C14n/无 Transform）
    for (const p of normal) {
      refs.push({
        kind: 'part',
        uri: partRefUri(p.name, contentTypeOf(p.name)),
        digest: await sha256B64(p.bytes),
        rels: null
      });
    }

    // 1b) 关系部件：每个 .rels 一条 Reference；只签其中"内部关系"。
    //     包级 _rels/.rels 额外排除 origin（digital-signature/origin）关系本身，
    //     因为它在"确定被签集合"之后才加入；文档级 .rels 全部内部关系照签。
    for (const r of rels) {
      let chosen = r.rels.filter(x => (x.TargetMode || 'Internal') === 'Internal');
      if (r.name === PKG_RELS_PATH) {
        chosen = chosen.filter(x => x.Type !== REL_ORIGIN_TYPE);
      }
      if (!chosen.length) continue;
      const canon = relationshipsCanonical(chosen);
      refs.push({
        kind: 'rels',
        uri: relsRefUri(r.name),
        digest: await sha256B64(new TextEncoder().encode(canon)),
        rels: chosen.map(x => x.Id)
      });
    }

    // 1c) Manifest Reference 按 URI 字符串排序（.NET: Comparator.comparing(URI)）
    refs.sort((a, b) => (a.uri < b.uri ? -1 : a.uri > b.uri ? 1 : 0));

    const sigTime = manifestTimeIso();

    // 2) Object（Manifest + 签名属性），算其 C14n 摘要
    const objectXml = buildObjectXml(refs, identity, sigTime, meta);
    const objectDigest = await sha256B64(new TextEncoder().encode(objectXml));

    // 3) SignedInfo（C14n）→ SHA-256 摘要 + RSA-SHA256 签名
    const signedInfoXml = buildSignedInfo(refs, objectDigest);
    const signedInfoBytes = new TextEncoder().encode(signedInfoXml);
    const signatureValue = b64(await PVM.X509.signBytes(signedInfoBytes));

    // 4) 落盘 origin 部件 / origin.sigs.rels / sig1.xml（origin 关系此前已写入）
    zip.file(ORIGIN_PATH, originSigsPart(), { createFolders: true });
    zip.file(ORIGIN_RELS_PATH, originSigsRels(), { createFolders: true });
    zip.file(SIG_PATH, finalSignatureXml({
      refs, identity, sigTime, meta, objectDigest, signedInfoXml, signatureValue
    }), { createFolders: true });

    const outBytes = new Uint8Array(await zip.generateAsync({ type: 'uint8array', compression: 'DEFLATE' }));
    return {
      bytes: outBytes,
      signatureValue,
      signedAt: sigTime,
      signedInfoXml,
      objectXml,
      signedParts: refs.filter(x => x.kind === 'part').length,
      signedRels: refs.filter(x => x.kind === 'rels').length,
      signedRefs: refs.length,
      originRid: added.rid
    };
  }

  // 严格 C14n（20010315）紧凑序列化：无空白文本、空元素成对、属性在生成时即按序。
  // 被签的 SignedInfo / Object 与最终文件嵌入的字符串逐字节相同，且对其再做 C14n 幂等，
  // 因此验证器重算摘要 / 验签时拿到的字节与签名时一致。
  const RELT_NS = 'http://schemas.openxmlformats.org/package/2006/RelationshipTransform';
  function c14nRef(ref) {
    if (ref.kind === 'rels') {
      // 关系部件：RelationshipTransform（内含逐个 SourceId）+ C14n
      const trefs = (ref.rels || []).map(id =>
        `<mdssi:RelationshipReference xmlns:mdssi="${OPC_DS_NS}" SourceId="${xmlEscape(id)}"></mdssi:RelationshipReference>`).join('');
      return `<Reference URI="${xmlEscape(ref.uri)}">`
        + `<Transforms>`
        + `<Transform Algorithm="${RELT_NS}">${trefs}</Transform>`
        + `<Transform Algorithm="${C14N_NS}"></Transform>`
        + `</Transforms>`
        + `<DigestMethod Algorithm="${SHA256_NS}"></DigestMethod>`
        + `<DigestValue>${ref.digest}</DigestValue>`
        + `</Reference>`;
    }
    // 内容部件：无 Transform，直接对原始字节摘要
    return `<Reference URI="${xmlEscape(ref.uri)}">`
      + `<DigestMethod Algorithm="${SHA256_NS}"></DigestMethod>`
      + `<DigestValue>${ref.digest}</DigestValue>`
      + `</Reference>`;
  }

  /** 被签 Object 的 C14n 字节（Manifest 引用全部部件 + Office/时间两个签名属性）。 */
  function buildObjectXml(refs, identity, sigTime, meta) {
    const refXml = refs.map(c14nRef).join('');
    const signer = xmlEscape((meta && meta.cn) || identity.cn || '本机签名');
    const title = xmlEscape((meta && meta.fileName) || '');
    const comments = xmlEscape(`签名自论文版本管理平台，签名者：${(meta && meta.cn) || identity.cn || '本机签名'}；文件：${(meta && meta.fileName) || ''}`);
    return `<Object xmlns="${XML_SIG_NS}" Id="idPackageObject">`
      + `<Manifest>${refXml}</Manifest>`
      + `<SignatureProperties>`
      + `<SignatureProperty Id="idOfficeV1Details" Target="#idSignature">`
      + `<SignatureInfoV1 xmlns="http://schemas.microsoft.com/office/2006/09/digsig">`
      + `<SetupID></SetupID><SignatureText></SignatureText><SignatureImage></SignatureImage>`
      + `<SignatureComments>${comments}</SignatureComments>`
      + `<WindowsVersion>10.0</WindowsVersion><OfficeVersion>16.0000</OfficeVersion>`
      + `<ApplicationVersion>16.0000</ApplicationVersion><Monitors>1</Monitors>`
      + `<HorizontalResolution>96</HorizontalResolution><VerticalResolution>96</VerticalResolution>`
      + `<ColorDepth>32</ColorDepth><MonitorLeft>0</MonitorLeft><MonitorTop>0</MonitorTop>`
      + `<MonitorRight>1920</MonitorRight><MonitorBottom>1080</MonitorBottom>`
      + `</SignatureInfoV1>`
      + `</SignatureProperty>`
      + `<SignatureProperty Id="idSignatureTime" Target="#idSignature">`
      + `<mdssi:SignatureTime xmlns:mdssi="${OPC_DS_NS}">`
      + `<mdssi:Format>YYYY-MM-DDThh:mm:ss.sTZD</mdssi:Format>`
      + `<mdssi:Value>${sigTime}</mdssi:Value>`
      + `</mdssi:SignatureTime>`
      + `</SignatureProperty>`
      + `</SignatureProperties>`
      + `</Object>`;
  }

  /** 被签 SignedInfo 的 C14n 字节。第一个 Reference 指向 Object，其余为部件。 */
  function buildSignedInfo(refs, objectDigest) {
    const refXml = refs.map(c14nRef).join('');
    return `<SignedInfo xmlns="${XML_SIG_NS}">`
      + `<CanonicalizationMethod Algorithm="${C14N_NS}"></CanonicalizationMethod>`
      + `<SignatureMethod Algorithm="http://www.w3.org/2001/04/xmldsig-more#rsa-sha256"></SignatureMethod>`
      + `<Reference Type="http://www.w3.org/2000/09/xmldsig#Object" URI="#idPackageObject">`
      + `<DigestMethod Algorithm="${SHA256_NS}"></DigestMethod>`
      + `<DigestValue>${objectDigest}</DigestValue>`
      + `</Reference>`
      + `${refXml}`
      + `</SignedInfo>`;
  }

  /** 最终 sig1.xml：被签的 SignedInfo / Object 原样嵌入（不再缩进），保证与签名字节一致。 */
  function finalSignatureXml(arg) {
    const { refs, identity, sigTime, meta, objectDigest, signedInfoXml, signatureValue } = arg;
    const objectXml = buildObjectXml(refs, identity, sigTime, meta);
    return `<?xml version="1.0" encoding="UTF-8" standalone="yes"?>\r\n`
      + `<Signature xmlns="${XML_SIG_NS}" Id="idSignature">`
      + signedInfoXml
      + `<SignatureValue Id="idSignatureValue">${signatureValue}</SignatureValue>`
      + `<KeyInfo><X509Data><X509Certificate>${identity.certBase64.replace(/\s+/g, '')}</X509Certificate></X509Data></KeyInfo>`
      + objectXml
      + `</Signature>`;
  }

  Object.assign(PVM, {
    OPC: {
      ORIGIN_PATH, SIG_PATH, ORIGIN_RELS_PATH, CONTENT_TYPES_PATH, PKG_RELS_PATH,
      isSignableOoxml, signPackage,
      relationshipsCanonical, parseRelationships, ensureContentTypes, addOriginRelationship,
      partRefUri, relsRefUri, buildSignedInfo, buildObjectXml, collectParts, c14nRef,
      _getJSZip: getJSZip
    }
  });

  if (typeof module !== 'undefined' && module.exports) module.exports = PVM.OPC;
})(typeof window !== 'undefined' ? window : globalThis);
