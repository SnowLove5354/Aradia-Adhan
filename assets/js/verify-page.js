/**
 * 「签名核验」页面交互（v1）
 * ---------------------------------------------------------------
 * 拖入 / 选中 Office 文件 → 本地解包核验 → 渲染结论、证书信息、逐部件摘要比对。
 * 全程在本机浏览器完成，不发起任何网络请求（JSZip 为页面依赖，不参与数据传输）。
 */
(function () {
  'use strict';
  const PVM = window.PVM;
  const $ = (s, r) => (r || document).querySelector(s);

  function esc(s) {
    return String(s == null ? '' : s)
      .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
  }

  function fmtBytes(n) {
    const v = Number(n) || 0;
    if (v < 1024) return v + ' B';
    if (v < 1024 * 1024) return (v / 1024).toFixed(1) + ' KB';
    return (v / 1024 / 1024).toFixed(2) + ' MB';
  }

  function fmtFingerprint(hex) {
    return (hex || '').replace(/(.{2})(?=.)/g, '$1:');
  }

  function algLabel(uri) {
    const s = String(uri || '');
    if (/rsa-sha256/i.test(s)) return 'RSA-SHA256（RSA-2048 密钥）';
    if (/rsa-sha1/i.test(s)) return 'RSA-SHA1';
    if (/xmldsig#dsa-sha1/i.test(s)) return 'DSA-SHA1';
    if (s) return s;
    return '—';
  }

  function c14nLabel(uri) {
    const s = String(uri || '');
    if (/REC-xml-c14n-20010315/i.test(s)) return 'XML-C14N 1.0（规范形式）';
    if (/REC-xml-exc-c14n/i.test(s)) return 'XML-EXC-C14N';
    return s || '—';
  }

  function kindTag(kind, entry) {
    const map = {
      part: ['内容部件', 't-type'],
      relationships: ['关系部件', 't-type'],
      object: ['签名对象（包清单）', 't-type'],
      missing: ['部件缺失', 't-bad']
    };
    if (kind === 'object' && entry && entry.objectId === 'idOfficeObject') {
      return '<span class="tag t-type">签名对象（Office 详情）</span>';
    }
    const it = map[kind] || [kind || '—', 't-type'];
    return '<span class="tag ' + it[1] + '">' + esc(it[0]) + '</span>';
  }

  const VERDICT_ICON = { ok: '✅', bad: '❌', warn: '⚠️', none: '—', error: '⚠️' };

  function verdictHtml(v) {
    return '<div class="verdict v-' + esc(v.level) + '"><span class="ico">' + (VERDICT_ICON[v.level] || '⚠️') + '</span><span>' + esc(v.text) + '</span></div>';
  }

  function certBlock(cert) {
    if (!cert) return '<dl class="info"><dt>证书</dt><dd>签名部件内未包含可解析的 X.509 证书</dt></dl>';
    const issuer = (cert.issuerO || '') + (cert.issuerCn ? (cert.issuerO ? ' · ' : '') + cert.issuerCn : '');
    const subject = (cert.o || '') + (cert.cn ? (cert.o ? ' · ' : '') + cert.cn : '');
    return '<dl class="info">'
      + '<dt>证书主体</dt><dd>' + esc(subject || '—') + '</dd>'
      + '<dt>证书颁发者</dt><dd>' + esc(issuer || '—') + '（自签证书，由本机生成）</dd>'
      + '<dt>证书有效期</dt><dd>' + esc(cert.notBefore || '—') + ' 至 ' + esc(cert.notAfter || '—') + '</dd>'
      + '<dt>证书序列号</dt><dd><code>' + esc((cert.serialHex || '').toUpperCase() || '—') + '</code></dd>'
      + '<dt>证书指纹</dt><dd><code>' + esc(fmtFingerprint(cert.fingerprint) || '—') + '</code></dd>'
      + '</dl>';
  }

  function refsTable(sig) {
    if (!sig.references.length) return '';
    let rows = '';
    for (const r of sig.references) {
      const name = r.uri.charAt(0) === '#' ? ('签名对象 ' + r.uri) : (r.partName || r.uri);
      const state = r.ok ? '<span class="tag t-ok">摘要一致</span>' : '<span class="tag t-bad">摘要不一致</span>';
      rows += '<tr><td class="part">' + esc(name) + '</td><td>' + kindTag(r.kind, r) + '</td><td>' + state + '</td></tr>';
    }
    return '<h3>被签内容逐项核对（' + sig.references.length + ' 项）</h3>'
      + '<table class="refs"><thead><tr><th>部件</th><th>类型</th><th>结果</th></tr></thead><tbody>' + rows + '</tbody></table>';
  }

  function signatureCard(sig) {
    let html = '<div class="card">';
    html += '<h3>签名 ' + sig.index + ' · ' + esc(sig.partPath) + '</h3>';
    html += '<dl class="info">'
      + '<dt>签名者</dt><dd>' + esc(sig.signerName || '（证书中无 CN）') + '</dd>'
      + '<dt>签名时间</dt><dd>' + esc(sig.signedAt || '未记录') + '</dd>'
      + '<dt>签名算法</dt><dd>' + esc(algLabel(sig.signatureAlgorithm)) + '</dd>'
      + '<dt>摘要算法</dt><dd>SHA-256</dd>'
      + '<dt>规范化</dt><dd>' + esc(c14nLabel(sig.canonicalization)) + '</dd>'
      + '<dt>签名值校验</dt><dd>' + (sig.signatureValueValid
        ? '<span class="tag t-ok">通过</span>（用证书中的公钥验签成功' + (sig.usedC14nFallback ? '，已按规范化形式复核' : '') + '）'
        : '<span class="tag t-bad">不通过</span>') + '</dd>'
      + '</dl>';
    html += certBlock(sig.certificate);
    html += refsTable(sig);
    if (sig.missing.length) {
      html += '<p class="failed">包内缺少被签部件：' + esc(sig.missing.join('、')) + '</p>';
    }
    if (sig.errors.length) {
      html += '<ul class="plain">' + sig.errors.map(e => '<li>' + esc(e) + '</li>').join('') + '</ul>';
    }
    html += '</div>';
    return html;
  }

  function render(file, result) {
    const v = PVM.Verify.overall(result);
    let html = verdictHtml(v);
    html += '<div class="card"><p class="fname">' + esc(file.name) + '</p>'
      + '<p class="meta">' + fmtBytes(file.size)
      + (result.packageParts ? ' · 包内 ' + result.packageParts + ' 个部件' : '')
      + ' · 核验时间 ' + esc(new Date().toLocaleString('zh-CN', { hour12: false })) + '</p>';
    if (!result.isPackage) {
      html += '<p class="hint">' + esc(result.error || '这个文件不是 Office Open XML 包，无法做证书签名核验。') + '</p>';
    } else if (!result.hasSignature) {
      html += '<p class="hint">' + esc(result.note || '未发现数字签名。') + '</p>';
    }
    html += '</div>';

    if (result.hasSignature) {
      result.signatures.forEach(s => { html += signatureCard(s); });
      if (result.uncoveredParts && result.uncoveredParts.length) {
        html += '<div class="card"><h3>未被签名覆盖的部件（' + result.uncoveredParts.length + '）</h3>'
          + '<ul class="plain">' + result.uncoveredParts.map(n => '<li><code>' + esc(n) + '</code></li>').join('') + '</ul>'
          + '<p class="hint">这些部件不在签名的覆盖范围，签名只能证明其余内容未被改动；若它们不是 Office 常规内容，建议向出件人确认。</p></div>';
      }
    }
    return html;
  }

  // ------------------------------------------------------------- 事件绑定
  function bind() {
    const drop = $('#drop');
    const input = $('#file');
    const results = $('#results');
    if (!drop || !input || !results) return;

    const pickBtn = $('#pick');
    if (pickBtn) pickBtn.addEventListener('click', e => { e.stopPropagation(); input.click(); });
    drop.addEventListener('click', () => input.click());
    input.addEventListener('change', () => {
      handleFiles(Array.from(input.files || []), results);
      input.value = '';
    });

    ['dragenter', 'dragover'].forEach(t =>
      drop.addEventListener(t, e => { e.preventDefault(); drop.classList.add('over'); }));
    ['dragleave'].forEach(t =>
      drop.addEventListener(t, e => { if (!drop.contains(e.relatedTarget)) drop.classList.remove('over'); }));
    drop.addEventListener('drop', e => {
      e.preventDefault();
      drop.classList.remove('over');
      handleFiles(Array.from((e.dataTransfer && e.dataTransfer.files) || []), results);
    });
    document.addEventListener('dragover', e => e.preventDefault());
    document.addEventListener('drop', e => e.preventDefault());
  }

  async function handleFiles(files, results) {
    if (!files.length) return;
    for (const f of files) await oneFile(f, results);
  }

  async function oneFile(file, results) {
    const node = document.createElement('div');
    node.innerHTML = '<div class="loading">正在核验 ' + esc(file.name) + ' …</div>';
    results.appendChild(node);
    try {
      const bytes = new Uint8Array(await file.arrayBuffer());
      const result = await PVM.Verify.verifyPackage(bytes);
      node.innerHTML = render(file, result);
    } catch (e) {
      node.innerHTML = '<div class="card"><p class="fname">' + esc(file.name) + '</p>'
        + '<p class="failed">核验失败：' + esc(e && e.message ? e.message : String(e)) + '</p></div>';
    }
  }

  if (document.readyState === 'loading') document.addEventListener('DOMContentLoaded', bind);
  else bind();
})();
