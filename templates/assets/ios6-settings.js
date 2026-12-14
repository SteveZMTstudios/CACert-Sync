var LAST_CHAIN_RESULT = null;
function getProbeEndpoints() {
  if (window.CACERT_PROBE_ENDPOINTS && window.CACERT_PROBE_ENDPOINTS.length) {
    return window.CACERT_PROBE_ENDPOINTS;
  }
  if (window.CACERT_CONFIG && window.CACERT_CONFIG.probeEndpoints && window.CACERT_CONFIG.probeEndpoints.length) {
    return window.CACERT_CONFIG.probeEndpoints;
  }
  var form = document.getElementById('chainForm');
  if (form && form.action) {
    return [form.action.replace(/\/chain(?:\?.*)?$/, '')];
  }
  return [];
}
function getDirectApis() {
  if (window.CACERT_CONFIG && window.CACERT_CONFIG.directApis && window.CACERT_CONFIG.directApis.length) {
    return window.CACERT_CONFIG.directApis;
  }
  if (window.CACERT_CONFIG && typeof window.CACERT_CONFIG.directApiOrigin === 'string' && window.CACERT_CONFIG.directApiOrigin) {
    return [{
      type: 'a2z',
      origin: window.CACERT_CONFIG.directApiOrigin
    }];
  }
  return [];
}
function t(zh, en) {
  if (typeof window.currentLang !== 'undefined' && window.currentLang === 'en') {
    return en;
  }
  return zh;
}
function getCertIndex() {
  if (window.CACERT_INDEX && window.CACERT_INDEX.length) {
    return window.CACERT_INDEX;
  }
  return [];
}
function clearElement(el) {
  while (el && el.firstChild) {
    el.removeChild(el.firstChild);
  }
}
function appendTextEl(parent, tagName, className, text) {
  var el = document.createElement(tagName);
  if (className) {
    el.className = className;
  }
  el.appendChild(document.createTextNode(text));
  parent.appendChild(el);
  return el;
}
function normalizeHex(str) {
  return String(str || '').replace(/[^0-9a-fA-F]/g, '').toLowerCase();
}
function parseDNField(dn, key) {
  if (!dn) {
    return '';
  }
  var regex = new RegExp('(?:^|,\\s*)' + key + '=([^,]+)');
  var match = dn.match(regex);
  return match ? match[1].trim() : '';
}
function hideItem(item) {
  item.style.display = 'none';
  var card = document.getElementById(item.id.replace('container_', 'card_'));
  if (card) {
    card.style.display = 'none';
  }
  item.className = item.className.replace(/\bexpanded\b/g, '').replace(/\bcert-highlight\b/g, '');
}
function showItem(item, highlight) {
  item.style.display = '';
  if (highlight) {
    if (item.className.indexOf('cert-highlight') === -1) {
      item.className += ' cert-highlight';
    }
  } else {
    item.className = item.className.replace(/\bcert-highlight\b/g, '');
  }
}
function searchTable() {
  try {
    var input = document.getElementById('searchInput');
    var filter = (input && input.value ? input.value : '').replace(/^\s+|\s+$/g, '').toUpperCase();
    var listContainer = document.getElementById('certList');
    var items = listContainer ? listContainer.getElementsByClassName('ios-list-item-container') : [];
    var index = getCertIndex();
    var byId = {};
    var i;
    for (i = 0; i < index.length; i++) {
      byId['container_' + index[i].id] = index[i];
    }
    for (i = 0; i < items.length; i++) {
      var item = items[i];
      if (!filter) {
        showItem(item, false);
        continue;
      }
      var rec = byId[item.id];
      var haystack = rec && rec.searchText ? rec.searchText.toUpperCase() : (item.textContent || item.innerText || '').toUpperCase();
      if (haystack.indexOf(filter) > -1) {
        showItem(item, false);
      } else {
        hideItem(item);
      }
    }
  } catch (e) {
    var listContainer2 = document.getElementById('certList');
    var items2 = listContainer2 ? listContainer2.getElementsByClassName('ios-list-item-container') : [];
    for (var k = 0; k < items2.length; k++) {
      showItem(items2[k], false);
    }
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function findMatchingIndexRecords(certInfo) {
  var index = getCertIndex();
  var matches = [];
  var seen = {};
  var sha256 = normalizeHex(certInfo.sha256);
  var sha1 = normalizeHex(certInfo.sha1);
  var spki = normalizeHex(certInfo.spkiSha256);
  var i;
  for (i = 0; i < index.length; i++) {
    var rec = index[i];
    var hit = false;
    if (sha256 && rec.sha256 && rec.sha256.toLowerCase() === sha256) {
      hit = true;
    } else if (sha1 && rec.sha1 && rec.sha1.toLowerCase() === sha1) {
      hit = true;
    } else if (spki && rec.spkiSha256 && rec.spkiSha256.toLowerCase() === spki) {
      hit = true;
    }
    if (hit && !seen[rec.id]) {
      seen[rec.id] = true;
      matches.push(rec);
    }
  }

  // Secondary match by exact root CN/O when hashes are unavailable (e.g. CT-only).
  // A cross-signed root has a different SHA-256 than the self-signed trust
  // anchor but the same subject/key, so terminal chain elements may match by name.
  if (matches.length === 0 && certInfo.subject && (certInfo.selfSigned || certInfo.terminal || certInfo.role === 'root')) {
    var subjCN = parseDNField(certInfo.subject, 'CN').toLowerCase();
    var subjO = parseDNField(certInfo.subject, 'O').toLowerCase();
    for (i = 0; i < index.length; i++) {
      var rec2 = index[i];
      var nameL = (rec2.name || '').toLowerCase();
      if (subjCN && nameL === subjCN || subjO && nameL === subjO) {
        if (!seen[rec2.id]) {
          seen[rec2.id] = true;
          matches.push(rec2);
        }
      }
    }
  }
  return matches;
}
function dnMatches(dnA, dnB) {
  if (!dnA || !dnB) {
    return false;
  }
  var a = String(dnA).replace(/\s+/g, ' ').toLowerCase();
  var b = String(dnB).replace(/\s+/g, ' ').toLowerCase();
  if (a === b) {
    return true;
  }
  var cnA = parseDNField(dnA, 'CN').toLowerCase();
  var cnB = parseDNField(dnB, 'CN').toLowerCase();
  if (cnA && cnB) {
    return cnA === cnB;
  }
  var oA = parseDNField(dnA, 'O').toLowerCase();
  var oB = parseDNField(dnB, 'O').toLowerCase();
  return Boolean(oA && oB && oA === oB);
}
function findMatchingRootByIssuer(issuerDn) {
  if (!issuerDn) {
    return [];
  }
  var index = getCertIndex();
  var issCN = parseDNField(issuerDn, 'CN').toLowerCase();
  var issO = parseDNField(issuerDn, 'O').toLowerCase();
  var matches = [];
  var seen = {};
  for (var i = 0; i < index.length; i++) {
    var rec = index[i];
    var nameL = (rec.name || '').toLowerCase();
    if (issCN && nameL === issCN || issO && nameL === issO) {
      if (!seen[rec.id]) {
        seen[rec.id] = true;
        matches.push(rec);
      }
    }
  }
  matches.sort(function (a, b) {
    var aTls = a.purposes && a.purposes.indexOf('tls') !== -1 ? 0 : 1;
    var bTls = b.purposes && b.purposes.indexOf('tls') !== -1 ? 0 : 1;
    return aTls - bTls;
  });
  return matches;
}
function filterListByMatchedIds(matchedIds) {
  var listContainer = document.getElementById('certList');
  if (!listContainer) {
    return;
  }
  var items = listContainer.getElementsByClassName('ios-list-item-container');
  var idMap = {};
  var i;
  for (i = 0; i < matchedIds.length; i++) {
    idMap['container_' + matchedIds[i]] = true;
  }
  for (i = 0; i < items.length; i++) {
    if (matchedIds.length === 0 || idMap[items[i].id]) {
      showItem(items[i], matchedIds.length > 0);
    } else {
      hideItem(items[i]);
    }
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function fetchJsonWithTimeout(url, timeoutMs, reqOpts) {
  var method = reqOpts && reqOpts.method ? reqOpts.method : 'GET';
  var bodyStr = reqOpts && reqOpts.body ? reqOpts.body : null;
  return new Promise(function (resolve, reject) {
    var settled = false;
    var timer = setTimeout(function () {
      if (!settled) {
        settled = true;
        reject(new Error('timeout'));
      }
    }, timeoutMs);
    if (typeof window.fetch === 'function') {
      var controller = typeof AbortController === 'function' ? new AbortController() : null;
      var headers = {
        'Accept': 'application/json'
      };
      if (bodyStr) {
        headers['Content-Type'] = 'application/json';
      }
      var opts = {
        method: method,
        headers: headers
      };
      if (bodyStr) {
        opts.body = bodyStr;
      }
      if (controller) {
        opts.signal = controller.signal;
      }
      window.fetch(url, opts).then(function (resp) {
        return resp.json().then(function (data) {
          return {
            ok: resp.ok,
            status: resp.status,
            data: data
          };
        });
      }).then(function (res) {
        clearTimeout(timer);
        if (settled) {
          return;
        }
        settled = true;
        if (!res.ok) {
          reject(new Error(res.data && res.data.error || 'HTTP ' + res.status));
        } else {
          resolve(res.data);
        }
      })["catch"](function (err) {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          if (controller) {
            try {
              controller.abort();
            } catch (_) {}
          }
          reject(err);
        }
      });
      return;
    }
    if (typeof XMLHttpRequest !== 'undefined') {
      var xhr = new XMLHttpRequest();
      xhr.open(method, url, true);
      if (bodyStr) {
        xhr.setRequestHeader('Content-Type', 'application/json');
      }
      xhr.onreadystatechange = function () {
        if (xhr.readyState !== 4 || settled) {
          return;
        }
        clearTimeout(timer);
        settled = true;
        if (xhr.status >= 200 && xhr.status < 300) {
          try {
            resolve(JSON.parse(xhr.responseText));
          } catch (e) {
            reject(new Error('invalid_json'));
          }
        } else {
          reject(new Error('HTTP ' + xhr.status));
        }
      };
      xhr.onerror = function () {
        clearTimeout(timer);
        if (!settled) {
          settled = true;
          reject(new Error('network_error'));
        }
      };
      xhr.send(bodyStr);
      return;
    }
    clearTimeout(timer);
    reject(new Error('no_xhr_or_fetch'));
  });
}
function queryWorkerChain(host, mode) {
  var endpoints = getProbeEndpoints();
  var idx = 0;
  var lastErr = null;
  function nextEndpoint() {
    if (idx >= endpoints.length) {
      return Promise.reject(lastErr || new Error('all_endpoints_failed'));
    }
    var base = endpoints[idx++];
    var url = base + '/chain?host=' + encodeURIComponent(host) + '&mode=' + encodeURIComponent(mode) + '&format=json';
    return fetchJsonWithTimeout(url, 10000)["catch"](function (err) {
      lastErr = err;
      return nextEndpoint();
    });
  }
  return nextEndpoint();
}
function renderChainResult(contract) {
  var resultEl = document.getElementById('chainResults');
  if (!resultEl) {
    return;
  }
  LAST_CHAIN_RESULT = contract;
  resultEl.style.display = '';
  clearElement(resultEl);

  // Shallow-copy mutable arrays/objects so language toggles remain idempotent.
  var view = {
    host: contract.host,
    method: contract.method,
    source: contract.source,
    observedAt: contract.observedAt,
    confidence: contract.confidence,
    chain: contract.chain ? contract.chain.slice() : [],
    roots: contract.roots ? contract.roots.slice() : [],
    verification: contract.verification ? {
      chainComplete: contract.verification.chainComplete,
      timeOk: contract.verification.timeOk,
      errors: contract.verification.errors ? contract.verification.errors.slice() : []
    } : {},
    warnings: contract.warnings ? contract.warnings.slice() : []
  };
  var metaBar = document.createElement('div');
  metaBar.className = 'chain-meta-bar';
  metaBar.appendChild(document.createTextNode(t('域名：', 'Host: ') + (view.host || '') + ' | ' + t('方法：', 'Method: ') + (view.method || '') + ' | ' + t('来源：', 'Source: ') + (view.source || '') + ' | ' + t('置信度：', 'Confidence: ') + (view.confidence || '') + ' | ' + t('时间：', 'Observed: ') + (view.observedAt || '')));
  resultEl.appendChild(metaBar);
  var hasChain = view.chain.length > 0;
  var hasRoots = view.roots.length > 0;
  var matchedRecords = [];
  var matchedIds = [];
  var seenIds = {};
  var i, j, recs;
  function collectMatches(certObj) {
    recs = findMatchingIndexRecords(certObj);
    for (j = 0; j < recs.length; j++) {
      if (!seenIds[recs[j].id]) {
        seenIds[recs[j].id] = true;
        matchedIds.push(recs[j].id);
        matchedRecords.push(recs[j]);
      }
    }
  }

  // Requirement: if full chain is obtained, display the chain; if only root(s) obtained, display only root(s).
  // Always collect local store matches from view.roots as well.
  if (hasRoots) {
    for (i = 0; i < view.roots.length; i++) {
      collectMatches(view.roots[i]);
    }
  }

  // Complete the local chain when the terminal certificate is not self-signed:
  // 1) Cross-signed root (same subject as a local self-signed root)
  // 2) Standard intermediate CA (issuer matches a local self-signed root)
  if (hasChain) {
    var terminalCert = view.chain[view.chain.length - 1];
    if (terminalCert && !terminalCert.selfSigned) {
      var terminalRoots = findMatchingIndexRecords({
        subject: terminalCert.subject,
        issuer: terminalCert.issuer,
        sha1: terminalCert.sha1,
        sha256: terminalCert.sha256,
        spkiSha256: terminalCert.spkiSha256,
        selfSigned: false,
        terminal: true,
        role: terminalCert.role
      });
      if (terminalRoots.length === 0 && terminalCert.issuer) {
        terminalRoots = findMatchingRootByIssuer(terminalCert.issuer);
      }
      if (terminalRoots.length > 0) {
        var localRoot = terminalRoots[0];
        var completedRoot = {
          role: 'root',
          subject: localRoot.name,
          issuer: localRoot.name,
          sha1: localRoot.sha1,
          sha256: localRoot.sha256,
          spkiSha256: localRoot.spkiSha256,
          selfSigned: true,
          localRoot: true,
          file: localRoot.file
        };
        view.chain.push(completedRoot);
        view.roots.push(completedRoot);
        view.verification.chainComplete = true;
        if (view.warnings.indexOf('chain_completed_with_local_root') === -1) {
          view.warnings.push('chain_completed_with_local_root');
        }
      }
    }

    // Verify chain continuity from leaf upward so users know if the server omitted an intermediate CA.
    var chainBroken = false;
    for (i = 0; i < view.chain.length - 1; i++) {
      var cur = view.chain[i];
      var nextCert = view.chain[i + 1];
      if (cur && cur.issuer && nextCert && nextCert.subject && !dnMatches(cur.issuer, nextCert.subject)) {
        chainBroken = true;
        break;
      }
    }
    if (view.chain.length === 1 && view.chain[0] && !view.chain[0].selfSigned) {
      chainBroken = true;
    }
    if (chainBroken && view.warnings.indexOf('incomplete_server_chain') === -1) {
      view.warnings.push('incomplete_server_chain');
    }
  }
  if (hasChain) {
    appendTextEl(resultEl, 'strong', '', t('证书链：', 'Certificate Chain:'));
    var ulChain = document.createElement('ul');
    ulChain.className = 'chain-result-list';
    for (i = 0; i < view.chain.length; i++) {
      var item = view.chain[i];
      if (item.selfSigned || item.role === 'root') {
        collectMatches(item);
      }
      var li = document.createElement('li');
      li.className = 'chain-result-item';
      var badgeCls = item.role === 'root' || item.selfSigned ? 'chain-badge chain-badge-root' : 'chain-badge';
      appendTextEl(li, 'span', badgeCls, String(item.role || 'cert').toUpperCase());
      li.appendChild(document.createTextNode(item.subject || '(unknown)'));
      if (item.localRoot) {
        li.appendChild(document.createTextNode(t('（本地补全根证书）', ' (root completed locally)')));
      }
      if (item.issuer) {
        li.appendChild(document.createElement('br'));
        li.appendChild(document.createTextNode(t('颁发者：', 'Issuer: ') + item.issuer));
      }
      if (item.sha256 || item.sha1) {
        li.appendChild(document.createElement('br'));
        li.appendChild(document.createTextNode((item.sha256 ? 'SHA-256: ' + item.sha256 + ' ' : '') + (item.sha1 ? 'SHA-1: ' + item.sha1 : '')));
      }
      ulChain.appendChild(li);
    }
    resultEl.appendChild(ulChain);
  } else if (hasRoots) {
    appendTextEl(resultEl, 'strong', '', t('根证书：', 'Root Certificate(s):'));
    var ulRoots = document.createElement('ul');
    ulRoots.className = 'chain-result-list';
    for (i = 0; i < view.roots.length; i++) {
      var root = view.roots[i];
      collectMatches(root);
      var liR = document.createElement('li');
      liR.className = 'chain-result-item';
      appendTextEl(liR, 'span', 'chain-badge chain-badge-root', 'ROOT');
      liR.appendChild(document.createTextNode(root.subject || '(unknown)'));
      if (root.sha256 || root.sha1) {
        liR.appendChild(document.createElement('br'));
        liR.appendChild(document.createTextNode((root.sha256 ? 'SHA-256: ' + root.sha256 + ' ' : '') + (root.sha1 ? 'SHA-1: ' + root.sha1 : '')));
      }
      ulRoots.appendChild(liR);
    }
    resultEl.appendChild(ulRoots);
  } else {
    appendTextEl(resultEl, 'div', '', t('未获取到有效的证书链或根证书。', 'No certificate chain or root certificate was returned.'));
  }
  if (matchedRecords.length > 0) {
    var matchBox = document.createElement('div');
    matchBox.appendChild(document.createTextNode(t('在本库中匹配到以下可信根证书（已自动筛选）：', 'Matched trusted root(s) in this store (filtered below): ')));
    for (i = 0; i < matchedRecords.length; i++) {
      if (i > 0) {
        matchBox.appendChild(document.createTextNode(' , '));
      }
      var a = document.createElement('a');
      a.href = matchedRecords[i].file;
      a.target = '_blank';
      a.appendChild(document.createTextNode(matchedRecords[i].name));
      matchBox.appendChild(a);
    }
    resultEl.appendChild(matchBox);
    filterListByMatchedIds(matchedIds);
  } else if (hasChain || hasRoots) {
    appendTextEl(resultEl, 'div', '', t('未在本库中匹配到根证书（若当前为 CT 历史记录，可能仅返回了叶证书与中间颁发者）。', 'No matching root certificate found in this store (CT history may only include leaf and intermediate issuer).'));
  }
  if (view.warnings.length > 0) {
    var warnDiv = document.createElement('div');
    appendTextEl(warnDiv, 'span', 'chain-badge chain-badge-warn', t('提示', 'Note'));
    var warningTexts = [];
    for (i = 0; i < view.warnings.length; i++) {
      var w = view.warnings[i];
      if (w === 'incomplete_server_chain') {
        warningTexts.push(t('目标服务器未下发完整中间证书；不支持自动 AIA 下载的旧系统即使安装根证书仍可能无法建立 HTTPS 连接。', 'Server omitted intermediate CA certificate(s); legacy clients without AIA chasing may still fail HTTPS even after installing the root.'));
      } else if (w === 'chain_completed_with_local_root') {
        warningTexts.push(t('已从本库自动补全对应的可信根证书，安装下方匹配的根证书即可信任该链。', 'Matched trusted root was completed locally; installing the matched root below completes trust for this chain.'));
      } else {
        warningTexts.push(w);
      }
    }
    warnDiv.appendChild(document.createTextNode(warningTexts.join(' | ')));
    resultEl.appendChild(warnDiv);
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function normalizeA2zBrowserResponse(host, json) {
  var result = json && json.result;
  if (!result || !result.ok) {
    return null;
  }
  var rawChain = result.chain && result.chain.length ? result.chain.slice() : [];
  if (rawChain.length === 0 && result.leaf) {
    rawChain.push(result.leaf);
  }
  if (rawChain.length === 0) {
    return null;
  }
  var chain = [];
  var roots = [];
  for (var i = 0; i < rawChain.length; i++) {
    var item = rawChain[i];
    var subj = item.subject || '';
    var iss = item.issuer || '';
    var selfSigned = Boolean(subj && subj === iss);
    var role = i === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate';
    var entry = {
      role: role,
      subject: subj,
      issuer: iss,
      sha1: (item.thumbprint || '').toLowerCase(),
      sha256: '',
      spkiSha256: '',
      notBefore: item.notBefore || '',
      notAfter: item.notAfter || '',
      selfSigned: selfSigned
    };
    chain.push(entry);
    if (selfSigned) {
      roots.push(entry);
    }
  }
  return {
    host: host,
    method: 'browser-direct-api',
    source: 'a2z.tools',
    observedAt: new Date().toISOString(),
    confidence: 'cached',
    chain: chain,
    roots: roots,
    verification: {
      chainComplete: roots.length > 0,
      timeOk: true,
      errors: []
    },
    warnings: []
  };
}
function normalizeCertSpotterBrowserResponse(host, entries) {
  if (!entries || !entries.length) {
    return null;
  }
  var nowMs = new Date().getTime();
  var active = [];
  var i;
  for (i = 0; i < entries.length; i++) {
    var e = entries[i];
    if (!e || e.revoked === true) {
      continue;
    }
    var naMs = e.not_after ? Date.parse(e.not_after) : 0;
    if (naMs && naMs > nowMs) {
      active.push(e);
    }
  }
  var pool = active.length > 0 ? active : entries;
  pool.sort(function (a, b) {
    var ta = a && a.not_before ? Date.parse(a.not_before) || 0 : 0;
    var tb = b && b.not_before ? Date.parse(b.not_before) || 0 : 0;
    return tb - ta;
  });
  var latest = pool[0];
  if (!latest) {
    return null;
  }
  var dnsList = latest.dns_names && latest.dns_names.length ? latest.dns_names : [];
  var subj = dnsList.length ? 'CN=' + dnsList[0] : 'CN=' + host;
  var issuerName = latest.issuer && latest.issuer.name ? latest.issuer.name : '';
  return {
    host: host,
    method: 'browser-direct-ct',
    source: 'certspotter.com',
    observedAt: new Date().toISOString(),
    confidence: 'historical',
    chain: [{
      role: 'leaf',
      subject: subj,
      issuer: issuerName,
      sha1: '',
      sha256: (latest.cert_sha256 || '').toLowerCase(),
      spkiSha256: '',
      notBefore: latest.not_before || '',
      notAfter: latest.not_after || '',
      selfSigned: false
    }],
    roots: [],
    verification: {
      chainComplete: false,
      timeOk: active.length > 0,
      errors: []
    },
    warnings: ['ct_history_only_leaf_issuer_no_verified_root']
  };
}
function formatDnObj(dnObj) {
  if (!dnObj) {
    return '';
  }
  if (typeof dnObj === 'string') {
    return dnObj;
  }
  var pairs = [['CN', dnObj.CN || dnObj.commonName], ['OU', dnObj.OU || dnObj.organizationalUnitName], ['O', dnObj.O || dnObj.organizationName], ['L', dnObj.L || dnObj.localityName], ['ST', dnObj.ST || dnObj.stateOrProvinceName], ['C', dnObj.C || dnObj.countryName]];
  var out = [];
  for (var i = 0; i < pairs.length; i++) {
    if (pairs[i][1]) {
      out.push(pairs[i][0] + '=' + pairs[i][1]);
    }
  }
  return out.join(', ');
}
function normalizeDomaineeBrowserResponse(host, json) {
  var data = json && json.data;
  if (!json || !json.ok || !data || !data.chain || !data.chain.length) {
    return null;
  }
  var chain = [];
  var roots = [];
  for (var i = 0; i < data.chain.length; i++) {
    var item = data.chain[i];
    var subj = formatDnObj(item.subject);
    var iss = formatDnObj(item.issuer);
    var selfSigned = Boolean(subj && subj === iss);
    var entry = {
      role: i === 0 ? 'leaf' : selfSigned ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: normalizeHex(item.fingerprint),
      sha256: normalizeHex(item.fingerprint256),
      spkiSha256: '',
      notBefore: item.validFrom || '',
      notAfter: item.validTo || '',
      selfSigned: selfSigned
    };
    chain.push(entry);
    if (selfSigned) {
      roots.push(entry);
    }
  }
  return {
    host: host,
    method: 'browser-direct-api',
    source: 'domainee.dev',
    observedAt: new Date().toISOString(),
    confidence: 'live',
    chain: chain,
    roots: roots,
    verification: {
      chainComplete: roots.length > 0,
      timeOk: true,
      errors: []
    },
    warnings: []
  };
}
function normalizeTrusticoBrowserResponse(host, json) {
  var data = json && json.data;
  if (!json || !json.success || !data || !data.chain || !data.chain.length) {
    return null;
  }
  var chain = [];
  var roots = [];
  for (var i = 0; i < data.chain.length; i++) {
    var item = data.chain[i];
    var info = item.info || item;
    var subj = formatDnObj(info.subject);
    var iss = formatDnObj(info.issuer);
    var trustAnchor = Boolean(item.isTrustAnchor || item.type === 'root');
    var selfSigned = Boolean(subj && subj === iss);
    var fingerprints = info.fingerprints || {};
    var entry = {
      role: i === 0 ? 'leaf' : trustAnchor || selfSigned ? 'root' : 'intermediate',
      subject: subj,
      issuer: iss,
      sha1: normalizeHex(fingerprints.sha1 || info.thumbprint || info.sha1),
      sha256: normalizeHex(fingerprints.sha256 || info.fingerprint256 || info.sha256),
      spkiSha256: '',
      notBefore: info.notBefore || '',
      notAfter: info.notAfter || '',
      selfSigned: selfSigned
    };
    chain.push(entry);
    if (selfSigned) {
      roots.push(entry);
    }
  }
  return {
    host: host,
    method: 'browser-direct-api',
    source: 'trustico.com',
    observedAt: new Date().toISOString(),
    confidence: 'live',
    chain: chain,
    roots: roots,
    verification: {
      chainComplete: roots.length > 0,
      timeOk: true,
      errors: []
    },
    warnings: []
  };
}
function querySingleDirectApi(apiSpec, host) {
  if (!apiSpec || !apiSpec.origin) {
    return Promise.reject(new Error('invalid_direct_api'));
  }
  if (apiSpec.type === 'domainee') {
    var domUrl = apiSpec.origin + '/v1/tools/ssl-check?host=' + encodeURIComponent(host);
    return fetchJsonWithTimeout(domUrl, 8000).then(function (json) {
      var contract = normalizeDomaineeBrowserResponse(host, json);
      if (!contract) {
        throw new Error('domainee_empty');
      }
      return contract;
    });
  }
  if (apiSpec.type === 'trustico') {
    var trUrl = apiSpec.origin + '/api/chain/analyze-url';
    var trOpts = {
      method: 'POST',
      body: JSON.stringify({
        url: 'https://' + host
      })
    };
    return fetchJsonWithTimeout(trUrl, 8000, trOpts).then(function (json) {
      var contract = normalizeTrusticoBrowserResponse(host, json);
      if (!contract) {
        throw new Error('trustico_empty');
      }
      return contract;
    });
  }
  if (apiSpec.type === 'certspotter') {
    var csUrl = apiSpec.origin + '/v1/issuances?domain=' + encodeURIComponent(host) + '&include_subdomains=false&expand=dns_names&expand=issuer';
    return fetchJsonWithTimeout(csUrl, 8000).then(function (json) {
      var contract = normalizeCertSpotterBrowserResponse(host, json);
      if (!contract) {
        throw new Error('certspotter_empty');
      }
      return contract;
    });
  }
  var a2zUrl = apiSpec.origin + '/public-api/v1/ssl/certificate?host=' + encodeURIComponent(host);
  return fetchJsonWithTimeout(a2zUrl, 8000).then(function (json) {
    var contract = normalizeA2zBrowserResponse(host, json);
    if (!contract) {
      throw new Error('local_api_empty');
    }
    return contract;
  });
}
function queryLocalDirectApis(host) {
  var apis = getDirectApis();
  var idx = 0;
  var partial = null;
  var lastErr = null;
  function nextApi() {
    if (idx >= apis.length) {
      if (partial) {
        return Promise.resolve(partial);
      }
      return Promise.reject(lastErr || new Error('all_direct_apis_failed'));
    }
    var spec = apis[idx++];
    return querySingleDirectApi(spec, host).then(function (contract) {
      if (contract.roots && contract.roots.length > 0) {
        return contract;
      }
      if (!partial) {
        partial = contract;
      }
      return nextApi();
    })["catch"](function (err) {
      lastErr = err;
      return nextApi();
    });
  }
  return nextApi();
}
function handleChainFormSubmit(event) {
  var urlInput = document.getElementById('urlInput');
  var resultEl = document.getElementById('chainResults');
  var rawValue = urlInput && typeof urlInput.value === 'string' ? urlInput.value.replace(/^\s+|\s+$/g, '') : '';
  if (!rawValue) {
    if (event && event.preventDefault) {
      event.preventDefault();
    }
    if (resultEl) {
      resultEl.style.display = '';
      clearElement(resultEl);
      appendTextEl(resultEl, 'div', '', t('请输入有效的域名或指纹。', 'Please enter a valid domain or fingerprint.'));
      try {
        updateRoundedCorners();
      } catch (err) {}
    }
    return false;
  }

  // 1. If input is a SHA-1 / SHA-256 fingerprint, match locally in browser first (roots only)
  var fpHex = normalizeHex(rawValue.replace(/^(sha1|sha256):/i, ''));
  if (/^(?:sha1:|sha256:)?[0-9a-fA-F:\s]{40,95}$/.test(rawValue) && (fpHex.length === 40 || fpHex.length === 64)) {
    if (event && event.preventDefault) {
      event.preventDefault();
    }
    var fpQuery = fpHex.length === 64 ? {
      sha256: fpHex
    } : {
      sha1: fpHex
    };
    var matches = findMatchingIndexRecords(fpQuery);
    var rootItems = [];
    for (var m = 0; m < matches.length; m++) {
      rootItems.push({
        subject: matches[m].name,
        issuer: matches[m].name,
        sha1: matches[m].sha1,
        sha256: matches[m].sha256,
        spkiSha256: matches[m].spkiSha256,
        selfSigned: true
      });
    }
    renderChainResult({
      host: rawValue,
      method: 'local-index',
      source: 'cacert-index',
      observedAt: new Date().toISOString(),
      confidence: 'local',
      chain: [],
      roots: rootItems,
      verification: {
        chainComplete: rootItems.length > 0,
        timeOk: true,
        errors: []
      },
      warnings: []
    });
    return false;
  }
  var host = rawValue.replace(/^https?:\/\//i, '').split('/')[0].split(':')[0].toLowerCase();
  if (urlInput) {
    urlInput.value = host;
  }

  // 2. If browser lacks JS network APIs, allow native <form method="get"> submission to Worker HTML endpoint
  if (typeof window.fetch !== 'function' && typeof XMLHttpRequest === 'undefined') {
    return true;
  }
  if (event && event.preventDefault) {
    event.preventDefault();
  }
  if (resultEl) {
    resultEl.style.display = '';
    clearElement(resultEl);
    var loadingBox = document.createElement('div');
    loadingBox.className = 'chain-loading';
    var loadingImg = document.createElement('img');
    loadingImg.src = 'assets/loading.svg';
    loadingImg.alt = '';
    loadingImg.width = 16;
    loadingImg.height = 16;
    loadingImg.className = 'chain-loading-gif';
    loadingBox.appendChild(loadingImg);
    var loadingText = document.createElement('span');
    loadingText.appendChild(document.createTextNode(t('正在查询证书链...', 'Querying certificate chain...')));
    loadingBox.appendChild(loadingText);
    resultEl.appendChild(loadingBox);
    try {
      updateRoundedCorners();
    } catch (err) {}
  }

  // 3. Silent auto-probe: local browser-direct APIs (a2z -> certspotter) -> fallback to Worker via JS -> form link fallback
  queryLocalDirectApis(host).then(function (localContract) {
    if (localContract.roots && localContract.roots.length > 0) {
      renderChainResult(localContract);
      return;
    }
    return queryWorkerChain(host, 'auto').then(function (workerContract) {
      renderChainResult(workerContract);
    })["catch"](function () {
      localContract.warnings.push('no_root_in_local_api_worker_unavailable');
      renderChainResult(localContract);
    });
  })["catch"](function () {
    queryWorkerChain(host, 'auto').then(function (workerContract) {
      renderChainResult(workerContract);
    })["catch"](function (err) {
      if (!resultEl) {
        return;
      }
      clearElement(resultEl);
      var msg = err && err.message ? err.message : String(err);
      appendTextEl(resultEl, 'div', '', t('JS 检测失败（' + msg + '）。您仍可通过表单直接打开服务端结果页：', 'JS probe failed (' + msg + '). You can open the server-rendered result page directly: '));
      var endpoints = getProbeEndpoints();
      if (endpoints.length > 0) {
        var formFallbackLink = document.createElement('a');
        formFallbackLink.href = endpoints[0] + '/chain?host=' + encodeURIComponent(host) + '&mode=auto&format=html';
        formFallbackLink.target = '_blank';
        formFallbackLink.appendChild(document.createTextNode(t('打开服务端检测结果', 'Open server result')));
        resultEl.appendChild(formFallbackLink);
      }
      try {
        updateRoundedCorners();
      } catch (e2) {}
    });
  });
  return false;
}
function resetTable() {
  LAST_CHAIN_RESULT = null;
  filterListByMatchedIds([]);
  var resultEl = document.getElementById('chainResults');
  if (resultEl) {
    clearElement(resultEl);
    resultEl.style.display = 'none';
  }
  var urlInput = document.getElementById('urlInput');
  if (urlInput) {
    urlInput.value = '';
  }
  var searchInput = document.getElementById('searchInput');
  if (searchInput) {
    searchInput.value = '';
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function animateSlideToggle(el, expand) {
  if (!el) {
    return;
  }
  if (el._slideTimer) {
    clearTimeout(el._slideTimer);
    el._slideTimer = null;
  }
  // Skip animations on iPhone/iOS/legacy devices to avoid layout freeze on low-end CPUs.
  var useFade = 'transition' in el.style && !isMobileOrLegacyDevice();
  if (!useFade || !expand) {
    el.style.transition = '';
    el.style.opacity = '';
    el.style.display = expand ? '' : 'none';
    return;
  }
  el.style.opacity = '0';
  el.style.display = '';
  el.style.transition = 'opacity 0.16s ease-out';
  el._slideTimer = setTimeout(function () {
    el.style.opacity = '1';
    el._slideTimer = setTimeout(function () {
      el.style.transition = '';
      el.style.opacity = '';
      el._slideTimer = null;
    }, 180);
  }, 16);
}
var _certIndexById = null;
function findIndexRecordById(certId) {
  if (!_certIndexById) {
    _certIndexById = {};
    var idx = getCertIndex();
    for (var i = 0; i < idx.length; i++) {
      _certIndexById[idx[i].id] = idx[i];
    }
  }
  return _certIndexById[certId] || null;
}
function formatFingerprintColons(hex) {
  if (!hex || hex === '未知') {
    return t('未知', 'Unknown');
  }
  var clean = String(hex).replace(/:/g, '').toUpperCase();
  var out = [];
  for (var i = 0; i < clean.length; i += 2) {
    out.push(clean.substring(i, i + 2));
  }
  return out.join(':');
}
function createMetaRow(label, value) {
  var row = document.createElement('div');
  row.className = 'cert-metadata-row';
  appendTextEl(row, 'span', 'meta-label', label);
  row.appendChild(document.createTextNode(' '));
  appendTextEl(row, 'span', 'meta-value', value);
  return row;
}
function buildCertCardElement(certId, rec) {
  var card = document.createElement('div');
  card.className = 'cert-card';
  card.id = 'card_' + certId;
  card.style.display = 'none';
  var row1 = document.createElement('div');
  row1.className = 'cert-card-row1';
  var colLeft = document.createElement('div');
  colLeft.className = 'cert-card-col-left';
  var img = document.createElement('img');
  img.className = 'cert-card-img';
  img.src = 'assets/settings@128x128.png';
  img.width = 128;
  img.height = 128;
  img.alt = '';
  colLeft.appendChild(img);
  row1.appendChild(colLeft);
  var colRight = document.createElement('div');
  colRight.className = 'cert-card-col-right';
  appendTextEl(colRight, 'h2', 'cert-card-title', rec.name || '');
  appendTextEl(colRight, 'p', 'cert-card-subtitle', rec.issuer || '');
  var statusDiv = document.createElement('div');
  statusDiv.className = 'cert-card-status';
  var iconSpan = document.createElement('span');
  iconSpan.className = 'trusted-icon';
  iconSpan.appendChild(document.createTextNode("\u2713"));
  statusDiv.appendChild(iconSpan);
  statusDiv.appendChild(document.createTextNode(' '));
  appendTextEl(statusDiv, 'span', 'trusted-text', t('可信', 'Trusted'));
  colRight.appendChild(statusDiv);
  var btnLink = document.createElement('a');
  btnLink.href = rec.file || '#';
  btnLink.className = 'cert-card-btn-link';
  btnLink.target = '_blank';
  var btnSpan = document.createElement('span');
  btnSpan.className = 'cert-card-btn';
  btnSpan.id = 'btn_' + certId;
  btnSpan.appendChild(document.createTextNode(isMobileOrLegacyDevice() ? t('安装', 'Install') : t('下载', 'Download')));
  btnLink.appendChild(btnSpan);
  colRight.appendChild(btnLink);
  row1.appendChild(colRight);
  card.appendChild(row1);
  var row2 = document.createElement('div');
  row2.className = 'cert-card-row2';
  row2.appendChild(createMetaRow(t('包含', 'Includes'), t('根证书', 'Root Certificate')));
  row2.appendChild(createMetaRow(t('有效期至', 'Expires on'), rec.validUntil || ''));
  row2.appendChild(createMetaRow(t('文件名', 'Filename'), rec.fileName || ''));
  row2.appendChild(createMetaRow(t('权威来源', 'Authoritative Sources'), rec.sourcesLabel || t('未知', 'Unknown')));
  var moreLink = document.createElement('a');
  moreLink.href = 'javascript:void(0)';
  moreLink.className = 'cert-more-toggle';
  moreLink.id = 'more_toggle_link_' + certId;
  moreLink.onclick = function (ev) {
    return handleMoreToggleClick(ev, certId);
  };
  var moreRow = document.createElement('span');
  moreRow.className = 'ios-list-item cert-more-toggle-row';
  var moreTextWrap = document.createElement('span');
  moreTextWrap.className = 'ios-list-item-text';
  appendTextEl(moreTextWrap, 'span', 'ios-list-item-title more-toggle-title', t('更多详细信息', 'More Details'));
  moreRow.appendChild(moreTextWrap);
  var moreArrow = document.createElement('span');
  moreArrow.className = 'ios-list-arrow more-toggle-arrow';
  moreArrow.id = 'more_arrow_' + certId;
  moreRow.appendChild(moreArrow);
  moreLink.appendChild(moreRow);
  row2.appendChild(moreLink);
  var moreContent = document.createElement('div');
  moreContent.className = 'cert-more-details-content';
  moreContent.id = 'more_content_' + certId;
  moreContent.style.display = 'none';
  moreContent.appendChild(createMetaRow(t('版本', 'Version'), rec.version || ''));
  moreContent.appendChild(createMetaRow(t('序列号', 'Serial Number'), rec.serial || ''));
  moreContent.appendChild(createMetaRow(t('签名算法', 'Signature Algorithm'), rec.sigAlg || ''));
  moreContent.appendChild(createMetaRow(t('颁发者', 'Issuer'), rec.issuerFull || ''));
  moreContent.appendChild(createMetaRow(t('有效期', 'Validity'), (rec.notBefore || '') + ' - ' + (rec.notAfter || '')));
  moreContent.appendChild(createMetaRow(t('使用者', 'Subject'), rec.subjectFull || ''));
  moreContent.appendChild(createMetaRow(t('公钥', 'Public Key'), rec.pubkey || ''));
  moreContent.appendChild(createMetaRow(t('密钥用途', 'Key Usage'), rec.keyUsage || t('无', 'None')));
  moreContent.appendChild(createMetaRow(t('基本约束', 'Basic Constraints'), rec.basicConstraints || t('无', 'None')));
  moreContent.appendChild(createMetaRow(t('SHA-1指纹', 'SHA-1 Fingerprint'), formatFingerprintColons(rec.sha1)));
  moreContent.appendChild(createMetaRow(t('SHA-256指纹', 'SHA-256 Fingerprint'), formatFingerprintColons(rec.sha256)));
  moreContent.appendChild(createMetaRow(t('MD5指纹', 'MD5 Fingerprint'), formatFingerprintColons(rec.md5)));
  row2.appendChild(moreContent);
  card.appendChild(row2);
  return card;
}
function toggleCard(certId, forceState) {
  var card = document.getElementById('card_' + certId);
  var container = document.getElementById('container_' + certId);
  if (!card && forceState !== false && container) {
    var rec = findIndexRecordById(certId);
    if (rec) {
      card = buildCertCardElement(certId, rec);
      container.appendChild(card);
    }
  }
  if (!card) {
    return;
  }
  var isHidden = card.style.display === 'none';
  var targetState = typeof forceState !== 'undefined' ? forceState : isHidden;
  animateSlideToggle(card, targetState);
  if (container) {
    if (targetState) {
      if (container.className.indexOf('expanded') === -1) {
        container.className += ' expanded';
      }
    } else {
      container.className = container.className.replace(/\bexpanded\b/g, '');
    }
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function handleItemClick(event, certId) {
  if (event && event.preventDefault) {
    event.preventDefault();
  } else if (window.event) {
    window.event.returnValue = false;
  }
  toggleCard(certId);
  return false;
}
function isMobileOrLegacyDevice() {
  var ua = navigator.userAgent || '';
  if (/iPad|iPhone|iPod/.test(ua)) {
    return true;
  }
  var androidMatch = ua.match(/Android\s+([0-9\.]+)/);
  if (androidMatch) {
    var version = parseFloat(androidMatch[1]);
    if (!isNaN(version) && version < 9.0) {
      return true;
    }
  }
  var width = window.innerWidth || document.documentElement.clientWidth || document.body.clientWidth || 0;
  if (width > 0 && width < 768) {
    return true;
  }
  return false;
}
function updateRoundedCorners() {
  if (!document.getElementsByClassName) {
    return;
  }
  var groups = document.getElementsByClassName('ios-group');
  var i, j;
  for (i = 0; i < groups.length; i++) {
    var group = groups[i];
    if (group.className.indexOf('rounded') === -1) {
      continue;
    }
    var children = [];
    var listContainer = document.getElementById('certList');
    var isListGroup = false;
    var current = listContainer;
    while (current) {
      if (current === group) {
        isListGroup = true;
        break;
      }
      current = current.parentNode;
    }
    if (isListGroup && listContainer) {
      var items = listContainer.getElementsByClassName('ios-list-item-container');
      for (j = 0; j < items.length; j++) {
        children.push(items[j]);
      }
    } else {
      var cells = group.getElementsByClassName('ios-cell');
      for (j = 0; j < cells.length; j++) {
        if (cells[j].parentNode === group) {
          children.push(cells[j]);
        }
      }
    }
    var firstVisible = null;
    var lastVisible = null;
    for (j = 0; j < children.length; j++) {
      var child = children[j];
      child.className = child.className.replace(/\bios-first-visible\b/g, '').replace(/\bios-last-visible\b/g, '').replace(/^\s+|\s+$/g, '').replace(/\s+/g, ' ');
      if (child.style.display !== 'none') {
        if (!firstVisible) {
          firstVisible = child;
        }
        lastVisible = child;
      }
    }
    if (firstVisible && firstVisible.className.indexOf('ios-first-visible') === -1) {
      firstVisible.className += ' ios-first-visible';
    }
    if (lastVisible && lastVisible.className.indexOf('ios-last-visible') === -1) {
      lastVisible.className += ' ios-last-visible';
    }
  }
}
function updateDownloadButtons() {
  var isMobile = isMobileOrLegacyDevice();
  var buttons = document.getElementsByClassName('cert-card-btn');
  for (var i = 0; i < buttons.length; i++) {
    buttons[i].textContent = isMobile ? '安装' : '下载';
  }
}
function toggleMoreDetails(certId) {
  var content = document.getElementById('more_content_' + certId);
  var toggleLink = document.getElementById('more_toggle_link_' + certId);
  if (!content) {
    return;
  }
  var isHidden = content.style.display === 'none';
  animateSlideToggle(content, isHidden);
  if (toggleLink) {
    if (isHidden) {
      if (toggleLink.className.indexOf('expanded') === -1) {
        toggleLink.className += ' expanded';
      }
    } else {
      toggleLink.className = toggleLink.className.replace(/\bexpanded\b/g, '');
    }
  }
  try {
    updateRoundedCorners();
  } catch (err) {}
}
function handleMoreToggleClick(event, certId) {
  if (event && event.preventDefault) {
    event.preventDefault();
  } else if (window.event) {
    window.event.returnValue = false;
  }
  toggleMoreDetails(certId);
  return false;
}
window.rerenderActiveResults = function () {
  if (LAST_CHAIN_RESULT) {
    renderChainResult(LAST_CHAIN_RESULT);
  }
};
var TRANSPARENCY_REPO = 'SteveZMTstudios/CACert-Sync';
var TRANSPARENCY_IDENTITIES = ['https://github.com/SteveZMTstudios/CACert-Sync/.github/workflows/sync-certificates.yml@refs/heads/main', 'https://github.com/stevezmtstudios/CACert-Sync/.github/workflows/sync-certificates.yml@refs/heads/main'];
var TRANSPARENCY_ISSUER = 'https://token.actions.githubusercontent.com';
var TRANSPARENCY_TUF_ROOT = 'https://tuf-repo-cdn.sigstore.dev/1.root.json';
var TRANSPARENCY = {
  state: 'pending',
  sourceCommit: '',
  checked: 0,
  reasonZh: '',
  reasonEn: ''
};
function transparencyCopy(zh, en) {
  var lang = typeof window.currentLang !== 'undefined' ? window.currentLang : 'zh';
  return lang === 'en' ? en : zh;
}
function setTransparencyIcon(state) {
  var icon = document.getElementById('transparencyIcon');
  if (icon) {
    icon.src = 'assets/transparency-' + state + '.svg';
  }
}
window.renderTransparencyStatus = function () {
  var statusEl = document.getElementById('transparencyStatus');
  var detailEl = document.getElementById('transparencyDetail');
  var cell = document.getElementById('transparencyCell');
  if (!statusEl || !detailEl) {
    return;
  }
  setTransparencyIcon(TRANSPARENCY.state === 'ok' ? 'ok' : TRANSPARENCY.state === 'checking' ? 'checking' : 'fail');
  if (TRANSPARENCY.state === 'ok') {
    statusEl.textContent = transparencyCopy('根证书来源可经受透明计算检验。', 'Root certificate provenance passes transparent-computing verification.');
    if (cell) {
      cell.className = 'ios-cell info-cell';
    }
    detailEl.textContent = transparencyCopy('构建输入提交 ' + TRANSPARENCY.sourceCommit + '；GitHub Attestation bundle 已通过 Sigstore 签名、证书链、工作流身份与主体摘要核验；本页 ' + TRANSPARENCY.checked + ' 个文件与证据一致。', 'Build input commit ' + TRANSPARENCY.sourceCommit + '; the GitHub attestation bundle passed Sigstore signature, certificate-chain, workflow-identity, and subject-digest verification; all ' + TRANSPARENCY.checked + ' checked files match the evidence.');
  } else if (TRANSPARENCY.state === 'checking') {
    statusEl.textContent = transparencyCopy('正在核验…', 'Verifying…');
    if (cell) {
      cell.className = 'ios-cell info-cell';
    }
    detailEl.textContent = transparencyCopy('正在验证 Sigstore bundle、工作流身份与产物摘要…', 'Verifying the Sigstore bundle, workflow identity, and artifact digests…');
  } else {
    statusEl.textContent = transparencyCopy('当前状态无法核验。', 'Current state cannot be verified.');
    if (cell) {
      cell.className = 'ios-cell info-cell warning-cell';
    }
    if (TRANSPARENCY.reasonZh || TRANSPARENCY.reasonEn) {
      detailEl.textContent = transparencyCopy(TRANSPARENCY.reasonZh, TRANSPARENCY.reasonEn);
    } else {
      detailEl.textContent = transparencyCopy('需要 JavaScript 与 WebCrypto 才能核验 Sigstore bundle。', 'JavaScript and WebCrypto are required to verify the Sigstore bundle.');
    }
  }
};
function failTransparency(reasonZh, reasonEn) {
  TRANSPARENCY.state = 'fail';
  TRANSPARENCY.reasonZh = reasonZh || '';
  TRANSPARENCY.reasonEn = reasonEn || reasonZh || '';
  window.renderTransparencyStatus();
}
function xhrGet(url, binary, timeoutMs, cb) {
  var xhr = new XMLHttpRequest();
  try {
    xhr.open('GET', url, true);
  } catch (openErr) {
    cb('open-failed');
    return;
  }
  xhr.timeout = timeoutMs || 30000;
  if (binary && 'responseType' in xhr) {
    try {
      xhr.responseType = 'arraybuffer';
    } catch (rtErr) {}
  }
  xhr.onload = function () {
    if (xhr.status >= 200 && xhr.status < 300) {
      cb(null, binary ? xhr.response : xhr.responseText);
    } else if (xhr.status === 404) {
      cb('not-found');
    } else {
      cb('http-' + xhr.status);
    }
  };
  xhr.onerror = function () {
    cb('network');
  };
  xhr.ontimeout = function () {
    cb('timeout');
  };
  xhr.send(null);
}
function getArrayBuffer(url) {
  return new Promise(function (resolve, reject) {
    xhrGet(url, true, 60000, function (err, buffer) {
      if (err) {
        reject(new Error(err));
      } else {
        resolve(buffer);
      }
    });
  });
}
function sha256HexOfBuffer(buffer, cb) {
  if (!window.crypto || !window.crypto.subtle || !window.crypto.subtle.digest) {
    cb('no-webcrypto');
    return;
  }
  window.crypto.subtle.digest('SHA-256', buffer).then(function (digest) {
    var bytes = new Uint8Array(digest);
    var hex = '';
    var i;
    for (i = 0; i < bytes.length; i++) {
      hex += ('0' + bytes[i].toString(16)).slice(-2);
    }
    cb(null, hex);
  }, function () {
    cb('digest-failed');
  });
}
function utf8Decode(buffer) {
  if (window.TextDecoder) {
    return new window.TextDecoder('utf-8').decode(new Uint8Array(buffer));
  }
  var bytes = new Uint8Array(buffer);
  var binary = '';
  var i;
  for (i = 0; i < bytes.length; i += 8192) {
    binary += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(i + 8192, bytes.length)));
  }
  try {
    return decodeURIComponent(escape(binary));
  } catch (decodeErr) {
    return binary;
  }
}
function findEvidenceArtifact(evidence, path) {
  var artifacts = evidence && evidence.artifacts ? evidence.artifacts : [];
  var i;
  for (i = 0; i < artifacts.length; i++) {
    if (artifacts[i] && artifacts[i].path === path) {
      return artifacts[i];
    }
  }
  return null;
}
function verifyLocalArtifacts(evidence, cb) {
  var artifacts = evidence && evidence.artifacts ? evidence.artifacts : [];
  var targets = [];
  var i;
  for (i = 0; i < artifacts.length; i++) {
    var item = artifacts[i];
    if (!item || !item.path) {
      continue;
    }
    if (item.path.indexOf('certs/all/') === 0 || item.path === 'certs/index.json' || item.path === 'certs/index.js' || item.path === 'certs/catalog.xml' || item.path === 'certs/catalog.xsl' || item.path === 'index.html' || item.path === 'assets/ios6-settings.js' || item.path === 'assets/ios6-lang.js' || item.path === 'assets/ios6-legacy-polyfills.js' || item.path === 'assets/ios6-settings.css' || item.path === 'assets/vendor/sigstore-verify.min.js' || item.path === 'assets/transparency-ok.svg' || item.path === 'assets/transparency-fail.svg' || item.path === 'assets/transparency-checking.svg') {
      targets.push(item);
    }
  }
  if (!targets.length) {
    cb({
      zh: '证据中没有可核验的产物。',
      en: 'The evidence contains no verifiable artifacts.'
    });
    return;
  }
  var index = 0;
  var checked = 0;
  function next() {
    if (index >= targets.length) {
      cb(null, checked);
      return;
    }
    var target = targets[index++];
    xhrGet(target.path, true, 30000, function (err, buffer) {
      if (err) {
        cb({
          zh: '无法读取本地产物 ' + target.path + '（' + err + '）。',
          en: 'Cannot read local artifact ' + target.path + ' (' + err + ').'
        });
        return;
      }
      sha256HexOfBuffer(buffer, function (hashErr, hex) {
        if (hashErr) {
          cb({
            zh: '本页无法计算 SHA-256（' + hashErr + '）。',
            en: 'This page cannot compute SHA-256 (' + hashErr + ').'
          });
          return;
        }
        if (hex !== target.sha256) {
          cb({
            zh: '本地产物与证据不一致：' + target.path + '。',
            en: 'A local artifact does not match the evidence: ' + target.path + '.'
          });
          return;
        }
        checked++;
        next();
      });
    });
  }
  next();
}
function verifyLocalArtifactsPromise(evidence) {
  return new Promise(function (resolve, reject) {
    verifyLocalArtifacts(evidence, function (err, checked) {
      if (err) {
        reject({
          bilingual: err
        });
      } else {
        resolve(checked);
      }
    });
  });
}
function setAttestationLink(id, url) {
  if (!url) {
    return false;
  }
  var prefix = 'https://github.com/' + TRANSPARENCY_REPO + '/attestations/';
  if (url.indexOf(prefix) !== 0) {
    return false;
  }
  if (!/[0-9]+\/download$/.test(url)) {
    return false;
  }
  var link = document.getElementById(id);
  if (link) {
    link.href = url;
  }
  return true;
}
function initAttestationLinks() {
  if (!window.XMLHttpRequest) {
    return;
  }
  xhrGet('certs/provenance/attestation-url.txt', false, 15000, function (err, text) {
    if (!err) {
      setAttestationLink('attestationLink', (text || '').replace(/^\s+|\s+$/g, ''));
    }
  });
}
function loadSigstoreVerifier(cb) {
  if (window.SigstoreVerifier && window.SigstoreTrustedRootProvider) {
    cb(null);
    return;
  }
  var script = document.createElement('script');
  script.src = 'assets/vendor/sigstore-verify.min.js';
  script.onload = function () {
    if (window.SigstoreVerifier && window.SigstoreTrustedRootProvider) {
      cb(null);
    } else {
      cb('missing-export');
    }
  };
  script.onerror = function () {
    cb('script-load-failed');
  };
  (document.body || document.documentElement).appendChild(script);
}
function verifyArtifactWithIdentity(verifier, bundle, bytes, index) {
  index = index || 0;
  return verifier.verifyArtifact(TRANSPARENCY_IDENTITIES[index], TRANSPARENCY_ISSUER, bundle, bytes, false)["catch"](function (err) {
    if (index + 1 < TRANSPARENCY_IDENTITIES.length) {
      return verifyArtifactWithIdentity(verifier, bundle, bytes, index + 1);
    }
    throw err;
  });
}
function startTransparencyCheck() {
  if (!document.getElementById('transparencyStatus')) {
    return;
  }
  TRANSPARENCY.state = 'checking';
  window.renderTransparencyStatus();
  if (!window.fetch || !window.Promise || !window.crypto || !window.crypto.subtle || !window.Uint8Array || !window.BigInt || !window.XMLHttpRequest) {
    failTransparency('当前浏览器缺少 WebCrypto、fetch、BigInt 或 Promise，无法验证 Sigstore bundle。', 'This browser lacks WebCrypto, fetch, BigInt, or Promise, so the Sigstore bundle cannot be verified.');
    return;
  }
  loadSigstoreVerifier(function (loadErr) {
    if (loadErr) {
      failTransparency('Sigstore 验证器加载失败（' + loadErr + '）。', 'Failed to load the Sigstore verifier (' + loadErr + ').');
      return;
    }
    var verifier = new window.SigstoreVerifier();
    var rootProvider;
    fetch(TRANSPARENCY_TUF_ROOT, {
      cache: 'no-store',
      mode: 'cors'
    }).then(function (response) {
      if (!response.ok) {
        throw new Error('TUF root HTTP ' + response.status);
      }
      return response.text();
    }).then(function (rootText) {
      rootProvider = new window.SigstoreTrustedRootProvider({
        initialRoot: rootText
      });
      return verifier.loadSigstoreRootWithTUF(rootProvider);
    }).then(function () {
      return Promise.all([getArrayBuffer('certs/provenance/evidence.json'), getArrayBuffer('certs/provenance/attestation/build.json')]);
    }).then(function (buffers) {
      var evidenceBuffer = buffers[0];
      var bundleBuffer = buffers[1];
      var evidence;
      var bundle;
      try {
        evidence = JSON.parse(utf8Decode(evidenceBuffer));
        bundle = JSON.parse(utf8Decode(bundleBuffer));
      } catch (jsonErr) {
        throw new Error('evidence or attestation bundle is not valid JSON');
      }
      if (!evidence || evidence.schema !== 'cacert-sync.transparency/v1') {
        throw new Error('unsupported evidence schema');
      }
      if (!bundle || !bundle.dsseEnvelope || !bundle.dsseEnvelope.signatures || !bundle.dsseEnvelope.signatures.length || !bundle.verificationMaterial) {
        throw new Error('attestation bundle lacks a DSSE signature or verification material');
      }
      if (!evidence.build || !evidence.build.run_url || evidence.build.environment !== 'github-actions') {
        throw new Error('evidence was not produced by GitHub Actions');
      }
      var pemArtifact = findEvidenceArtifact(evidence, 'certs/all/cacerts.pem');
      if (!pemArtifact) {
        throw new Error('evidence has no cacerts.pem digest');
      }
      return verifyArtifactWithIdentity(verifier, bundle, new Uint8Array(evidenceBuffer)).then(function () {
        return getArrayBuffer('certs/all/cacerts.pem');
      }).then(function (pemBuffer) {
        return verifyArtifactWithIdentity(verifier, bundle, new Uint8Array(pemBuffer));
      }).then(function () {
        return verifyLocalArtifactsPromise(evidence);
      }).then(function (checked) {
        return {
          evidence: evidence,
          checked: checked
        };
      });
    }).then(function (result) {
      TRANSPARENCY.sourceCommit = String(result.evidence.build && result.evidence.build.source_commit || '').substring(0, 12);
      TRANSPARENCY.checked = result.checked;
      TRANSPARENCY.state = 'ok';
      TRANSPARENCY.reasonZh = '';
      TRANSPARENCY.reasonEn = '';
      window.renderTransparencyStatus();
    })["catch"](function (err) {
      if (err && err.bilingual) {
        failTransparency(err.bilingual.zh, err.bilingual.en);
        return;
      }
      var message = String(err && err.message ? err.message : err);
      failTransparency('Sigstore 核验失败：' + message, 'Sigstore verification failed: ' + message);
    });
  });
}
(function () {
  if (document.body) {
    document.body.className = document.body.className.replace(/\bno-js\b/, '') + ' js-enabled';
  }
  var yearSpan = document.getElementById('copyright-year');
  if (yearSpan) {
    yearSpan.textContent = String(new Date().getFullYear());
  }
  var chainResults = document.getElementById('chainResults');
  if (chainResults) {
    chainResults.style.display = 'none';
  }
  updateDownloadButtons();
  try {
    updateRoundedCorners();
  } catch (err) {}
  initAttestationLinks();
  startTransparencyCheck();
})();
