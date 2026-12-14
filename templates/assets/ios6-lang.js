var currentLang = 'zh';
window.currentLang = currentLang;
function updateText(id, text) {
  var el = document.getElementById(id);
  if (el) {
    el.textContent = text;
  }
}
function updatePlaceholder(id, text) {
  var el = document.getElementById(id);
  if (el && el.setAttribute) {
    el.setAttribute('placeholder', text);
  }
}
function initLang() {
  var saved = null;
  try {
    saved = localStorage.getItem('lang');
  } catch (e) {}
  if (!saved) {
    var navLang = navigator.language || navigator.userLanguage || '';
    saved = navLang.toLowerCase().indexOf('en') === 0 ? 'en' : 'zh';
  }
  setLanguage(saved);
}
function setLanguage(lang) {
  currentLang = lang;
  window.currentLang = lang;
  try {
    localStorage.setItem('lang', lang);
  } catch (e) {}
  var isEn = lang === 'en';
  var btn = document.getElementById('langSwitchBtn');
  if (btn) {
    btn.textContent = isEn ? '简体中文' : 'English';
  }
  updateText('pageNavTitle', isEn ? 'Trusted CA Store' : '可信CA证书库');
  updateText('heroTitle', isEn ? 'Certificate Settings' : '证书管理');
  updateText('statusHeader', isEn ? 'Status' : '状态');
  updateText('transparencyStatus', isEn ? 'Current state cannot be verified.' : '当前状态无法核验。');
  updateText('transparencyDetail', isEn ? 'JavaScript and WebCrypto are required to verify the Sigstore bundle.' : '需要 JavaScript 与 WebCrypto 才能核验 Sigstore bundle。');
  updateText('attestationLink', isEn ? 'Download GitHub attestation bundle' : 'GitHub Attestation bundle 下载');
  updateText('evidenceLink', isEn ? 'Build evidence evidence.json' : '构建证据 evidence.json');
  updateText('libraryLink', isEn ? 'Per-certificate digests library.sha256' : '逐证书摘要 library.sha256');
  updateText('runLink', isEn ? 'Workflow run' : '工作流运行记录');
  updateText('downloadHeader', isEn ? 'Certificate Bundle Downloads' : '证书聚合下载');
  updateText('chainHeader', isEn ? 'Certificate Chain Diagnostics' : '证书链检测');
  updateText('searchHeader', isEn ? 'Search Certificates' : '搜索证书');
  updatePlaceholder('urlInput', isEn ? 'Domain or URL (e.g. example.com)' : '输入域名或 URL（如 example.com）');
  updatePlaceholder('searchInput', isEn ? 'Search name, issuer, or fingerprint' : '搜索证书名称、发行者或指纹');
  updateText('listHeader', isEn ? 'Downloadable Certificates' : '可下载证书');
  updateText('packLabel', isEn ? 'Combined Certificate Bundles:' : '聚合证书包：');
  updateText('winLabel', isEn ? 'Windows Trusted Root List:' : 'Windows 受信任根列表：');
  updateText('mozLabel', isEn ? 'Mozilla Trusted Root List:' : 'Mozilla 受信任根列表：');
  updateText('btnDownloadPem', isEn ? 'Download PEM' : '下载 PEM');
  updateText('btnDownloadCrt', isEn ? 'Download CRT' : '下载 CRT');
  updateText('btnDownloadP12', isEn ? 'Download P12' : '下载 P12');
  updateText('btnDownloadDer', isEn ? 'Download DER' : '下载 DER');
  updateText('btnDownloadMobileconfig', isEn ? 'Download Mobileconfig' : '下载 Mobileconfig');
  updateText('btnDownloadWin', isEn ? 'Download authrootstl.cab' : '下载 authrootstl.cab');
  updateText('btnDownloadMoz', isEn ? 'Download Mozilla CA Certificate (PEM)' : '下载 Mozilla CA 证书（PEM）');
  updateText('btnCheckChain', isEn ? 'Check' : '检测');
  updateText('btnResetChain', isEn ? 'Reset' : '重置');
  var heroDesc1 = document.getElementById('heroDesc1');
  if (heroDesc1) {
    heroDesc1.textContent = isEn ? 'This repository aggregates authoritative trusted Root CA certificates from Mozilla NSS, Chrome Root Store, Microsoft Windows, and Apple, cross-filtered with OneCRL, CCADB, and Windows disallow lists.' : '此处收集来自 Mozilla NSS（全用途）、Chrome Root Store、Microsoft Windows 与 Apple 的权威可信根证书，并经过 OneCRL、CCADB 与 Windows 吊销清单交叉过滤，可用于旧式浏览器和系统证书库更新。';
  }
  var heroDesc2 = document.getElementById('heroDesc2');
  if (heroDesc2) {
    while (heroDesc2.firstChild) {
      heroDesc2.removeChild(heroDesc2.firstChild);
    }
    heroDesc2.appendChild(document.createTextNode(isEn ? 'Updated periodically from upstream trust stores. Star us on our ' : '证书库定期从上游刷新并支持应急吊销更新，请在 '));
    var link = document.createElement('a');
    link.href = 'https://github.com/stevezmtstudios/CACert-Sync';
    link.target = '_blank';
    link.id = 'heroGithubLink';
    link.appendChild(document.createTextNode(isEn ? 'GitHub Repository' : 'GitHub 仓库'));
    heroDesc2.appendChild(link);
    heroDesc2.appendChild(document.createTextNode(isEn ? '.' : '上给我们星标。'));
  }
  var luCell = document.getElementById('lastUpdatedCell');
  if (luCell) {
    var dateMatch = (luCell.textContent || '').match(/\d{4}-\d{2}-\d{2}/);
    var dateStr = dateMatch ? dateMatch[0] : '未知日期';
    luCell.textContent = isEn ? 'Last Updated: ' + dateStr : '最后更新日期：' + dateStr;
  }
  var ccCell = document.getElementById('certCountCell');
  if (ccCell) {
    var numMatch = (ccCell.textContent || '').match(/\d+/);
    var count = numMatch ? numMatch[0] : '?';
    ccCell.textContent = isEn ? 'Currently containing ' + count + ' certificates' : '当前包含 ' + count + ' 个证书';
  }
  translateFooter(lang);
  translateCardDetails(lang);
  updateDownloadButtonsLang();
  if (typeof window.renderTransparencyStatus === 'function') {
    window.renderTransparencyStatus();
  }
  if (typeof window.rerenderActiveResults === 'function') {
    window.rerenderActiveResults();
  }
}
function toggleLanguage() {
  setLanguage(currentLang === 'zh' ? 'en' : 'zh');
}
function translateFooter(lang) {
  var footerEl = document.getElementById('pageFooter');
  if (!footerEl) {
    return;
  }
  var yearSpan = document.getElementById('copyright-year');
  var year = yearSpan ? yearSpan.textContent || yearSpan.innerText || '2026' : '2026';
  while (footerEl.firstChild) {
    footerEl.removeChild(footerEl.firstChild);
  }
  if (lang === 'en') {
    footerEl.appendChild(document.createTextNode('This project only aggregates and stores publicly available CA certificates and makes no guarantees regarding their currency or authenticity.'));
    footerEl.appendChild(document.createElement('br'));
    footerEl.appendChild(document.createTextNode('Importing CA certificates of unknown origin may expose your device to risks, including but not limited to network traffic interception.'));
    footerEl.appendChild(document.createElement('br'));
    footerEl.appendChild(document.createTextNode("Page design \xA9 "));
  } else {
    footerEl.appendChild(document.createTextNode('该项目仅收集和存储来自网络上公开的CA证书，不对其即时性和真实性做出保证。'));
    footerEl.appendChild(document.createElement('br'));
    footerEl.appendChild(document.createTextNode('导入未知来源的CA证书可能会使您的设备陷入风险，包括但不限于网络流量被监视等。'));
    footerEl.appendChild(document.createElement('br'));
    footerEl.appendChild(document.createTextNode("\u9875\u9762\u8BBE\u8BA1\u7248\u6743\u6240\u6709 \xA9 "));
  }
  var span = document.createElement('span');
  span.id = 'copyright-year';
  span.appendChild(document.createTextNode(year));
  footerEl.appendChild(span);
  footerEl.appendChild(document.createTextNode(' SteveZMT'));
}
function translateCardDetails(lang) {
  var labels = document.getElementsByClassName('meta-label');
  var values = document.getElementsByClassName('meta-value');
  var i, txt, zhKey;
  var labelMap = {
    '包含': {
      'en': 'Includes',
      'zh': '包含'
    },
    '有效期至': {
      'en': 'Expires on',
      'zh': '有效期至'
    },
    '文件名': {
      'en': 'Filename',
      'zh': '文件名'
    },
    '权威来源': {
      'en': 'Authoritative Sources',
      'zh': '权威来源'
    },
    '版本': {
      'en': 'Version',
      'zh': '版本'
    },
    '序列号': {
      'en': 'Serial Number',
      'zh': '序列号'
    },
    '签名算法': {
      'en': 'Signature Algorithm',
      'zh': '签名算法'
    },
    '颁发者': {
      'en': 'Issuer',
      'zh': '颁发者'
    },
    '有效期': {
      'en': 'Validity',
      'zh': '有效期'
    },
    '使用者': {
      'en': 'Subject',
      'zh': '使用者'
    },
    '公钥': {
      'en': 'Public Key',
      'zh': '公钥'
    },
    '密钥用途': {
      'en': 'Key Usage',
      'zh': '密钥用途'
    },
    '基本约束': {
      'en': 'Basic Constraints',
      'zh': '基本约束'
    },
    'SHA-1指纹': {
      'en': 'SHA-1 Fingerprint',
      'zh': 'SHA-1指纹'
    },
    'SHA-256指纹': {
      'en': 'SHA-256 Fingerprint',
      'zh': 'SHA-256指纹'
    },
    'MD5指纹': {
      'en': 'MD5 Fingerprint',
      'zh': 'MD5指纹'
    }
  };
  var valueMap = {
    '根证书': {
      'en': 'Root Certificate',
      'zh': '根证书'
    },
    '无': {
      'en': 'None',
      'zh': '无'
    },
    '未知': {
      'en': 'Unknown',
      'zh': '未知'
    }
  };
  for (i = 0; i < labels.length; i++) {
    txt = (labels[i].textContent || labels[i].innerText || '').replace(/^\s+|\s+$/g, '');
    for (zhKey in labelMap) {
      if (txt === zhKey || txt === labelMap[zhKey].en || txt === labelMap[zhKey].zh) {
        labels[i].textContent = labelMap[zhKey][lang];
        break;
      }
    }
  }
  for (i = 0; i < values.length; i++) {
    txt = (values[i].textContent || values[i].innerText || '').replace(/^\s+|\s+$/g, '');
    for (zhKey in valueMap) {
      if (txt === zhKey || txt === valueMap[zhKey].en || txt === valueMap[zhKey].zh) {
        values[i].textContent = valueMap[zhKey][lang];
        break;
      }
    }
  }
  var trustedText = document.getElementsByClassName('trusted-text');
  for (i = 0; i < trustedText.length; i++) {
    trustedText[i].textContent = lang === 'en' ? 'Trusted' : '可信';
  }
  var moreTitles = document.getElementsByClassName('more-toggle-title');
  for (i = 0; i < moreTitles.length; i++) {
    moreTitles[i].textContent = lang === 'en' ? 'More Details' : '更多详细信息';
  }
}
function updateDownloadButtonsLang() {
  var isMobile = typeof isMobileOrLegacyDevice === 'function' ? isMobileOrLegacyDevice() : false;
  var buttons = document.getElementsByClassName('cert-card-btn');
  var isEn = currentLang === 'en';
  for (var i = 0; i < buttons.length; i++) {
    if (isEn) {
      buttons[i].textContent = isMobile ? 'Install' : 'Download';
    } else {
      buttons[i].textContent = isMobile ? '安装' : '下载';
    }
  }
}
if (document.readyState === 'complete' || document.readyState === 'interactive') {
  initLang();
} else if (window.addEventListener) {
  window.addEventListener('DOMContentLoaded', initLang, false);
} else if (window.attachEvent) {
  window.attachEvent('onload', initLang);
}
