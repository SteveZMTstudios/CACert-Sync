<?xml version="1.0" encoding="UTF-8"?>
<xsl:stylesheet version="1.0"
    xmlns:xsl="http://www.w3.org/1999/XSL/Transform"
    xmlns:cat="https://ca-update.stevezmt.top/ns/catalog"
    xmlns="http://www.w3.org/1999/xhtml">
  <xsl:output method="xml" encoding="utf-8" indent="yes" omit-xml-declaration="yes"
              doctype-public="-//W3C//DTD XHTML 1.0 Transitional//EN"
              doctype-system="http://www.w3.org/TR/xhtml1/DTD/xhtml1-transitional.dtd"/>

  <xsl:template match="/cat:catalog">
    <html xmlns="http://www.w3.org/1999/xhtml" lang="zh-CN" xml:lang="zh-CN">
      <head>
        <title>可信根证书静态目录</title>
        <meta http-equiv="Content-Type" content="application/xhtml+xml; charset=utf-8"/>
        <meta name="viewport" content="width=device-width, initial-scale=1"/>
        <link rel="stylesheet" type="text/css" href="../assets/ios6-settings.css"/>
      </head>
      <body class="pinstripe">
        <div class="page-wrap">
          <div class="ios-nav-bar">
            <a class="ios-nav-btn-left" href="../index.html">证书库</a>
            <div class="ios-nav-title">可信CA证书库</div>
          </div>
          <div class="page-content">
            <div class="ios-group-header">
              静态证书目录（共 <xsl:value-of select="@count"/> 个，更新于 <xsl:value-of select="@generated"/>）
            </div>
            <div class="ios-group rounded">
              <div class="ios-list-container">
                <xsl:apply-templates select="cat:certificate"/>
              </div>
            </div>
            <div class="ios-footer rounded">
              <a href="../index.html">返回主页</a> ·
              <a href="catalog.xml">XML 源</a><br/>
              本目录由 XSLT 从 catalog.xml 生成。
            </div>
          </div>
        </div>
      </body>
    </html>
  </xsl:template>

  <xsl:template match="cat:certificate">
    <div class="ios-list-item-container" id="{@id}">
      <a class="ios-list-item-link" href="{cat:file}">
        <span class="ios-list-item">
          <img class="ios-list-item-icon" src="../assets/settings@96x96.png" width="30" height="30" alt=""/>
          <span class="ios-list-item-text">
            <span class="ios-list-item-title"><xsl:value-of select="cat:name"/></span>
            <span class="ios-list-item-subtitle"><xsl:value-of select="cat:issuer"/> · <xsl:value-of select="cat:sources"/> · 有效期至 <xsl:value-of select="cat:validUntil"/></span>
            <span class="ios-list-item-subtitle">SHA-256: <xsl:value-of select="cat:sha256"/></span>
          </span>
          <span class="ios-list-arrow"></span>
        </span>
      </a>
    </div>
  </xsl:template>
</xsl:stylesheet>
