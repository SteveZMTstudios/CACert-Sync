# Vendored third-party assets

## xslt-polyfill.min.js (optional exception)

- Source: https://github.com/mfreed7/xslt_polyfill
- Package: `xslt-polyfill` on npm / cdnjs
- Version: 1.0.38
- License: BSD-3-Clause (Copyright (c) 2025, Mason Freed)
- Downloaded from:
  https://cdnjs.cloudflare.com/ajax/libs/xslt-polyfill/1.0.38/xslt-polyfill.min.js
- SHA-256:
  2C7C535B300B8D1BDC873874B638348AE6A7EE1B57F02A02744DE3E548EED0BD
- Size: 1,464,161 bytes

Used only by `certs/catalog.xml` when a browser no longer provides native
XSLT (Chrome 158 removed it on 2026-11-17). Browsers with native XSLT keep
using `catalog.xsl` directly and do not execute the script. This file is kept
as an optional vendor exception and is not loaded by `index.html`.

Update by downloading a newer pinned version from cdnjs, then updating the
version and hash in this file.

