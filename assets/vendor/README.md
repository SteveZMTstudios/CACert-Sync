# Vendored third-party assets

## xslt-polyfill.min.js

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
using `catalog.xsl` directly and do not execute the script.

Update by downloading a newer pinned version from cdnjs, then updating the
version and hash in this file.

## sigstore-verify.min.js

- Source: https://github.com/freedomofpress/sigstore-browser
- Package: `@freedomofpress/sigstore-browser` 0.3.1
- License: see `sigstore-verify.LICENSE`, `sigstore-crypto-browser.LICENSE`,
  `sigstore-tuf-browser.LICENSE`
- Built with:
  `esbuild entry.js --bundle --format=iife --platform=browser --minify`
  where `entry.js` imports `SigstoreVerifier` and `TrustedRootProvider` and
  assigns them to `window`.
- SHA-256:
  A30A58C13BFB88BAFCEE0B5C7BEB66C1160D8556A81A0A969F19C5096D63F5CF
- Size: 74,456 bytes
- Used by `assets/ios6-settings.js` to verify the GitHub attestation bundle
  in the browser against the Sigstore TUF root. It does not call GitHub APIs.

