"""Trust anchors that are allowed to be hard-coded.

A root fingerprint is a trust decision: it must change only through a visible
review, never because a URL started serving something new.  Keeping these
values in one module means the build and the verifier cannot drift apart.

Measured 2026-12-14 from the OneCRL x5u chain:

    leaf  CN=onecrl.content-signature.mozilla.org  sha256 b31158af...fb12
    inter CN=Content Signing Intermediate          sha256 f96b4e0e...4445
    root  CN=root-ca-production-amo                sha256 c8a80e9a...06db
"""

from __future__ import annotations

ONECRL_LEAF_SAN = "onecrl.content-signature.mozilla.org"
ONECRL_ROOT_SHA256 = "c8a80e9afaef4e219b6fb5d7a71d0f101223bac5001ac28f9b0d43dc59a106db"
