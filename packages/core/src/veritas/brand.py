"""The one user-facing brand DISPLAY source.

ADR-0034 was ACCEPTED by the owner on 2026-09-22. D1 ruled the canonical product
identity and D3 ruled that visible product identity must not be hard-coded
separately by the Desktop, TUI and CLI surfaces -- so every surface that *shows*
the product's name reads it from here, and a guard test fails if a surface
renders a divergent name instead of consuming these values.

**DISPLAY ONLY.** By the same ruling this module must never become the source of
a Python package identity, a schema name, a hash domain, a persisted key, an
environment-variable name, an OTel protocol namespace, or an authority identity.
Those are the technical compatibility identity, which stays ``veritas`` until P6
(D4), and they must not be re-derived from a brand string -- doing so would turn
a naming decision into an authority change. ``tests/test_p5h_brand_display.py``
pins that boundary by asserting the byte literals, schema discriminators,
serialized fields, ``prog`` values and environment keys are unchanged.

``NARRATIVE`` is for product/about/docs prose. It is deliberately not rendered by
any surface: D1 rules it must not become a slogan repeated on every screen.
"""

from __future__ import annotations

#: Canonical Chinese product identity (D1).
PRODUCT_ZH = "综核"

#: Canonical Latin product identity (D1).
PRODUCT_LATIN = "Zonghe"

#: The full display form, used wherever a surface has room for both scripts.
DISPLAY_FULL = "综核 Zonghe"

#: Constrained-surface fallback (D1): ASCII-only hosts, narrow terminals and the
#: TUI pixel mark. This is a display fallback, not a second brand.
DISPLAY_ASCII = "Zonghe"

#: Uppercase Latin form for the TUI bitmap wordmark, whose alphabet is A-Z glyphs.
WORDMARK_LATIN = "ZONGHE"

#: Brand narrative for about/docs surfaces only. Not a per-screen slogan.
NARRATIVE = "综核名实，有徵而验，验而后成。"
