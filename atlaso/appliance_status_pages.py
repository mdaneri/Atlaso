"""Render independent browser status pages for the Atlaso appliance gateway."""

from __future__ import annotations

import base64
from pathlib import Path

STATUS_STYLE = (
    ":root{color-scheme:dark;background:#07121f;color:#f4f7fb;font:16px system-ui,sans-serif}"
    "body{margin:0;min-height:100vh;display:grid;place-items:center;"
    "background:radial-gradient(circle at top,#17334f,#07121f 55%)}"
    "main{box-sizing:border-box;width:min(42rem,calc(100% - 2rem));background:#0d2033;"
    "border:1px solid #31506b;border-radius:1rem;padding:clamp(1.25rem,4vw,2.5rem)}"
    ".brand{width:10rem;max-width:100%;height:auto;font-weight:800;color:#73d6ff}"
    "h1{font-size:clamp(1.5rem,4vw,2.25rem);margin:.75rem 0 .5rem}p{color:#bfd0df}"
    "@media (prefers-contrast:more){main{border-width:2px}}"
)
STATUS_LOGO = Path(__file__).with_name("app") / "static/brand/atlaso-logo-horizontal-dark.svg"
FALLBACK_WORDMARK = '<div class="brand">Atlaso</div>'


def render_status_logo() -> str:
    """Embed the packaged Atlaso logo without relying on the web service."""
    try:
        with STATUS_LOGO.open("rb") as logo:
            data = logo.read(2048)
    except OSError:
        return FALLBACK_WORDMARK
    # Bound the encoded asset so nginx can read the complete 502 body as a single configuration token.
    if not 0 < len(data) < 2048:
        return FALLBACK_WORDMARK
    encoded = base64.b64encode(data).decode("ascii")
    return f'<img class="brand" src="data:image/svg+xml;base64,{encoded}" alt="Atlaso" width="1400" height="360">'


def management_gateway_error_directives() -> list[str]:
    """Serve a static HTTP 502 for management browser navigation."""
    page = (
        '<!doctype html><html lang="en"><head><meta charset="utf-8">'
        '<meta name="viewport" content="width=device-width,initial-scale=1">'
        "<title>Atlaso management is temporarily unavailable</title>"
        f"<style>{STATUS_STYLE}</style></head><body>"
        f"<main>{render_status_logo()}"
        "<h1>Atlaso management is temporarily unavailable</h1>"
        "<p>The web gateway could not reach the Atlaso management service (HTTP 502).</p>"
        "<p>Wait a moment and reload this page. If the problem persists, check the Atlaso service "
        "from the appliance console.</p></main></body></html>"
    )
    return [
        "  error_page 502 = @atlaso_management_bad_gateway;",
        "  location @atlaso_management_bad_gateway {",
        '    if ($request_method !~ "^(GET|HEAD)$") { return 502; }',
        '    if ($uri !~ "^/(?:$|ui/management(?:/|$))") { return 502; }',
        "    types {}",
        "    default_type text/html;",
        '    if ($http_accept ~* "(^|,)[[:blank:]]*text/html([[:blank:]]*[;,]|$)") {',
        '      add_header Cache-Control "no-store" always;',
        "      add_header Vary Accept always;",
        f"      return 502 '{page}';",
        "    }",
        "    return 502;",
        "  }",
    ]
