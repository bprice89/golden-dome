"""Static checks on the mission control page (no browser): no data in innerHTML, nothing remote, motion opt-out."""
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from gd.mission.app import create_app

STATIC = Path(__file__).resolve().parents[2] / "gd" / "mission" / "static"


def _js() -> str:
    return (STATIC / "app.js").read_text()


def test_app_js_never_parses_html():
    # Every API string goes in as a text node. Nothing in app.js may parse markup at all.
    js = _js()
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser",
                 "createContextualFragment", "setHTML", "eval(", "new Function"):
        assert sink not in js, sink


def test_no_executable_or_url_attributes():
    # el()/sv() attribute keys: no on* handlers, no href/src (an API string there could navigate or load).
    js = _js()
    assert not re.search(r"""[{,]\s*["']?(on[a-z]+|href|xlink:href|src|srcdoc|action|formaction)["']?\s*:""", js)
    assert not re.search(r"setAttribute\(\s*[\"'](on[a-z]+|href|src)", js)


def test_no_remote_assets():
    for f in STATIC.iterdir():
        # The SVG XML namespace name is an identifier, never fetched.
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg\b)", f.read_text()), f.name


def test_reduced_motion_respected():
    css = (STATIC / "style.css").read_text()
    block = css[css.index("prefers-reduced-motion"):]
    assert "animation: none" in block and "transition: none" in block


def test_no_inline_script_or_handlers():
    # CSP default-src 'self' blocks inline script; keep the page working under it.
    html = (STATIC / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html) and not re.search(r"\son[a-z]+=", html)


@pytest.mark.core
def test_index_served(mission_settings):
    r = TestClient(create_app(mission_settings), base_url="http://127.0.0.1").get("/")
    assert r.status_code == 200 and "MISSION CONTROL" in r.text
    for asset in ("/app.js", "/style.css"):
        assert TestClient(create_app(mission_settings), base_url="http://127.0.0.1").get(asset).status_code == 200


def test_no_inline_style_attributes():
    # CSP default-src 'self' drops style="" attributes; position via element.style instead.
    assert not re.search(r"""["']?style["']?\s*:""", _js()) and 'setAttribute("style"' not in _js()
    assert not re.search(r"\sstyle=", (STATIC / "index.html").read_text())
