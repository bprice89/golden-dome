"""Static checks on the mission control and attack console pages (no browser): no data parsed as HTML,
nothing remote, motion opt-out, nothing CSP would silently drop."""
import re
from pathlib import Path

import pytest
from starlette.testclient import TestClient

from gd.mission.app import create_app

GD = Path(__file__).resolve().parents[2] / "gd"
STATIC = GD / "mission" / "static"
PAGES = pytest.mark.parametrize("static", [STATIC, GD / "attack" / "static"], ids=["mission", "attack"])


def _js(static: Path = STATIC) -> str:
    return (static / "app.js").read_text()


@PAGES
def test_app_js_never_parses_html(static):
    # Every API string goes in as a text node. Nothing in app.js may parse markup at all.
    js = _js(static)
    for sink in ("innerHTML", "outerHTML", "insertAdjacentHTML", "document.write", "DOMParser",
                 "createContextualFragment", "setHTML", "eval(", "new Function"):
        assert sink not in js, sink


@PAGES
def test_no_executable_or_url_attributes(static):
    # el()/sv() attribute keys: no on* handlers, no href/src (an API string there could navigate or load).
    js = _js(static)
    assert not re.search(r"""[{,]\s*["']?(on[a-z]+|href|xlink:href|src|srcdoc|action|formaction)["']?\s*:""", js)
    assert not re.search(r"setAttribute\(\s*[\"'](on[a-z]+|href|src)", js)


@PAGES
def test_no_remote_assets(static):
    for f in static.iterdir():
        # The SVG XML namespace name is an identifier, never fetched.
        # Allowed: the SVG namespace name (never fetched) and links to the sibling local console.
        assert not re.search(r"https?://(?!www\.w3\.org/2000/svg\b|127\.0\.0\.1:89\d\d/)", f.read_text()), f.name


@PAGES
def test_reduced_motion_respected(static):
    css = (static / "style.css").read_text()
    block = css[css.index("prefers-reduced-motion"):]
    assert "animation: none" in block and "transition: none" in block


@PAGES
def test_no_inline_script_or_handlers(static):
    # CSP default-src 'self' blocks inline script; keep the page working under it.
    html = (static / "index.html").read_text()
    assert not re.search(r"<script(?![^>]*\bsrc=)", html) and not re.search(r"\son[a-z]+=", html)


@pytest.mark.core
def test_index_served(mission_settings):
    r = TestClient(create_app(mission_settings), base_url="http://127.0.0.1").get("/")
    assert r.status_code == 200 and "MISSION CONTROL" in r.text
    for asset in ("/app.js", "/style.css"):
        assert TestClient(create_app(mission_settings), base_url="http://127.0.0.1").get(asset).status_code == 200


@PAGES
def test_no_inline_style_attributes(static):
    # CSP default-src 'self' drops style="" attributes; position via element.style instead.
    assert not re.search(r"""["']?style["']?\s*:""", _js(static)) and 'setAttribute("style"' not in _js(static)
    assert not re.search(r"\sstyle=", (static / "index.html").read_text())


def test_bottom_tabs_and_agents_panel():
    html = (STATIC / "index.html").read_text()
    for id_ in ("tab-agents", "tab-s1", "p-agents", "agents", "p-s1", "tab-redteam", "p-redteam"):
        assert f'id="{id_}"' in html, id_
    js = _js()
    assert '"/api/agents"' in js and "renderAgents" in js and "gd.bottomTab" in js


def test_agent_lanes_never_show_frozen_relative_time():
    # Lanes re-render only on data change, so "12s ago" would freeze; rows use the absolute time.
    js = _js()
    body = js[js.index("function laneItem"):js.index("function renderAgents")]
    assert "ago(" not in body and "fmtTime(x.at)" in body


def test_saved_tab_name_checked_as_own_key():
    # "toString" in TABS is true via the prototype: a bad saved value must fall back, not break page load.
    assert "Object.hasOwn(TABS, name)" in _js()


def test_respond_header_shows_waiting_actions():
    assert "waiting_actions" in _js() and "queued" in _js()
