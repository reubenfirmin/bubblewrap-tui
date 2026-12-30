"""Site claim, architecture caption, and Beta-slide source-link verification (#223, #263)."""

from __future__ import annotations

import re
import subprocess
from pathlib import Path

import pytest

_GH_SOURCE_URL_RE = re.compile(
    r"https://github\.com/reubenfirmin/bubblewrap-tui/(?P<kind>blob|tree)/(?P<ref>[^/\"'\s]+)/(?P<path>[^\"'\s#<>]+)"
)
_CORE_SOURCE_DECL_RE = re.compile(
    r'const\s+coreSource\s*=\s*["\']'
    r"https://github\.com/reubenfirmin/bubblewrap-tui/(?P<kind>blob|tree)/(?P<ref>[^/\"']+)/(?P<base>[^\"']+)"
    r'["\']'
)
_CORE_SOURCE_TEMPLATE_RE = re.compile(r"\$\{coreSource\}/(?P<rel>[^\"'\s#<>`]+)")


def extract_site_source_links(index_html: str, app_js: str) -> list[tuple[str, str, str]]:
    """Extract ``(origin, ref, repo_rel_path)`` for Beta-slide HTML links and expanded JS paths (#263)."""
    links: list[tuple[str, str, str]] = []

    beta_match = re.search(r'<section\s+id="beta"[^>]*>(.*?)</section>', index_html, re.S)
    if beta_match is None:
        raise AssertionError('Could not locate <section id="beta"> in site/public/index.html')
    beta_html = beta_match.group(1)

    for m in _GH_SOURCE_URL_RE.finditer(beta_html):
        links.append(("html", m.group("ref"), m.group("path").rstrip("/")))

    decl = _CORE_SOURCE_DECL_RE.search(app_js)
    if decl is None:
        raise AssertionError("Could not locate `const coreSource = ...` in site/public/app.js")
    js_ref = decl.group("ref")
    js_base = decl.group("base").rstrip("/")

    for m in _CORE_SOURCE_TEMPLATE_RE.finditer(app_js):
        rel = m.group("rel").lstrip("/")
        links.append(("js", js_ref, f"{js_base}/{rel}"))

    return links


def validate_site_source_links(
    index_html: str,
    app_js: str,
    *,
    repo_root: Path,
    verify_git_ref: bool = True,
    require_published: bool = False,
) -> tuple[str, list[tuple[str, str, str]]]:
    """Verify HTML and JS source links use one consistent ref and every path exists at that ref."""
    links = extract_site_source_links(index_html, app_js)
    html_links = [item for item in links if item[0] == "html"]
    js_links = [item for item in links if item[0] == "js"]
    assert len(html_links) >= 15, f"Expected >=15 Beta HTML source links, found {len(html_links)}"
    assert len(js_links) >= 3, f"Expected >=3 expanded JS architecture links, found {len(js_links)}"

    refs = sorted({ref for _origin, ref, _path in links})
    assert len(refs) == 1, f"Mixed source link refs detected across HTML/JS: {refs}"
    selected_ref = refs[0]

    for origin, _ref, rel_path in links:
        fs_target = repo_root / rel_path
        assert fs_target.exists(), f"{origin} link target missing from working tree: {rel_path}"

    if verify_git_ref:
        resolved_ref: str | None = None
        candidates = (
            (f"origin/{selected_ref}", f"refs/tags/{selected_ref}")
            if require_published
            else (selected_ref, f"origin/{selected_ref}")
        )
        for candidate in candidates:
            probe = subprocess.run(
                ["git", "rev-parse", "--verify", "--quiet", f"{candidate}^{{commit}}"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            if probe.returncode == 0:
                resolved_ref = candidate
                break
        if require_published:
            assert resolved_ref is not None, (
                f"Selected site source link ref {selected_ref!r} is local-only (not published at origin/{selected_ref} or tag)"
            )
        else:
            assert resolved_ref is not None, (
                f"Selected site source link ref {selected_ref!r} does not exist in local git refs"
            )
        for origin, _ref, rel_path in links:
            exists_in_git = subprocess.run(
                ["git", "cat-file", "-e", f"{resolved_ref}:{rel_path}"],
                cwd=str(repo_root),
                capture_output=True,
                text=True,
                check=False,
            )
            assert exists_in_git.returncode == 0, (
                f"{origin} link target {rel_path!r} does not exist at git ref {resolved_ref!r}"
            )

    return selected_ref, links


class TestSiteSourceLinks:
    """#263: Beta-slide HTML links and app.js architecture links share one validated release ref."""

    def test_beta_slide_and_architecture_links_use_single_valid_ref(self):
        import os

        repo_root = Path(__file__).resolve().parents[1]
        index_path = repo_root / "site" / "public" / "index.html"
        app_js_path = repo_root / "site" / "public" / "app.js"
        if not index_path.exists() or not app_js_path.exists():
            pytest.skip("gitignored site/ repo not present in this checkout")

        require_published = os.environ.get("BUI_CHECK_PUBLISHED_SITE_REF", "").strip() == "1"
        selected_ref, links = validate_site_source_links(
            index_path.read_text(encoding="utf-8"),
            app_js_path.read_text(encoding="utf-8"),
            repo_root=repo_root,
            verify_git_ref=True,
            require_published=require_published,
        )
        assert selected_ref == "2.0.0-alpha4"
        paths = {rel for _origin, _ref, rel in links}
        assert "src/bui/core/net/secrets_handoff.py" in paths
        assert "src/bui/core/launch.py" in paths
        assert "src/bui/core/net/dns_proxy_script.py" in paths
        assert "src/bui/core/net/control_server.py" in paths

    def test_validator_rejects_mixed_refs_missing_paths_and_local_only_ref(self, tmp_path):
        # Populate minimal fake git repo tree matching 15 HTML paths + 3 JS paths
        core = tmp_path / "src" / "bui" / "core"
        core.mkdir(parents=True)
        files = [f"mod_{i}.py" for i in range(15)]
        for fn in files:
            (core / fn).write_text("# ok\n", encoding="utf-8")

        def _make_html(refs: list[str]) -> str:
            anchors = "\n".join(
                f'<a href="https://github.com/reubenfirmin/bubblewrap-tui/blob/{ref}/src/bui/core/{fn}">{fn}</a>'
                for ref, fn in zip(refs, files)
            )
            return f'<section id="beta">{anchors}</section>'

        def _make_js(ref: str, rels: list[str]) -> str:
            tpls = " ".join(f'<a href="${{coreSource}}/{r}">{r}</a>' for r in rels)
            return (
                f'const coreSource = "https://github.com/reubenfirmin/bubblewrap-tui/blob/{ref}/src/bui/core";\n'
                f"const s = `{tpls}`;\n"
            )

        good_html = _make_html(["2.0.0-alpha4"] * 15)
        good_js = _make_js("2.0.0-alpha4", files[:3])
        ref, links = validate_site_source_links(
            good_html, good_js, repo_root=tmp_path, verify_git_ref=False
        )
        assert ref == "2.0.0-alpha4"
        assert len(links) == 18

        # Reject mixed refs inside HTML
        mixed_html = _make_html(["2.0.0-alpha4"] * 14 + ["86cd2cd"])
        with pytest.raises(AssertionError, match="Mixed source link refs"):
            validate_site_source_links(mixed_html, good_js, repo_root=tmp_path, verify_git_ref=False)

        # Reject HTML vs JS ref mismatch
        mismatch_js = _make_js("main", files[:3])
        with pytest.raises(AssertionError, match="Mixed source link refs"):
            validate_site_source_links(good_html, mismatch_js, repo_root=tmp_path, verify_git_ref=False)

        # Reject missing expanded JS path
        missing_js = _make_js("2.0.0-alpha4", [files[0], files[1], "does_not_exist.py"])
        with pytest.raises(AssertionError, match="js link target missing"):
            validate_site_source_links(good_html, missing_js, repo_root=tmp_path, verify_git_ref=False)

        # Reject local-only branch when require_published=True
        subprocess.run(["git", "init", "-b", "2.0.0-alpha4"], cwd=str(tmp_path), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.email", "test@example.com"], cwd=str(tmp_path), check=True, capture_output=True)
        subprocess.run(["git", "config", "user.name", "Test"], cwd=str(tmp_path), check=True, capture_output=True)
        subprocess.run(["git", "add", "."], cwd=str(tmp_path), check=True, capture_output=True)
        subprocess.run(["git", "commit", "-m", "init"], cwd=str(tmp_path), check=True, capture_output=True)

        # Local ref passes verify_git_ref=True, require_published=False
        validate_site_source_links(
            good_html, good_js, repo_root=tmp_path, verify_git_ref=True, require_published=False
        )
        # But fails when require_published=True because origin/2.0.0-alpha4 does not exist
        with pytest.raises(AssertionError, match="local-only"):
            validate_site_source_links(
                good_html, good_js, repo_root=tmp_path, verify_git_ref=True, require_published=True
            )


class TestSiteClaimsAndArchCaptionRoundTrip:
    """#223: Site architecture caption stays qualified across tab round trips and install lists dated verified versions."""

    def test_arch_caption_round_trip_and_install_distro_versions(self):
        import re
        import shutil
        import subprocess

        repo_root = Path(__file__).resolve().parents[1]
        index_path = repo_root / "site" / "public" / "index.html"
        app_js_path = repo_root / "site" / "public" / "app.js"
        if not index_path.exists() or not app_js_path.exists():
            pytest.skip("gitignored site/ repo not present in this checkout")
        index_html = index_path.read_text(encoding="utf-8")
        app_js = app_js_path.read_text(encoding="utf-8")

        m = re.search(r'<figcaption id="arch-layer-caption">\s*(.*?)\s*</figcaption>', index_html, re.S)
        assert m is not None
        initial_caption = m.group(1)
        assert "live network filtering enabled" in initial_caption
        assert "Each compartment combines" not in app_js
        assert any(
            token in app_js
            for token in (
                "caption?.innerHTML",
                "caption.innerHTML",
                "archCaption?.innerHTML",
                "archCaption.innerHTML",
            )
        )

        # Verify install section lists explicit tested Linux distributions
        assert "Fedora 44" in index_html
        assert "Ubuntu 26.04 LTS" in index_html
        assert "Tested on modern Linux distributions" not in index_html

        # Execute the pasta -> all tab click round trip in node when available
        node_bin = shutil.which("node")
        if node_bin:
            harness = f"""
const initial = {initial_caption!r};
let current = initial;
const caption = {{ get innerHTML() {{ return current; }}, set innerHTML(v) {{ current = v; }} }};
const src = require('fs').readFileSync({str(repo_root / 'site' / 'public' / 'app.js')!r}, 'utf8');
const start = src.indexOf('const coreSource =') !== -1 ? src.indexOf('const coreSource =') : src.indexOf('const LAYER_CAPTIONS =');
let pastaText = '';
let roundTripText = '';
if (src.includes('function setupDiagramHighlight(')) {{
  const end = src.indexOf('/* ====', start);
  const snippet = end === -1 ? src.slice(start) : src.slice(start, end);
  const makeTab = (layer) => {{
    const listeners = {{}};
    return {{
      dataset: {{ layer }},
      classList: {{ toggle() {{}} }},
      addEventListener(ev, cb) {{ listeners[ev] = cb; }},
      click() {{ if (listeners.click) listeners.click(); }},
    }};
  }};
  const pastaTab = makeTab('pasta');
  const allTab = makeTab('all');
  const doc = {{
    getElementById(id) {{
      if (id === 'architecture') return {{ querySelectorAll: () => [allTab, pastaTab] }};
      if (id === 'arch-svg') return {{ removeAttribute() {{}}, setAttribute() {{}} }};
      if (id === 'arch-layer-caption') return caption;
      return null;
    }},
  }};
  new Function('document', snippet)(doc);
  pastaTab.click();
  pastaText = caption.innerHTML;
  allTab.click();
  roundTripText = caption.innerHTML;
}} else {{
  const end = src.indexOf('\\n  archTabs.forEach', start);
  const snippet = src.slice(start, end);
  const fn = new Function('archCaption', 'archSvg', 'archTabs', snippet + '; return {{ setArchLayer, LAYER_CAPTIONS }};');
  const api = fn(caption, {{ removeAttribute() {{}}, setAttribute() {{}} }}, []);
  api.setArchLayer('pasta');
  pastaText = caption.innerHTML;
  api.setArchLayer('all');
  roundTripText = caption.innerHTML;
}}
console.log(JSON.stringify({{ pastaText, roundTripText }}));
"""
            res = subprocess.run([node_bin, "-e", harness], capture_output=True, text=True, check=True)
            import json as _json

            out = _json.loads(res.stdout)
            assert "Filter and Audit modes" in out["pastaText"]
            assert "Each compartment combines" not in out["roundTripText"]
            assert out["roundTripText"] == initial_caption
