from html.parser import HTMLParser
from pathlib import Path
from urllib.parse import urlsplit

from scripts.build_static_demo import ASSETS, render_page

ROOT = Path(__file__).resolve().parents[1]


class PageLinks(HTMLParser):
    def __init__(self) -> None:
        super().__init__()
        self.assets: list[str] = []
        self.links: list[str] = []

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        attributes = dict(attrs)
        if tag == "script" and attributes.get("src"):
            self.assets.append(attributes["src"])
        if tag == "link" and attributes.get("href"):
            self.assets.append(attributes["href"])
        if tag == "a" and attributes.get("href"):
            self.links.append(attributes["href"])


def test_static_demo_has_portable_assets_and_links() -> None:
    page = (ROOT / "docs" / "index.html").read_text(encoding="utf-8")
    links = PageLinks()
    links.feed(page)

    assert '<h1><span class="headline-danger">6 failed</span> logins. One <span class="headline-warning">brute-force alert</span>.</h1>' in page
    assert set(links.assets) == {"assets/styles.css", "assets/theme.js", "assets/demo.js"}
    assert all((ROOT / "docs" / path).is_file() for path in links.assets)
    assert all(not urlsplit(path).scheme and not path.startswith("/") for path in links.assets)
    assert all(not path.startswith("/") for path in links.links)
    assert "https://threatlens-5c5k.onrender.com/login" in links.links
    assert "url_for" not in page
    assert 'href="/static' not in page
    assert 'href="/login' not in page


def test_static_demo_matches_generated_page() -> None:
    template = (ROOT / "app/templates/demo.html").read_text(encoding="utf-8")
    assert (ROOT / "docs/index.html").read_bytes() == render_page(template).encode("utf-8")


def test_static_demo_assets_match_sources() -> None:
    assets_dir = ROOT / "docs/assets"
    assert {path.name for path in assets_dir.iterdir()} == set(ASSETS)
    for asset in ASSETS:
        assert (assets_dir / asset).read_bytes() == (ROOT / "app/static" / asset).read_bytes()
