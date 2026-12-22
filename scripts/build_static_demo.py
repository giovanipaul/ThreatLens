"""Generate the standalone GitHub Pages sample from the demo template."""

from pathlib import Path
from shutil import copyfile

ROOT = Path(__file__).resolve().parents[1]
ASSETS = ("styles.css", "theme.js", "demo.js")
LOGIN_URL = "https://threatlens-5c5k.onrender.com/login"


def replace_once(content: str, old: str, new: str) -> str:
    if content.count(old) != 1:
        raise ValueError(f"Expected exactly one occurrence of {old!r} in demo template")
    return content.replace(old, new, 1)


def render_page(page: str) -> str:
    for asset in ASSETS:
        page = replace_once(page, "{{ url_for('static', path='/" + asset + "') }}", f"assets/{asset}")
    page = replace_once(page, 'href="/demo"', 'href="index.html"')
    page = replace_once(page, 'href="/login"', f'href="{LOGIN_URL}"')
    page = replace_once(
        page,
        '            <p class="hero-copy">',
        '            <p class="upload-help">This is the static sample. '
        f'<a href="{LOGIN_URL}">The full app on Render</a> supports login and log imports.</p>\n'
        '            <p class="hero-copy">',
    )
    if "{{" in page or "{%" in page:
        raise ValueError("Demo template contains unsupported template expressions")
    return page


def main() -> None:
    page = render_page((ROOT / "app/templates/demo.html").read_text(encoding="utf-8"))

    assets_dir = ROOT / "docs/assets"
    assets_dir.mkdir(parents=True, exist_ok=True)
    for asset in ASSETS:
        copyfile(ROOT / "app/static" / asset, assets_dir / asset)
    (ROOT / "docs/index.html").write_text(page, encoding="utf-8", newline="\n")


if __name__ == "__main__":
    main()
