"""Help pages, search, and the downloadable user guide (all generated from linkwatch/server/help/*.md)."""
import re

import pytest

from linkwatch.server import helpdocs


def test_every_chapter_loads_with_a_title_and_summary():
    chs = helpdocs.chapters()
    assert len(chs) >= 15
    assert [c.number for c in chs] == sorted(c.number for c in chs)
    assert len({c.slug for c in chs}) == len(chs)
    for c in chs:
        assert c.title and c.summary, c.slug
        assert c.toc, f"{c.slug} has no sections"


def test_internal_links_and_anchors_all_resolve():
    anchors = {c.slug: {a for _, a, _ in c.toc} for c in helpdocs.chapters()}
    for c in helpdocs.chapters():
        for target in re.findall(r"\]\(([^)\s]+)\)", c.source):
            if target.startswith(("http://", "https://")):
                continue
            m = re.match(r"^([a-z0-9-]+)\.md(?:#([a-z0-9-]+))?$", target)
            assert m, f"{c.slug}: link {target!r} isn't chapter.md#anchor"
            assert m.group(1) in anchors, f"{c.slug}: no chapter {m.group(1)}"
            if m.group(2):
                assert m.group(2) in anchors[m.group(1)], f"{c.slug}: no section #{m.group(2)} in {m.group(1)}"


def test_context_help_points_at_real_chapters():
    slugs = {c.slug for c in helpdocs.chapters()}
    assert set(helpdocs.CONTEXT.values()) <= slugs
    assert helpdocs.context_slug("speedtests", "speed") == "speed-tests"
    assert helpdocs.context_slug("pollers", "admin") == "pollers"
    assert helpdocs.context_slug("help", "help") == ""


def test_markdown_rendering():
    md = """# Title
Intro with `code <b>`, **bold**, *italic* and a [link](speed-tests.md#take-turns).

## A section
1. First
2. Second, with a nested list:
   - inner one
   - inner two

   ```sh
   echo hi
   ```

3. Third

| A | B |
| --- | --- |
| x | **y** |

> **Tip:** a note.
"""
    h = helpdocs.render(md, skip_title=True)
    assert "<h1" not in h
    assert '<h2 id="a-section">A section</h2>' in h
    assert "<code>code &lt;b&gt;</code>" in h and "<b>bold</b>" in h and "<i>italic</i>" in h
    assert '<a href="/help/speed-tests#take-turns">link</a>' in h
    assert h.count("<ol>") == 1 and h.count("<li>") == 5
    assert "<ul><li>inner one</li><li>inner two</li></ul>" in h
    assert "<pre><code>echo hi</code></pre>" in h
    assert "<td><b>y</b></td>" in h
    assert '<div class="note"><p><b>Tip:</b> a note.</p></div>' in h
    # in the single-file guide, chapter links point further down the same file
    g = helpdocs.render(md, helpdocs.guide_link, "x--")
    assert 'href="#speed-tests--take-turns"' in g and 'id="x--a-section"' in g


def test_search_finds_speed_test_topics_first():
    top = helpdocs.search("source of truth")[0]
    assert (top["c"], top["a"]) == ("speed-tests", "source-of-truth")
    assert helpdocs.search("take turns")[0]["c"] == "speed-tests"
    vlan = helpdocs.search("vlan lanes")
    assert vlan and vlan[0]["c"] == "speed-tests"
    assert helpdocs.search("pause lane")[0]["a"] == "pause-a-lane"
    assert helpdocs.search("ssh host key")[0]["c"] == "remote-access"
    assert helpdocs.search("zzzz-nothing") == []
    assert helpdocs.search("") == []


def test_help_pages(logged_in):
    r = logged_in.get("/help")
    assert r.status_code == 200
    assert "Help and user guide" in r.text and "/help/speed-tests" in r.text
    assert "viscon1-user-guide.pdf" in r.text and "help.js" in r.text
    r = logged_in.get("/help/speed-tests")
    assert r.status_code == 200
    assert 'id="source-of-truth"' in r.text and 'href="#take-turns"' in r.text
    assert logged_in.get("/help/no-such-page").status_code == 404
    # searching works without JavaScript too
    r = logged_in.get("/help", params={"q": "monthly cap"})
    assert "/help/speed-tests#data-caps-for-starlink-and-other-metered-links" in r.text


def test_help_needs_sign_in(client):
    r = client.get("/help", follow_redirects=False)
    assert r.status_code in (302, 303, 401)


def test_help_chip_links_to_the_page_chapter(logged_in):
    r = logged_in.get("/speedtests")
    assert 'href="/help/speed-tests"' in r.text
    assert 'href="/help/pollers"' in logged_in.get("/pollers").text


def test_search_index(logged_in):
    idx = logged_in.get("/help/index.json").json()
    assert any(e["c"] == "speed-tests" and e["a"] == "source-of-truth" for e in idx)
    assert {"c", "ct", "a", "t", "l", "k", "x"} <= set(idx[0])


def test_download_html_guide(logged_in):
    r = logged_in.get("/help/download/viscon1-user-guide.html")
    assert r.status_code == 200
    assert r.headers["content-disposition"].startswith("attachment")
    body = r.text
    for c in helpdocs.chapters():
        assert f'id="{c.slug}"' in body
    assert 'href="#speed-tests--source-of-truth"' in body and 'id="speed-tests--source-of-truth"' in body
    assert "/help/" not in body          # every chapter link stays inside the file
    assert logged_in.get("/help/download/viscon1-user-guide.html?inline=1").headers["content-disposition"].startswith("inline")


def test_download_pdf_guide(logged_in):
    pytest.importorskip("fpdf")
    r = logged_in.get("/help/download/viscon1-user-guide.pdf")
    assert r.status_code == 200
    assert r.headers["content-type"] == "application/pdf"
    assert r.content.startswith(b"%PDF") and len(r.content) > 50_000
    assert b"/Outlines" in r.content            # chapters are bookmarked


def test_pdf_without_unicode_fonts(monkeypatch):
    pytest.importorskip("fpdf")
    monkeypatch.setattr(helpdocs, "FONT_DIRS", ())
    assert helpdocs.guide_pdf("9.9").startswith(b"%PDF")
