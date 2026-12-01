"""The user guide: in-app Help pages, their search index, and the downloadable HTML and PDF copies.

Every copy is made from the Markdown chapters in ``help/`` (``NN-slug.md``, ordered by the number), so the Help
pages, the search results and the downloads always say the same thing as the running version.

Only the small Markdown subset the chapters use is supported: front matter, ``#``/``##``/``###`` headings,
paragraphs, nested ``-``/``*``/``1.`` lists, pipe tables, fenced code, ``>`` notes, and inline code, bold, italic
and links. A link to ``other-chapter.md#anchor`` becomes a link to that Help page (or, in the single-file guide, to
that section further down).

    python -m linkwatch.server.helpdocs --pdf guide.pdf --html guide.html     # build the downloads offline
"""
from __future__ import annotations

import html
import io
import re
from dataclasses import dataclass, field
from datetime import datetime, timezone
from functools import lru_cache
from pathlib import Path
from typing import Callable

HELP_DIR = Path(__file__).parent / "help"
GUIDE_NAME = "VisCon1 user guide"
FILE_STEM = "viscon1-user-guide"

# which Help chapter the "?" button opens on each page (the keys are web.py's section names, then page names)
CONTEXT = {"overview": "dashboard", "devices": "devices", "ports": "ports-and-health", "health": "ports-and-health",
           "paths": "path-probes", "speed": "speed-tests", "alerts": "alerts", "wireless": "wireless",
           "map": "network-map", "hypervisors": "hypervisors-and-nas", "nas": "hypervisors-and-nas",
           "integrations": "integrations", "logs": "zscaler-logs",
           # page names win over sections: these share a section with something else
           "eventlog": "event-log", "discovery": "devices", "oids": "custom-oids", "oid": "custom-oids",
           "mib": "custom-oids", "pollers": "pollers", "settings": "account-settings-admin",
           "admin": "account-settings-admin", "account": "account-settings-admin", "ssh": "remote-access",
           "rdp": "remote-access", "unifi": "wireless", "assistant": "ai-assistant"}


def context_slug(nav: str | None, section: str | None) -> str:
    """The chapter for the page being shown, or "" for the Help home page."""
    return CONTEXT.get(nav or "") or CONTEXT.get(section or "") or ""


# ------------------------------------------------------------------ model
@dataclass
class Section:
    chapter: str          # chapter slug
    anchor: str           # heading id ("" for the chapter's opening text)
    title: str
    level: int
    text: str = ""        # plain text, for search


@dataclass
class Chapter:
    slug: str
    number: int
    title: str
    summary: str
    keywords: str
    source: str           # Markdown body without front matter
    sections: list[Section] = field(default_factory=list)
    toc: list[tuple[int, str, str]] = field(default_factory=list)    # (level, anchor, title) for h2/h3

    def html(self, link: Callable[[str, str], str] | None = None, id_prefix: str = "") -> str:
        return render(self.source, link or app_link, id_prefix, skip_title=True)


def slugify(text: str) -> str:
    text = re.sub(r"<[^>]+>", "", text)
    text = re.sub(r"[*`_\[\]()]", "", text).lower()
    return re.sub(r"[^a-z0-9]+", "-", text).strip("-") or "section"


def app_link(chapter: str, anchor: str) -> str:
    return f"/help/{chapter}" + (f"#{anchor}" if anchor else "")


def guide_link(chapter: str, anchor: str) -> str:
    """Links inside the single-file guide go to the section further down the same file."""
    return f"#{chapter}--{anchor}" if anchor else f"#{chapter}"


# ------------------------------------------------------------------ Markdown
_CODE = re.compile(r"`([^`]+)`")
_LINK = re.compile(r"\[([^\]]+)\]\(([^)\s]+)\)")
_BOLD = re.compile(r"\*\*(.+?)\*\*")
_ITAL = re.compile(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])")
_LIST = re.compile(r"^(\s*)([-*]|\d+\.)\s+(.*)$")
_FENCE = re.compile(r"^\s*```")


def resolve(href: str, link: Callable[[str, str], str]) -> str:
    m = re.match(r"^([a-z0-9-]+)\.md(?:#([a-z0-9-]+))?$", href)
    if m:
        return link(m.group(1), m.group(2) or "")
    return href


def inline(text: str, link: Callable[[str, str], str]) -> str:
    """Escape the text, then turn code, links, bold and italic into HTML. Code spans are left untouched."""
    codes: list[str] = []

    def keep(m: re.Match) -> str:
        codes.append(f"<code>{html.escape(m.group(1), quote=False)}</code>")
        return f"\x00{len(codes) - 1}\x00"

    text = _CODE.sub(keep, text)
    text = html.escape(text, quote=False)

    def a(m: re.Match) -> str:
        href = resolve(html.unescape(m.group(2)), link)
        ext = href.startswith(("http://", "https://"))
        extra = ' target="_blank" rel="noopener"' if ext else ""
        return f'<a href="{html.escape(href)}"{extra}>{m.group(1)}</a>'

    text = _LINK.sub(a, text)
    text = _BOLD.sub(r"<b>\1</b>", text)
    text = _ITAL.sub(r"<i>\1</i>", text)
    return re.sub(r"\x00(\d+)\x00", lambda m: codes[int(m.group(1))], text)


def plain(text: str) -> str:
    """Inline Markdown as plain text (for search and the table of contents)."""
    text = _LINK.sub(r"\1", text)
    text = text.replace("**", "").replace("`", "")
    return re.sub(r"(?<![\w*])\*(?!\s)(.+?)(?<!\s)\*(?![\w*])", r"\1", text)


def _indent(line: str) -> int:
    return len(line) - len(line.lstrip(" "))


def _dedent(lines: list[str], n: int) -> list[str]:
    return [ln[min(n, _indent(ln)):] if ln.strip() else "" for ln in lines]


def _table(rows: list[str], link) -> str:
    def cells(row: str) -> list[str]:
        row = row.strip()
        if row.startswith("|"):
            row = row[1:]
        if row.endswith("|"):
            row = row[:-1]
        return [c.strip() for c in row.split("|")]
    head, body = cells(rows[0]), [cells(r) for r in rows[2:]]
    out = ["<div class=\"tw\"><table><thead><tr>", *[f"<th>{inline(c, link)}</th>" for c in head], "</tr></thead><tbody>"]
    for r in body:
        r = (r + [""] * len(head))[:len(head)]
        out.append("<tr>" + "".join(f"<td>{inline(c, link)}</td>" for c in r) + "</tr>")
    out.append("</tbody></table></div>")
    return "".join(out)


def _list(lines: list[str], link, id_prefix: str) -> str:
    """A list block: items start at the smallest marker indent; deeper lines belong to the item above."""
    base = min(_indent(ln) for ln in lines if _LIST.match(ln))
    ordered = bool(re.match(r"\d+\.", _LIST.match(next(ln for ln in lines if _LIST.match(ln))).group(2)))
    items: list[list[str]] = []
    offset = 0
    for ln in lines:
        m = _LIST.match(ln)
        if m and len(m.group(1)) == base:
            offset = len(ln) - len(m.group(3))         # where the item's text starts
            items.append([m.group(3)])
        elif items:
            items[-1].append(ln[min(offset, _indent(ln)):] if ln.strip() else "")
    tag = "ol" if ordered else "ul"
    out = [f"<{tag}>"]
    for body in items:
        while body and not body[-1].strip():
            body.pop()
        loose = any(not b.strip() for b in body)
        inner = _blocks(body, link, id_prefix)
        if not loose and inner.startswith("<p>") and inner.count("<p>") == 1:
            inner = inner[3:].replace("</p>", "", 1)    # a tight item: no paragraph margins
        out.append(f"<li>{inner}</li>")
    out.append(f"</{tag}>")
    return "".join(out)


def _blocks(lines: list[str], link, id_prefix: str, skip_title: bool = False) -> str:
    out: list[str] = []
    i, n = 0, len(lines)
    while i < n:
        ln = lines[i]
        s = ln.strip()
        if not s:
            i += 1
            continue
        if _FENCE.match(ln):
            ind = _indent(ln)
            j = i + 1
            while j < n and not _FENCE.match(lines[j]):
                j += 1
            code = "\n".join(_dedent(lines[i + 1:j], ind))
            out.append(f"<pre><code>{html.escape(code, quote=False)}</code></pre>")
            i = j + 1
            continue
        m = re.match(r"^(#{1,4})\s+(.*)$", s)
        if m:
            level = len(m.group(1))
            if not (skip_title and level == 1):
                anchor = slugify(m.group(2))
                out.append(f'<h{level} id="{id_prefix}{anchor}">{inline(m.group(2), link)}</h{level}>')
            i += 1
            continue
        if s.startswith("|") and i + 1 < n and re.match(r"^\s*\|[\s:|-]+\|\s*$", lines[i + 1]):
            j = i
            while j < n and lines[j].strip().startswith("|"):
                j += 1
            out.append(_table(lines[i:j], link))
            i = j
            continue
        if s.startswith(">"):
            j = i
            while j < n and lines[j].strip().startswith(">"):
                j += 1
            body = [re.sub(r"^\s*>\s?", "", x) for x in lines[i:j]]
            out.append(f'<div class="note">{_blocks(body, link, id_prefix)}</div>')
            i = j
            continue
        if _LIST.match(ln):
            base = _indent(ln)
            j = i + 1
            while j < n:
                cur = lines[j]
                if not cur.strip():
                    # a blank line ends the list unless the next text is indented under it or is another item
                    k = j
                    while k < n and not lines[k].strip():
                        k += 1
                    if k < n and (_indent(lines[k]) > base or (_LIST.match(lines[k]) and _indent(lines[k]) == base)):
                        j = k
                        continue
                    break
                if _indent(cur) < base or (_indent(cur) == base and not _LIST.match(cur)
                                           and (cur.strip().startswith(("|", ">", "#")) or _FENCE.match(cur))):
                    break
                j += 1
            out.append(_list(lines[i:j], link, id_prefix))
            i = j
            continue
        j = i
        para = []
        while j < n and lines[j].strip() and not (_FENCE.match(lines[j]) or _LIST.match(lines[j])
                                                  or lines[j].strip().startswith(("#", "|", ">"))):
            para.append(lines[j].strip())
            j += 1
        if not para:          # a line no rule above took: keep it as text rather than loop forever
            para, j = [s], i + 1
        out.append(f"<p>{inline(' '.join(para), link)}</p>")
        i = j
    return "\n".join(out)


def render(md: str, link: Callable[[str, str], str] = app_link, id_prefix: str = "", skip_title: bool = False) -> str:
    return _blocks(md.splitlines(), link, id_prefix, skip_title)


# ------------------------------------------------------------------ loading
def _front_matter(text: str) -> tuple[dict[str, str], str]:
    meta: dict[str, str] = {}
    if text.startswith("---\n"):
        end = text.find("\n---", 4)
        if end > 0:
            for ln in text[4:end].splitlines():
                if ":" in ln:
                    k, v = ln.split(":", 1)
                    meta[k.strip()] = v.strip()
            text = text[end + 4:].lstrip("\n")
    return meta, text


def _sections(slug: str, title: str, md: str) -> tuple[list[Section], list[tuple[int, str, str]]]:
    """Split a chapter at its ## and ### headings, with each part's plain text for search."""
    secs = [Section(slug, "", title, 1)]
    toc: list[tuple[int, str, str]] = []
    buf: list[str] = []
    in_code = False

    def flush():
        txt = " ".join(buf)
        txt = re.sub(r"^\s*([-*]|\d+\.)\s+", "", txt)
        secs[-1].text = re.sub(r"\s+", " ", plain(txt.replace("|", " "))).strip()
        buf.clear()

    for ln in md.splitlines():
        if _FENCE.match(ln):
            in_code = not in_code
            continue
        m = None if in_code else re.match(r"^(#{1,3})\s+(.*)$", ln.strip())
        if m and len(m.group(1)) == 1:
            continue
        if m:
            flush()
            t = plain(m.group(2))
            secs.append(Section(slug, slugify(m.group(2)), t, len(m.group(1))))
            toc.append((len(m.group(1)), slugify(m.group(2)), t))
            continue
        if not re.match(r"^\s*\|[\s:|-]+\|\s*$", ln):
            buf.append(re.sub(r"^\s*>\s?", "", ln).strip())
    flush()
    return secs, toc


@lru_cache(maxsize=1)
def chapters() -> tuple[Chapter, ...]:
    out = []
    for f in sorted(HELP_DIR.glob("[0-9][0-9]-*.md")):
        number, slug = f.stem.split("-", 1)
        meta, body = _front_matter(f.read_text(encoding="utf-8"))
        m = re.search(r"^#\s+(.+)$", body, re.M)
        title = meta.get("title") or (m.group(1).strip() if m else slug.replace("-", " ").capitalize())
        ch = Chapter(slug, int(number), title, meta.get("summary", ""), meta.get("keywords", ""), body)
        ch.sections, ch.toc = _sections(slug, title, body)
        out.append(ch)
    return tuple(out)


def chapter(slug: str) -> Chapter | None:
    return next((c for c in chapters() if c.slug == slug), None)


# ------------------------------------------------------------------ search
def _terms(q: str) -> list[str]:
    return [t for t in re.findall(r"[a-z0-9][a-z0-9.+/-]*", q.lower()) if len(t) > 1 or t.isdigit()]


def search_index() -> list[dict]:
    """Everything the Help page's search box needs, one entry per section."""
    idx = []
    for c in chapters():
        for s in c.sections:
            idx.append({"c": c.slug, "ct": c.title, "a": s.anchor, "t": s.title, "l": s.level,
                        "k": c.keywords if not s.anchor else "", "x": s.text if s.anchor else (c.summary + " " + s.text).strip()})
    return idx


def search(q: str, limit: int = 30) -> list[dict]:
    """Rank sections by the query's words: title matches count most, then keywords, then text. Every word must
    appear somewhere in the section (or its chapter's title or keywords). The same scoring runs in the browser."""
    terms = _terms(q)
    if not terms:
        return []
    phrase = " ".join(terms)
    results = []
    for e in search_index():
        title, ct, kw, text = e["t"].lower(), e["ct"].lower(), (e["k"] or "").lower(), e["x"].lower()
        score = 0.0
        for t in terms:
            hit = 0.0
            if t in title:
                hit += 10 + (5 if re.search(rf"\b{re.escape(t)}", title) else 0)
            if t in ct:
                hit += 3
            if t in kw:
                hit += 4
            n = text.count(t)
            if n:
                hit += 1 + min(n, 8) * 0.5
            if not hit:
                score = 0
                break
            score += hit
        if not score:
            continue
        if len(terms) > 1 and phrase in title:
            score += 15
        elif len(terms) > 1 and phrase in text:
            score += 6
        if e["l"] == 1:
            score += 1
        results.append({**e, "score": score, "snippet": snippet(e["x"], terms)})
    results.sort(key=lambda r: (-r["score"], r["c"], r["a"]))
    return results[:limit]


def snippet(text: str, terms: list[str], width: int = 180) -> str:
    low = text.lower()
    pos = min((p for p in (low.find(t) for t in terms) if p >= 0), default=0)
    start = max(0, pos - width // 3)
    if start:
        sp = text.find(" ", start)
        start = sp + 1 if 0 <= sp < pos else start
    out = text[start:start + width]
    return ("…" if start else "") + out + ("…" if start + width < len(text) else "")


# ------------------------------------------------------------------ single-file guide
GUIDE_CSS = """
:root{--ink:#16212b;--mute:#5b6b78;--line:#d7dee4;--accent:#0d7c8c;--panel:#f5f8fa;--note:#e8f5f7}
@media (prefers-color-scheme:dark){:root{--ink:#e3eaef;--mute:#9fb0bc;--line:#2a3945;--accent:#3cc3d3;--panel:#131d25;--note:#10303a}
 body{background:#0b1218}}
*{box-sizing:border-box}
body{margin:0;font:15px/1.6 system-ui,-apple-system,"Segoe UI",Roboto,sans-serif;color:var(--ink);background:#fff}
main{max-width:880px;margin:0 auto;padding:32px 20px 80px}
a{color:var(--accent)}
h1{font-size:30px;line-height:1.2;margin:56px 0 8px;padding-top:24px;border-top:2px solid var(--line)}
h2{font-size:22px;margin:32px 0 8px}h3{font-size:17px;margin:24px 0 6px}
.cover{text-align:left;padding:40px 0 24px;border-bottom:2px solid var(--line)}
.cover h1{border:0;margin:0;padding:0;font-size:38px}.cover p{color:var(--mute);margin:6px 0}
.summary{color:var(--mute);margin-top:0}
nav.toc ol{padding-left:22px}nav.toc li{margin:2px 0}nav.toc ol ol{font-size:14px}
code{font:13px ui-monospace,SFMono-Regular,Menlo,Consolas,monospace;background:var(--panel);border:1px solid var(--line);border-radius:4px;padding:0 4px}
pre{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:12px;overflow:auto}
pre code{border:0;padding:0;background:none}
.tw{overflow-x:auto}table{border-collapse:collapse;width:100%;margin:12px 0;font-size:14px}
th,td{border:1px solid var(--line);padding:6px 8px;text-align:left;vertical-align:top}th{background:var(--panel)}
.note{background:var(--note);border-left:4px solid var(--accent);border-radius:6px;padding:4px 14px;margin:14px 0}
@media print{body{background:#fff;color:#000;font-size:11pt}main{max-width:none;padding:0}
 h1{break-before:page;border:0;margin-top:0}.cover h1{break-before:auto}h2,h3{break-after:avoid}
 table,pre,.note{break-inside:avoid}a{color:inherit;text-decoration:none}}
"""


def guide_html(version: str = "", build: str = "") -> str:
    """The whole guide as one self-contained HTML file, for download, printing or "Save as PDF"."""
    made = datetime.now(timezone.utc).strftime("%d %B %Y")
    ver = f"Version {version}" + (f" · build {build[:7]}" if build and build != "dev" else "") if version else ""
    toc = ["<nav class=\"toc\"><h2>Contents</h2><ol>"]
    body = []
    for c in chapters():
        toc.append(f'<li><a href="#{c.slug}">{html.escape(c.title)}</a><ol>'
                   + "".join(f'<li><a href="#{c.slug}--{a}">{html.escape(t)}</a></li>' for lvl, a, t in c.toc if lvl == 2)
                   + "</ol></li>")
        body.append(f'<section><h1 id="{c.slug}">{c.number}. {html.escape(c.title)}</h1>'
                    + (f'<p class="summary">{html.escape(c.summary)}</p>' if c.summary else "")
                    + c.html(guide_link, f"{c.slug}--") + "</section>")
    toc.append("</ol></nav>")
    return ("<!doctype html><html lang=\"en\"><head><meta charset=\"utf-8\">"
            "<meta name=\"viewport\" content=\"width=device-width, initial-scale=1\">"
            f"<title>{GUIDE_NAME}</title><style>{GUIDE_CSS}</style></head><body><main>"
            f"<div class=\"cover\"><h1>{GUIDE_NAME}</h1><p>Visibility and Control One: network monitoring with outbound-only pollers</p>"
            f"<p>{html.escape(ver)}{' · ' if ver else ''}Generated {made}</p></div>"
            + "".join(toc) + "".join(body) + "</main></body></html>")


# ------------------------------------------------------------------ PDF
FONT_DIRS = ("/usr/share/fonts/truetype/dejavu", "/usr/share/fonts/dejavu", "/usr/share/fonts/dejavu-sans-fonts",
             "/usr/share/fonts/dejavu-sans-mono-fonts", "/usr/local/share/fonts")
_ASCII = str.maketrans({"–": "-", "—": "-", "‘": "'", "’": "'", "“": '"', "”": '"', "…": "...", "›": ">", "→": "->",
                        "←": "<-", "↑": "up ", "↓": "down ", "⠿": "::", "⅓": "1/3", "⅔": "2/3", "≥": ">=", "≤": "<=",
                        "•": "*", "✕": "x", " ": " "})


def _find_font(name: str) -> str | None:
    for d in FONT_DIRS:
        p = Path(d) / name
        if p.is_file():
            return str(p)
    return None


def _pdf_html(c: Chapter) -> str:
    """A chapter as HTML that fpdf2's write_html lays out well: no wrapper divs, notes as blockquotes, inline
    code as a monospaced font, lists flattened inside table cells (it can't nest them)."""
    h = c.html(lambda ch, a: guide_link(ch, a))
    h = h.replace('<div class="tw">', "").replace("</table></div>", "</table>")
    h = re.sub(r'<div class="note">(.*?)</div>', r"<blockquote>\1</blockquote>", h, flags=re.S)
    h = re.sub(r"<blockquote>\s*<p>(.*?)</p>\s*</blockquote>", r"<blockquote>\1</blockquote>", h, flags=re.S)
    h = re.sub(r' id="[^"]*"', "", h)
    h = re.sub(r'<a href="#[^"]*">(.*?)</a>', r"<u>\1</u>", h)           # in-document links: underline only
    h = re.sub(r' target="_blank" rel="noopener"', "", h)
    h = h.replace("<thead>", "").replace("</thead>", "").replace("<tbody>", "").replace("</tbody>", "")
    # write_html can't put tags inside table cells: keep their text only
    h = re.sub(r"<(td|th)>(.*?)</\1>", lambda m: f"<{m.group(1)}>{re.sub(r'<[^>]+>', '', m.group(2))}</{m.group(1)}>",
               h, flags=re.S)
    h = re.sub(r"<table>(.*?)</table>", _pdf_table_widths, h, flags=re.S)
    return re.sub(r">\n+<", "><", h)          # newlines between blocks would print as blank lines


def _pdf_table_widths(m: re.Match) -> str:
    """Share a table's width between its columns by how much text each holds (write_html splits it evenly)."""
    rows = [re.findall(r"<t[hd]>(.*?)</t[hd]>", r, re.S) for r in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S)]
    if not rows or not rows[0]:
        return m.group(0)
    n = len(rows[0])
    need = [max(6.0, min(60.0, max(len(r[i]) if i < len(r) else 0 for r in rows) ** 0.85)) for i in range(n)]
    pct = [round(100 * x / sum(need)) for x in need]
    head = "".join(f'<th width="{p}%">{c}</th>' for p, c in zip(pct, rows[0]))
    body = "".join(f"<tr>{r}</tr>" for r in re.findall(r"<tr>(.*?)</tr>", m.group(1), re.S)[1:])
    return "<table><tr>" + head + "</tr>" + body.replace("<td>", '<td align="left">') + "</table>"


def guide_pdf(version: str = "", build: str = "") -> bytes:
    """The whole guide as a PDF: cover, contents, a chapter per section with bookmarks, page numbers."""
    from fpdf import FPDF
    from fpdf.fonts import FontFace, TextStyle

    reg, bold, mono = _find_font("DejaVuSans.ttf"), _find_font("DejaVuSans-Bold.ttf"), _find_font("DejaVuSansMono.ttf")
    unicode_ok = bool(reg and bold and mono)
    made = datetime.now(timezone.utc).strftime("%d %B %Y")
    ver = f"Version {version}" + (f" · build {build[:7]}" if build and build != "dev" else "") if version else ""

    def t(s: str) -> str:
        if unicode_ok:
            return s
        return s.translate(_ASCII).encode("latin-1", "replace").decode("latin-1")

    class Guide(FPDF):
        def footer(self):
            if self.page_no() == 1:
                return
            self.set_y(-12)
            self.set_font(body, "", 8)
            self.set_text_color(110, 120, 130)
            self.cell(0, 6, t(f"{GUIDE_NAME}{' · ' + ver if ver else ''}"), align="L")
            self.set_x(-40)
            self.cell(28, 6, str(self.page_no()), align="R")

    pdf = Guide(format="A4")
    pdf.set_title(GUIDE_NAME)
    pdf.set_author("VisCon1")
    pdf.set_subject("End-user documentation")
    pdf.set_creator("VisCon1 help (linkwatch.server.helpdocs)")
    pdf.set_margins(18, 18, 18)
    pdf.set_auto_page_break(True, 18)
    if unicode_ok:
        pdf.add_font("DejaVu", "", reg)
        pdf.add_font("DejaVu", "B", bold)
        pdf.add_font("DejaVu", "I", reg)          # no oblique in fonts-dejavu-core: italics print upright
        pdf.add_font("DejaVu", "BI", bold)
        pdf.add_font("DejaVuMono", "", mono)
        body, code = "DejaVu", "DejaVuMono"
    else:
        body, code = "helvetica", "courier"
    accent = (13, 124, 140)

    # cover
    pdf.add_page()
    pdf.set_y(80)
    pdf.set_font(body, "B", 30)
    pdf.set_text_color(*accent)
    pdf.multi_cell(0, 14, t(GUIDE_NAME), new_x="LMARGIN", new_y="NEXT")
    pdf.set_font(body, "", 13)
    pdf.set_text_color(60, 70, 80)
    pdf.multi_cell(0, 8, t("Visibility and Control One: network monitoring with outbound-only pollers"), new_x="LMARGIN", new_y="NEXT")
    pdf.ln(6)
    pdf.set_font(body, "", 10)
    pdf.multi_cell(0, 6, t(f"{ver}{chr(10) if ver else ''}Generated {made}\nThe same text as the Help pages in the app."), new_x="LMARGIN", new_y="NEXT")

    # contents
    def render_toc(p: FPDF, outline):
        p.set_x(p.l_margin)
        p.set_font(body, "B", 18)
        p.set_text_color(*accent)
        p.cell(0, 12, "Contents", new_x="LMARGIN", new_y="NEXT")
        p.ln(2)
        for sec in outline:
            if sec.level > 1:
                continue
            p.set_font(body, "B" if sec.level == 0 else "", 11 if sec.level == 0 else 9.5)
            p.set_text_color(30, 40, 50) if sec.level == 0 else p.set_text_color(90, 100, 110)
            indent = 0 if sec.level == 0 else 7
            link = p.add_link(page=sec.page_number)
            p.set_x(p.l_margin + indent)
            w = p.epw - indent - 12
            p.cell(w, 6.4 if sec.level == 0 else 5.2, t(sec.name), link=link)
            p.cell(12, 6.4 if sec.level == 0 else 5.2, str(sec.page_number), align="R", link=link,
                   new_x="LMARGIN", new_y="NEXT")

    pdf.add_page()
    pdf.insert_toc_placeholder(render_toc, pages=_toc_pages())

    styles = {"h1": TextStyle(font_family=body, font_style="B", font_size_pt=22, color=accent, t_margin=0, b_margin=0.25),
              "h2": TextStyle(font_family=body, font_style="B", font_size_pt=15, color=(22, 33, 43), t_margin=7, b_margin=0.12),
              "h3": TextStyle(font_family=body, font_style="B", font_size_pt=12, color=(22, 33, 43), t_margin=5, b_margin=0.1),
              "code": FontFace(family=code, size_pt=8.5, color=(40, 50, 60)),
              "pre": TextStyle(font_family=code, font_size_pt=8.5, color=(40, 50, 60), t_margin=2, b_margin=2),
              "blockquote": TextStyle(font_family=body, font_style="", font_size_pt=10, color=(20, 90, 100), l_margin=6,
                                      t_margin=2, b_margin=2),
              "a": FontFace(color=accent)}
    for c in chapters():
        pdf.add_page()
        pdf.set_text_color(22, 33, 43)
        h = f"<h1>{c.number}. {html.escape(c.title)}</h1>"
        if c.summary:
            h += f"<p><i>{html.escape(c.summary)}</i></p>"
        h += _pdf_html(c)
        pdf.write_html(t(h), font_family=body, tag_styles=styles, li_prefix_color=accent,
                       table_line_separators=True, ul_bullet_char="•" if unicode_ok else "-")
    buf = io.BytesIO()
    pdf.output(buf)
    return buf.getvalue()


def _toc_pages() -> int:
    """How many pages the contents take: the same row heights render_toc uses, on an A4 page with 18 mm margins."""
    usable, used, pages = 297 - 36, 14.0 + 2, 1
    for c in chapters():
        for h in [6.4] + [5.2 for lvl, _, _ in c.toc if lvl == 2]:
            if used + h > usable:
                pages, used = pages + 1, 0.0
            used += h
    return pages


@lru_cache(maxsize=4)
def cached_pdf(version: str, build: str) -> bytes:
    return guide_pdf(version, build)


def main(argv: list[str] | None = None) -> int:
    import argparse
    from .. import __version__
    ap = argparse.ArgumentParser(description="Build the VisCon1 user guide from linkwatch/server/help")
    ap.add_argument("--pdf", help="write the PDF here")
    ap.add_argument("--html", help="write the single-file HTML here")
    args = ap.parse_args(argv)
    if not (args.pdf or args.html):
        ap.error("give --pdf, --html or both")
    if args.html:
        Path(args.html).write_text(guide_html(__version__), encoding="utf-8")
    if args.pdf:
        Path(args.pdf).write_bytes(guide_pdf(__version__))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
