"""Help: the searchable in-app user guide, and the same guide as a PDF or single HTML file to download.

Everything comes from the Markdown chapters in ``help/`` via ``helpdocs``, so the pages, the search results and the
downloads always match the running version.
"""
from __future__ import annotations

from fastapi import APIRouter, HTTPException, Request
from fastapi.responses import HTMLResponse, JSONResponse, Response

from .. import __version__
from . import helpdocs
from .web import render

router = APIRouter(include_in_schema=False)


def _build() -> str:
    from .app import BUILD
    return BUILD


@router.get("/help", response_class=HTMLResponse)
def help_home(request: Request, q: str = ""):
    q = q.strip()[:200]
    return render(request, "help.html", {"chapters": helpdocs.chapters(), "q": q,
                                         "results": helpdocs.search(q) if q else [], "section": "help",
                                         "file_stem": helpdocs.FILE_STEM})


@router.get("/help/index.json")
def help_index():
    # small and the same for everyone; the browser keeps it for the session
    return JSONResponse(helpdocs.search_index(), headers={"Cache-Control": "private, max-age=600"})


@router.get(f"/help/download/{helpdocs.FILE_STEM}.html")
def help_download_html(inline: int = 0):
    body = helpdocs.guide_html(__version__, _build())
    disp = "inline" if inline else "attachment"
    return HTMLResponse(body, headers={"Content-Disposition": f'{disp}; filename="{helpdocs.FILE_STEM}.html"'})


@router.get(f"/help/download/{helpdocs.FILE_STEM}.pdf")
def help_download_pdf(inline: int = 0):
    try:
        data = helpdocs.cached_pdf(__version__, _build())
    except ImportError:
        raise HTTPException(503, "The PDF library (fpdf2) isn't installed on this server. Download the HTML guide "
                                 "instead and print it to PDF.")
    disp = "inline" if inline else "attachment"
    return Response(data, media_type="application/pdf",
                    headers={"Content-Disposition": f'{disp}; filename="{helpdocs.FILE_STEM}.pdf"'})


@router.get("/help/{slug}", response_class=HTMLResponse)
def help_chapter(request: Request, slug: str):
    ch = helpdocs.chapter(slug)
    if not ch:
        raise HTTPException(404, "No such help page")
    all_ch = helpdocs.chapters()
    i = all_ch.index(ch)
    return render(request, "help.html", {"chapters": all_ch, "chapter": ch, "body": ch.html(), "q": "", "results": [],
                                         "prev": all_ch[i - 1] if i else None,
                                         "next": all_ch[i + 1] if i + 1 < len(all_ch) else None,
                                         "section": "help", "file_stem": helpdocs.FILE_STEM})
