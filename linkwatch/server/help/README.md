# The VisCon1 user guide

The chapters here (`NN-slug.md`, in the order of their number) are the single source of the user guide:

* the in-app **Help** pages at `/help` and `/help/<slug>`, with search (`/help/index.json`);
* the downloads at `/help/download/viscon1-user-guide.pdf` and `.html`.

All of them are generated from these files when the server runs (see `linkwatch/server/helpdocs.py`), so editing a
chapter and deploying updates the pages, the search and both downloads together. Build the downloads offline with
`python -m linkwatch.server.helpdocs --pdf guide.pdf --html guide.html`.

Each chapter starts with front matter (`title`, `summary`, `keywords` for search), then `# Title`. Supported
Markdown: `##`/`###` headings, paragraphs, nested `-` and `1.` lists, pipe tables, fenced code, `>` notes, and inline
code, bold, italic and links. Link to another chapter as `[text](speed-tests.md#take-turns)`, also within the same
chapter. `tests/linkwatch/test_help.py` checks that every such link and anchor exists.

When a page gains a feature, update its chapter in the same pull request. The `?` Help button in the top bar opens
the chapter mapped to the current page in `helpdocs.CONTEXT`.

This file isn't part of the guide: only files named `NN-slug.md` are.
