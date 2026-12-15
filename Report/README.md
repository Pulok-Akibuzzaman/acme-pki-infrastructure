# Final Report (LaTeX + PDF) — CSE487 Track 2, Section 2, Group 7 (v10)

The main body follows the 16 sections of specification §11.1 in order and uses the templates A1–A9.

**Page limit.** The specification asks for **12–20 pages plus appendices**. The main body (sections 1–15 and
the references) is **18 pages**, numbered 1–18; the title page and contents use roman numerals. Everything
else — command reference, most screenshots, red/blue details, configurations, Form B, checklists — is in the
appendices, which do not count toward the limit. Screenshots you add keep the size of their placeholder
boxes, so the page count does not change. If filling in the learning log or contributions pushes the body
past 20 pages, shorten text rather than shrinking the font.

## Compile

**Overleaf:** upload `Report/CSE487_Track2_Overleaf.zip` (or zip this `Report/` folder: `main.tex`, `preamble.tex`, `parts/`, `figures/`, `shots/`, `README.md`) -> New Project -> Upload Project -> set the compiler to **pdfLaTeX** -> Recompile.

**Locally:**

```bash
cd Report
pdflatex main.tex && pdflatex main.tex   # run twice for the contents and figure numbers
```

## Add your screenshots (no LaTeX editing needed)

1. Open `shots/README.txt` (or Appendix J, "Screenshot Checklist", in the PDF). It lists 65 slots, `S01.png` … `S65.png`, and what each one must show.
2. Take each screenshot on your own VMs and save it as a PNG with **exactly** that name in `shots/`.
3. Recompile. Each PNG automatically replaces its dashed placeholder box.

## Fill in the highlighted parts

- Red bracketed text such as `[Instructor name]`: replace it in the `.tex` files (search for `\fillin`).
- Yellow blank boxes: write the result there, for example in Table 10 (test cases), the Results line of §10.1 and Table 30 (exercise results).

## Files

| File | Content |
| --- | --- |
| `main.tex` | Title page, contents, includes |
| `preamble.tex` | Layout, colours, command boxes, the `\shot` / `\shotpair` placeholder macros |
| `parts/body.tex` | Main body, §1–15 + references (18 pages): the 16 sections of specification §11.1 |
| `parts/appendices.tex` | Appendices A–I: requirement map, inventory, command reference, test evidence, red/blue details, configurations, authorization, Form B, checklists |
| `parts/shotlist.tex` | Appendix J: screenshot checklist (file, what to capture, figure) |
| `figures/` | Diagrams (network, PKI, three attack trees, approval flow, red vs blue) |
| `shots/` | Your screenshots go here |

## Word version

`word/CSE487_Track2_Final_Report_v10.docx` is the same report as a Word file, with the same
screenshot boxes (`shots/SXX.png` + what to capture). To insert a screenshot in Word: click inside
the dashed box, delete its text, then Insert → Pictures. When you open the file, Word asks to update
fields: choose **Yes** so the table of contents fills in.

`word/tex2json.py` + `word/render.js` regenerate the .docx from the LaTeX sources
(`python3 word/tex2json.py . report.json && node word/render.js . out.docx report.json`, needs `npm i docx`).
The Word body is also 18 pages (numbered 1–18 after the contents).
