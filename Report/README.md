# Final Report (LaTeX + PDF) — CSE487 Track 2, Section 2, Group 7

Concise 20-page technical report (`Report/main.pdf`) aligned strictly with the live 2-VM deployment (`Server` `192.168.56.3`, `Client/Attacker` `192.168.56.4`) and verified evidence captures in `Report/shots/`.

## Page Budget
- **Limit:** **$\le$ 20 pages total** (title page, contents, all report sections, key evidence screenshots, testing authorization, and references combined).

## Compile

**Locally (Tectonic or pdfLaTeX):**

```bash
cd Report
tectonic -X compile main.tex
# or: pdflatex main.tex && pdflatex main.tex
```

**Overleaf:** upload `Report/CSE487_Track2_Overleaf.zip` -> New Project -> Upload Project -> set compiler to **pdfLaTeX** -> Recompile.

## Files

| File | Content |
| --- | --- |
| `main.tex` | Title page, compact contents, body inclusion |
| `preamble.tex` | Page geometry, typography, colours, screenshot grid macros |
| `parts/body.tex` | Complete 20-page technical report with inline verified evidence (`S01`–`S64`) |
| `figures/` | Network, PKI, attack tree, approval workflow, and red/blue diagrams |
| `shots/` | Captured VM evidence PNGs and `TRACKER.md` |
