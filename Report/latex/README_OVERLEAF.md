# Overleaf Upload & Compilation Guide

This `latex/` folder contains the complete LaTeX source for the **CSE487 Track 2 (Dhrubotara Diagnostics)** Final Report, modeled after `Demo-Group1_CSE487_Final.pdf` and aligned with every requirement in `CSE487_Track2_PKI_Project_Specification_Students_Fall2026.docx`.

## How to Upload to Overleaf

1. Zip the contents of `Report/latex/`:
   ```bash
   cd Report/latex
   zip -r ../CSE487_Track2_Overleaf.zip main.tex preamble.tex references.bib sections/ figures/
   ```
2. Open [Overleaf](https://www.overleaf.com/) -> **New Project** -> **Upload Project** -> select `CSE487_Track2_Overleaf.zip`.
3. Ensure Compiler is set to **pdfLaTeX** (Menu -> Compiler -> `pdfLaTeX`).
4. Before final submission:
   - Edit `sections/00_titlepage.tex` and `sections/15_resources_conclusion.tex` to fill in your group members' names, Student IDs, and instructor name.
   - Replace placeholder evidence slots (`figures/E-01.png` ... `figures/E-18.png`) with live screenshots from your Server and Client VMs (see `figures/SCREENSHOTS_GUIDE.txt`). Any missing screenshot automatically renders a clean placeholder box so the PDF always compiles without errors!
