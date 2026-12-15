# Overleaf Upload & Compilation Guide (Group 7)

This `latex/` folder contains the complete LaTeX source for the **CSE487 Track 2 (Dhrubotara Diagnostics)** Final Report for **Group 7**, aligned with `CSE487_Mini_Project_Evidences.docx` (MPO1–MPO8, CO2–CO6, CEP EP1/EP2/EP4–EP6, CEA EA1–EA5) and `CSE487_Track2_PKI_Project_Specification_Students_Fall2026.docx`.

## How to Upload to Overleaf

1. Zip the contents of `Report/latex/` (already updated in `Report/CSE487_Track2_Overleaf.zip`):
   ```bash
   cd Report/latex
   zip -r ../CSE487_Track2_Overleaf.zip main.tex preamble.tex references.bib sections/ figures/
   ```
2. Open [Overleaf](https://www.overleaf.com/) -> **New Project** -> **Upload Project** -> select `CSE487_Track2_Overleaf.zip`.
3. Ensure Compiler is set to **pdfLaTeX** (Menu -> Compiler -> `pdfLaTeX`).
4. Before final submission:
   - Edit `sections/00_titlepage.tex` and `sections/15_resources_conclusion.tex` to fill in the **Student IDs** for Group 7 (Pulok Akibuzzaman, Nusrat Aurna, Tirtho Das, Faria Tasnim Era, Ibna Jiam) and your **Instructor Name**.
   - Fill in your VM run results for `TC-17`..`TC-22` in `sections/10_testing.tex`.
   - Replace placeholder evidence slots (`figures/E-01.png` ... `figures/E-25.png`) with live screenshots from your Server and Client VMs (see `figures/SCREENSHOTS_GUIDE.txt`). Any missing screenshot automatically renders a clean placeholder box so the PDF always compiles without errors!
