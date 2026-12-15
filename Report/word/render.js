// Render report.json into a Word document that matches the LaTeX report.
const fs = require("fs");
const path = require("path");
const {
  Document, Packer, Paragraph, TextRun, Table, TableRow, TableCell, ImageRun, Header, Footer,
  AlignmentType, HeadingLevel, BorderStyle, WidthType, ShadingType, PageNumber, TableOfContents,
  LevelFormat, PageBreak, NumberFormat, HeightRule, TabStopType, VerticalAlign, TableLayoutType,
} = require("docx");

const ROOT = process.argv[2];              // Report/final-report (for figures/)
const OUT = process.argv[3];
const data = JSON.parse(fs.readFileSync(process.argv[4] || path.join(__dirname, "report.json"), "utf8"));

const NAVY = "14213D", TEAL = "1F7A8C", CMD = "0F1B2D", SHOTBG = "F3F7FB", FILLRED = "B22222";
const FONT = "Cambria", MONO = "Consolas";
const PAGE_W = 11906, MARGIN = 1247, TEXT_W = PAGE_W - 2 * MARGIN;   // A4, 2 cm margins

// ------------------------------------------------------------------ runs
function runs(list, base = {}) {
  return (list || []).map((r) => {
    const o = { text: r.text, font: r.code ? MONO : FONT, size: base.size || (r.code ? 19 : 22),
                bold: !!(r.b || base.bold), italics: !!(r.i || base.italics), color: base.color };
    if (r.code) o.size = Math.round((base.size || 22) * 0.88);
    if (r.fill) {
      if (r.text.trim() === "") { o.highlight = "yellow"; }
      else { o.color = FILLRED; o.italics = true; }
    }
    return new TextRun(o);
  });
}
const P = (children, opts = {}) => new Paragraph({ children, spacing: { after: 120, line: 276 }, ...opts });

// ------------------------------------------------------------------ numbering
let listInstance = 0;
const numbering = {
  config: [
    { reference: "bullets", levels: [{ level: 0, format: LevelFormat.BULLET, text: "•", alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 540, hanging: 270 } } } }] },
    { reference: "numbers", levels: [{ level: 0, format: LevelFormat.DECIMAL, text: "%1.", alignment: AlignmentType.LEFT,
      style: { paragraph: { indent: { left: 540, hanging: 360 } } } }] },
  ],
};

// ------------------------------------------------------------------ helpers
const none = { style: BorderStyle.NONE, size: 0, color: "FFFFFF" };
const thin = (c = "BFBFBF") => ({ style: BorderStyle.SINGLE, size: 4, color: c });
function cellBorders(b) { return { top: b, bottom: b, left: b, right: b }; }

function codeBlock(b) {
  const dark = b.dark;
  const lines = b.lines.map((l) => new Paragraph({ spacing: { after: 0, line: 240 },
    children: [new TextRun({ text: l.replace(/\t/g, "    ") || " ", font: MONO, size: dark ? 17 : 15,
      color: dark ? "FFFFFF" : "1F2937" })] }));
  const children = [];
  if (b.title) children.push(new Paragraph({ spacing: { after: 60 }, children: [new TextRun({ text: b.title, font: MONO, size: 16, bold: true, color: "374151" })] }));
  children.push(...lines);
  return new Table({
    width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: [TEXT_W], layout: TableLayoutType.FIXED,
    rows: [new TableRow({ cantSplit: false, children: [new TableCell({
      width: { size: TEXT_W, type: WidthType.DXA },
      shading: { fill: dark ? CMD : "F5F5F5", type: ShadingType.CLEAR, color: "auto" },
      borders: cellBorders(thin(dark ? "2B5F6B" : "BDBDBD")),
      margins: { top: 90, bottom: 90, left: 140, right: 140 },
      children })] })],
  });
}

function placeholderCell(id, what, width, minLines, caption) {
  const kids = [
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 40 },
      children: [new TextRun({ text: "SCREENSHOT PLACEHOLDER", font: "Calibri", bold: true, size: 20, color: TEAL })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 100 },
      children: [new TextRun({ text: `shots/${id}.png`, font: MONO, size: 17, color: "374151" })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 80 },
      children: [new TextRun({ text: "Capture: ", font: "Calibri", bold: true, size: 18 }), ...runs(what, { size: 18 })] }),
    new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: 60 },
      children: [new TextRun({ text: "Replace this box: click inside it, delete the text, then Insert → Pictures.", font: "Calibri", italics: true, size: 15, color: "6B7280" })] }),
  ];
  for (let k = 0; k < minLines; k++) kids.push(new Paragraph({ spacing: { after: 0 }, children: [new TextRun({ text: " ", size: 18 })] }));
  const dashed = { style: BorderStyle.DASHED, size: 8, color: TEAL };
  const cells = [new TableCell({ width: { size: width, type: WidthType.DXA }, verticalAlign: VerticalAlign.CENTER,
    shading: { fill: SHOTBG, type: ShadingType.CLEAR, color: "auto" }, borders: cellBorders(dashed),
    margins: { top: 80, bottom: 80, left: 120, right: 120 }, children: kids })];
  return cells[0];
}

function captionPara(text) {
  const m = text.match(/^(Figure \d+\.|Table \d+\.|\(\d+[ab]\))\s*(.*)$/);
  const kids = m ? [new TextRun({ text: m[1] + " ", bold: true, font: FONT, size: 19 }), new TextRun({ text: m[2], font: FONT, size: 19 })]
                 : [new TextRun({ text, font: FONT, size: 19 })];
  return new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 80, after: 200 }, keepLines: true, keepNext: /^Table /.test(text), children: kids });
}

function shot(b) {
  const t = new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: [TEXT_W], layout: TableLayoutType.FIXED,
    rows: [new TableRow({ cantSplit: true, height: { value: 2835, rule: HeightRule.ATLEAST }, children: [placeholderCell(b.id, b.what, TEXT_W, 0)] })] });
  return [t, captionPara(b.caption)];
}

function shotpair(b) {
  const gap = 240, w = Math.floor((TEXT_W - gap) / 2);
  const mk = (x) => new TableCell({ width: { size: w, type: WidthType.DXA }, borders: cellBorders(none),
    margins: { top: 0, bottom: 0, left: 0, right: 0 },
    children: [new Table({ width: { size: w, type: WidthType.DXA }, columnWidths: [w], layout: TableLayoutType.FIXED,
      rows: [new TableRow({ cantSplit: true, height: { value: 2550, rule: HeightRule.ATLEAST }, children: [placeholderCell(x.id, x.what, w, 0)] })] }), captionPara(x.caption)] });
  const spacer = new TableCell({ width: { size: gap, type: WidthType.DXA }, borders: cellBorders(none), children: [new Paragraph("")] });
  return [new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: [w, gap, w], layout: TableLayoutType.FIXED,
    borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none },
    rows: [new TableRow({ cantSplit: true, children: [mk(b.a), spacer, mk(b.b)] })] })];
}

function pngSize(file) {
  const buf = fs.readFileSync(file);
  return { w: buf.readUInt32BE(16), h: buf.readUInt32BE(20), buf };
}

function image(b) {
  const f = path.join(ROOT, b.file);
  const { w, h, buf } = pngSize(f);
  const maxW = Math.round(6.69 * 96 * b.frac);     // text width in px at 96 dpi = 17 cm
  const width = Math.min(maxW, 642);
  const height = Math.round(width * h / w);
  return [new Paragraph({ alignment: AlignmentType.CENTER, spacing: { before: 120, after: 40 }, keepNext: true,
    children: [new ImageRun({ type: "png", data: buf, transformation: { width, height },
      altText: { title: b.caption, description: b.caption, name: path.basename(f) } })] }), captionPara(b.caption)];
}

function table(b) {
  const total = b.widths.reduce((a, c) => a + c, 0);
  const cols = b.widths.map((w) => Math.floor(w / total * TEXT_W));
  cols[cols.length - 1] += TEXT_W - cols.reduce((a, c) => a + c, 0);
  const n = cols.length;
  const border = { top: thin("FFFFFF"), bottom: thin("D9D9D9"), left: none, right: none };
  const mkCell = (content, i, header, span = 1) => new TableCell({
    width: { size: cols.slice(i, i + span).reduce((a, c) => a + c, 0), type: WidthType.DXA }, columnSpan: span > 1 ? span : undefined,
    borders: header ? { top: { style: BorderStyle.SINGLE, size: 12, color: "000000" }, bottom: { style: BorderStyle.SINGLE, size: 6, color: "000000" }, left: none, right: none } : border,
    shading: header ? { fill: "EEF3F7", type: ShadingType.CLEAR, color: "auto" } : undefined,
    margins: { top: 50, bottom: 50, left: 60, right: 60 },
    children: [new Paragraph({ spacing: { after: 0, line: 252 }, children: runs(content, { size: 20, bold: header }) })] });
  const rows = [new TableRow({ tableHeader: true, cantSplit: true, children: b.header.map((c, i) => mkCell(c, i, true)) })];
  b.rows.forEach((r) => {
    if (r.span) rows.push(new TableRow({ cantSplit: true, children: [mkCell(r.cells[0], 0, false, r.span)] }));
    else {
      const cells = r.cells.slice(0, n);
      while (cells.length < n) cells.push([]);
      rows.push(new TableRow({ cantSplit: true, children: cells.map((c, i) => mkCell(c, i, false)) }));
    }
  });
  return [captionPara(b.caption), new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: cols, layout: TableLayoutType.FIXED, rows }),
          new Paragraph({ spacing: { after: 120 }, children: [] })];
}

function box(b) {
  const kids = [new Paragraph({ spacing: { after: 100 }, children: [new TextRun({ text: b.title, bold: true, color: "FFFFFF", font: FONT, size: 21 })],
    shading: { fill: TEAL, type: ShadingType.CLEAR, color: "auto" } })];
  b.blocks.forEach((x) => kids.push(...renderBlock(x)));
  return [new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: [TEXT_W], rows: [new TableRow({ children: [new TableCell({
    width: { size: TEXT_W, type: WidthType.DXA }, borders: cellBorders({ style: BorderStyle.SINGLE, size: 8, color: TEAL }),
    shading: { fill: SHOTBG, type: ShadingType.CLEAR, color: "auto" }, margins: { top: 100, bottom: 100, left: 160, right: 160 }, children: kids })] })] }),
    new Paragraph({ spacing: { after: 120 }, children: [] })];
}

function renderBlock(b) {
  switch (b.t) {
    case "h1": {
      const isApp = /^Appendix /.test(b.text);
      return [new Paragraph({ heading: HeadingLevel.HEADING_1, pageBreakBefore: /^Appendix A /.test(b.text), children: [new TextRun(b.text)] })];
    }
    case "h2": return [new Paragraph({ heading: HeadingLevel.HEADING_2, children: [new TextRun(b.text)] })];
    case "h3": return [new Paragraph({ heading: HeadingLevel.HEADING_3, children: [new TextRun(b.text)] })];
    case "p": return [P(runs(b.runs, b.small ? { size: 19 } : {}))];
    case "list": {
      listInstance += 1;
      return b.items.map((it) => new Paragraph({ spacing: { after: 60, line: 264 },
        numbering: b.ordered ? { reference: "numbers", level: 0, instance: listInstance } : { reference: "bullets", level: 0 },
        children: runs(it) }));
    }
    case "code": return [codeBlock(b), new Paragraph({ spacing: { after: 100 }, children: [] })];
    case "shot": return shot(b);
    case "shotpair": return shotpair(b);
    case "image": return image(b);
    case "table": return table(b);
    case "box": return box(b);
    default: return [];
  }
}

// ------------------------------------------------------------------ title page
function titlePage() {
  const rule = () => new Paragraph({ spacing: { before: 160, after: 160 }, border: { bottom: { style: BorderStyle.SINGLE, size: 18, color: NAVY, space: 1 } }, children: [] });
  const C = (text, o = {}) => new Paragraph({ alignment: AlignmentType.CENTER, spacing: { after: o.after ?? 60 },
    children: [new TextRun({ text, font: FONT, size: o.size || 22, bold: !!o.bold, color: o.color, italics: !!o.i })] });
  const fill = (t) => new TextRun({ text: `[${t}]`, color: FILLRED, italics: true, font: FONT, size: 21 });
  const kv = (k, v) => new TableRow({ children: [
    new TableCell({ width: { size: 2600, type: WidthType.DXA }, borders: cellBorders(none), children: [new Paragraph({ spacing: { after: 40 }, children: [new TextRun({ text: k, bold: true, font: FONT, size: 21 })] })] }),
    new TableCell({ width: { size: 6400, type: WidthType.DXA }, borders: cellBorders(none), children: [new Paragraph({ spacing: { after: 40 }, children: v })] })] });
  const t = (s) => new TextRun({ text: s, font: FONT, size: 21 });
  const meta = new Table({ width: { size: 9000, type: WidthType.DXA }, columnWidths: [2600, 6400], alignment: AlignmentType.CENTER,
    borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none },
    rows: [kv("Course Code", [t("CSE487")]), kv("Semester", [t("Fall 2026")]), kv("Submission Date", [t("18 December 2026")]),
      kv("Platform", [t("Oracle VirtualBox 7.2.24")]),
      kv("Operating System", [t("Peppermint OS (Debian 13 \"Trixie\" base, Linux 6.12 LTS) (Server, Client/Attacker, and Offline Root CA VMs)")]),
      kv("Repository", [new TextRun({ text: "github.com/Pulok-Akibuzzaman/acme-pki-infrastructure", font: MONO, size: 18 })])] });
  const memberRows = [new TableRow({ tableHeader: true, children: ["Name", "Student ID"].map((h, i) => new TableCell({ width: { size: i ? 2000 : 2400, type: WidthType.DXA },
    borders: { top: none, left: none, right: none, bottom: { style: BorderStyle.SINGLE, size: 6, color: "000000" } },
    children: [new Paragraph({ children: [new TextRun({ text: h, bold: true, font: FONT, size: 21 })] })] })) })];
  const groupMembers = [
    ["Pulok Akibuzzaman", "2023-3-60-051"],
    ["Nusrat Rahman Aurna", "2023-3-60-057"],
    ["Tirtho Das", "202X-X-60-XXX"],
    ["Faria Tasnim Era", "202X-X-60-XXX"],
    ["Ibna Jiam", "202X-X-60-XXX"],
  ];
  for (const [name, sid] of groupMembers) {
    memberRows.push(new TableRow({ children: [
      new TableCell({ width: { size: 2400, type: WidthType.DXA }, borders: cellBorders(none), children: [new Paragraph({ spacing: { after: 20 }, children: [new TextRun({ text: name, font: FONT, size: 20 })] })] }),
      new TableCell({ width: { size: 2000, type: WidthType.DXA }, borders: cellBorders(none), children: [new Paragraph({ spacing: { after: 20 }, children: [sid.includes("X") ? fill(sid) : new TextRun({ text: sid, font: FONT, size: 20 })] })] })
    ] }));
  }
  const members = new Table({ width: { size: 4400, type: WidthType.DXA }, columnWidths: [2400, 2000], borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none }, rows: memberRows });
  const leftCol = [new Paragraph({ spacing: { after: 80 }, children: [new TextRun({ text: "Submitted To", bold: true, font: FONT, size: 26 })] }),
    new Paragraph({ spacing: { after: 20 }, children: [new TextRun({ text: "Rashedul Amin Tuhin", font: FONT, size: 22 })] }),
    new Paragraph({ spacing: { after: 20 }, children: [new TextRun({ text: "Senior Lecturer", font: FONT, size: 21 })] }),
    ...["Department of Computer Science & Engineering", "East West University", "Dhaka, Bangladesh"].map((s) => new Paragraph({ spacing: { after: 20 }, children: [t(s)] }))];
  const rightCol = [new Paragraph({ alignment: AlignmentType.RIGHT, spacing: { after: 80 }, children: [new TextRun({ text: "Submitted By", bold: true, font: FONT, size: 26 })] }), members];
  const sub = new Table({ width: { size: TEXT_W, type: WidthType.DXA }, columnWidths: [4800, TEXT_W - 4800],
    borders: { top: none, bottom: none, left: none, right: none, insideHorizontal: none, insideVertical: none },
    rows: [new TableRow({ children: [new TableCell({ width: { size: 4800, type: WidthType.DXA }, borders: cellBorders(none), children: leftCol }),
      new TableCell({ width: { size: TEXT_W - 4800, type: WidthType.DXA }, borders: cellBorders(none), children: rightCol })] })] });
  return [
    C("EAST WEST UNIVERSITY", { bold: true, size: 26 }), C("Department of Computer Science and Engineering", { after: 200 }), rule(),
    C("CSE487", { bold: true, size: 52, color: NAVY, after: 40 }), C("Cybersecurity, Law & Ethics", { bold: true, size: 44, color: NAVY, after: 260 }),
    C("Dhrubotara Diagnostics:", { bold: true, size: 30, after: 20 }), C("Clinical PKI, Secure Branch Network", { bold: true, size: 30, after: 20 }),
    C("& Automated Red vs. Blue Defence", { bold: true, size: 30, after: 160 }),
    C("Course Project Report — Track 2 (Public Key Infrastructure)", { after: 120 }), rule(),
    new Paragraph({ spacing: { after: 200 }, children: [] }), meta, new Paragraph({ spacing: { after: 360 }, children: [] }), sub,
    new Paragraph({ spacing: { before: 480, after: 60 }, alignment: AlignmentType.CENTER, children: [new TextRun({ text: "Project Infrastructure", bold: true, font: FONT, size: 22 })] }),
    C("Offline Root CA • DV/OV/EV Issuing CAs • Apache2 TLS & mTLS • BIND9 • OpenSSH • UFW", { size: 19, after: 20 }),
    C("Suricata IDS • CRL/OCSP • PAdES + RFC 3161 • Two-Person Approval • Red vs. Blue", { size: 19 }), rule(),
  ];
}

// ------------------------------------------------------------------ document
const PAGE = { size: { width: PAGE_W, height: 16838 }, margin: { top: MARGIN, bottom: MARGIN, left: MARGIN, right: MARGIN } };
const hdr = () => new Header({ children: [new Paragraph({ tabStops: [{ type: TabStopType.RIGHT, position: TEXT_W }],
  border: { bottom: { style: BorderStyle.SINGLE, size: 4, color: "999999", space: 2 } },
  children: [new TextRun({ text: "CSE487 \u2014 Dhrubotara Diagnostics PKI (Track 2)", color: "808080", size: 17 }), new TextRun({ text: "\tFall 2026", color: "808080", size: 17 })] })] });
const ftr = () => new Footer({ children: [new Paragraph({ alignment: AlignmentType.CENTER, children: [new TextRun({ children: [PageNumber.CURRENT], size: 18 })] })] });
const body = [];
data.blocks.forEach((b) => body.push(...renderBlock(b)));

const doc = new Document({
  creator: "CSE487 group", title: "CSE487 Track 2 — Dhrubotara Diagnostics PKI (v10)",
  features: { updateFields: true },
  numbering,
  styles: {
    default: { document: { run: { font: FONT, size: 22 } } },
    paragraphStyles: [
      { id: "Heading1", name: "Heading 1", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 32, bold: true, color: NAVY }, paragraph: { spacing: { before: 360, after: 160 }, keepNext: true, outlineLevel: 0 } },
      { id: "Heading2", name: "Heading 2", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 26, bold: true, color: TEAL }, paragraph: { spacing: { before: 240, after: 120 }, keepNext: true, outlineLevel: 1 } },
      { id: "Heading3", name: "Heading 3", basedOn: "Normal", next: "Normal", quickFormat: true,
        run: { font: FONT, size: 22, bold: true, color: NAVY }, paragraph: { spacing: { before: 180, after: 80 }, keepNext: true, outlineLevel: 2 } },
    ],
  },
  sections: [
    { properties: { page: PAGE, titlePage: true }, children: titlePage() },
    { properties: { page: { ...PAGE, pageNumbers: { start: 1, formatType: NumberFormat.LOWER_ROMAN } } },
      headers: { default: hdr() }, footers: { default: ftr() },
      children: [
        new Paragraph({ spacing: { after: 160 }, children: [new TextRun({ text: "Contents", bold: true, size: 32, color: NAVY, font: FONT })] }),
        new TableOfContents("Contents", { hyperlink: true, headingStyleRange: "1-2" }),
        new Paragraph({ spacing: { before: 120 }, children: [new TextRun({ text: "If the contents list is empty, right-click it and choose Update Field (Word) or Tools \u2192 Update \u2192 Update All (LibreOffice).", italics: true, size: 17, color: "6B7280" })] }),
      ] },
    { properties: { page: { ...PAGE, pageNumbers: { start: 1, formatType: NumberFormat.DECIMAL } } },
      headers: { default: hdr() }, footers: { default: ftr() },
      children: body },
  ],
});

Packer.toBuffer(doc).then((buf) => { fs.writeFileSync(OUT, buf); console.log("wrote", OUT, buf.length); });
