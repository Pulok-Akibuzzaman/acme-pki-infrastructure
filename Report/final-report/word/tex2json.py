#!/usr/bin/env python3
"""Convert the report's LaTeX subset into a JSON block list for the docx renderer."""
import json, re, sys
from pathlib import Path

ROOT = Path(sys.argv[1])          # Report/final-report
OUT = Path(sys.argv[2])

def read(rel):
    return (ROOT / rel).read_text()

main = read("main.tex")
main = main[main.index("\\begin{document}"):]
parts = []
for m in re.finditer(r"\\appendix|\\input\{([^}]*)\}", main):
    if m.group(0) == "\\appendix":
        parts.append("\\appendix")
    elif m.group(1) != "preamble":
        parts.append(read(m.group(1) + ".tex"))
def expand(t):
    return re.sub(r"\\input\{([^}]*)\}", lambda m: expand(read(m.group(1) + ".tex")), t)
body = expand("\n".join(parts))
# strip comments (not \%)
body = "\n".join(re.sub(r"(?<!\\)%.*$", "", l) for l in body.splitlines())

# ------------------------------------------------------------- helpers
def brace(s, i):
    """s[i] == '{' -> (content, index after closing brace)"""
    assert s[i] == "{", s[i:i+40]
    d = 0
    for j in range(i, len(s)):
        if s[j] == "\\":
            continue
        if s[j] == "{" and (j == 0 or s[j-1] != "\\"):
            d += 1
        elif s[j] == "}" and (j == 0 or s[j-1] != "\\"):
            d -= 1
            if d == 0:
                return s[i+1:j], j + 1
    raise ValueError("unbalanced " + s[i:i+60])

def skip_ws(s, i):
    while i < len(s) and s[i] in " \t\n":
        i += 1
    return i

def opt(s, i):
    i = skip_ws(s, i)
    if i < len(s) and s[i] == "[":
        j = s.index("]", i)
        return s[i+1:j], j + 1
    return None, i

def args(s, i, n):
    out = []
    for _ in range(n):
        i = skip_ws(s, i)
        a, i = brace(s, i)
        out.append(a)
    return out, i

# ------------------------------------------------------------- numbering pass
labels = {}
sec = [0, 0]
appendix = False
fig = 0
tab = 0
for m in re.finditer(r"\\(section|subsection|appendix|shotpair|shot|diagram|caption|label)\b", body):
    cmd = m.group(1)
    i = m.end()
    if cmd == "appendix":
        appendix = True; sec = [0, 0]; continue
    if cmd == "section":
        sec[0] += 1; sec[1] = 0
        cur = chr(64 + sec[0]) if appendix else str(sec[0])
        last_label_target = ("sec", cur)
    elif cmd == "subsection":
        sec[1] += 1
        cur = (chr(64 + sec[0]) if appendix else str(sec[0])) + f".{sec[1]}"
        last_label_target = ("sec", cur)
    elif cmd == "shot":
        fig += 1
        _, j = opt(body, i); a, _ = args(body, j, 1)
        labels["fig:" + a[0]] = str(fig)
    elif cmd == "shotpair":
        fig += 1
        _, j = opt(body, i); a, _ = args(body, j, 6)
        labels["fig:" + a[0]] = f"{fig}a"; labels["fig:" + a[3]] = f"{fig}b"
    elif cmd == "diagram":
        fig += 1
        _, j = opt(body, i); a, _ = args(body, j, 1)
        labels["fig:" + a[0]] = str(fig)
    elif cmd == "caption":
        tab += 1
        last_label_target = ("tab", str(tab))
    elif cmd == "label":
        a, _ = args(body, i, 1)
        if a[0].startswith("sec:") or a[0].startswith("app:"):
            labels[a[0]] = cur
        elif a[0].startswith("tab:"):
            labels[a[0]] = str(tab)

# ------------------------------------------------------------- inline
MATH = {r"\geq": "≥", r"\leq": "≤", r"\rightarrow": "→", r"\square": "☐", r"\times": "×",
        r"\sim": "~", r"\hookrightarrow": "↪", r"\bullet": "•"}
SIMPLE = {r"\S": "§", r"\&": "&", r"\_": "_", r"\%": "%", r"\#": "#", r"\$": "$", r"\{": "{", r"\}": "}",
          r"\ldots": "…", r"\textasciitilde": "~", r"\cmark": "✓", r"\tick": "☐", r"\quad": "    ",
          r"\,": " ", r"\ ": " ", r"\\": " ", r"\hfill": " ", r"\centering": "", r"\small": "", r"\footnotesize": "",
          r"\noindent": "", r"\par": " ", r"\bfseries": "", r"\itshape": "", r"\allowbreak": ""}

def inline(s, style=None):
    style = dict(style or {})
    runs = []
    buf = []
    def flush():
        if buf:
            runs.append(dict(style, text="".join(buf))); buf.clear()
    i = 0
    while i < len(s):
        c = s[i]
        if c == "\\":
            m = re.match(r"\\([A-Za-z]+|.)", s[i:])
            name = "\\" + m.group(1)
            j = i + len(m.group(0))
            if name in ("\\textbf", "\\emph", "\\textit", "\\texttt", "\\path", "\\url", "\\fillin", "\\ref",
                        "\\textcolor", "\\label", "\\cite", "\\rule", "\\vspace", "\\hspace", "\\color", "\\detokenize"):
                if name == "\\textcolor":
                    _, j2 = brace(s, skip_ws(s, j)); a, j = brace(s, skip_ws(s, j2)); flush()
                    runs += inline(a, style); i = j; continue
                if name == "\\color":
                    _, j = brace(s, skip_ws(s, j)); i = j; continue
                if name == "\\rule":
                    _, j = brace(s, skip_ws(s, j)); _, j = brace(s, skip_ws(s, j)); buf.append("________________________"); i = j; continue
                a, j = brace(s, skip_ws(s, j))
                flush()
                if name == "\\textbf":
                    runs += inline(a, dict(style, b=True))
                elif name in ("\\emph", "\\textit"):
                    runs += inline(a, dict(style, i=True))
                elif name == "\\texttt":
                    runs += inline(a, dict(style, code=True))
                elif name in ("\\path", "\\url"):
                    runs.append(dict(style, code=True, text=a))
                elif name == "\\fillin":
                    runs.append(dict(style, fill=True, text=(f"[{plain(a)}]" if a.strip() else "            ")))
                elif name == "\\ref":
                    runs.append(dict(style, text=labels.get(a, "?")))
                elif name == "\\detokenize":
                    runs.append(dict(style, text=a))
                i = j; continue
            if name in SIMPLE:
                buf.append(SIMPLE[name]); i = j; continue
            if name in ("\\bfseries",):
                i = j; continue
            # unknown command: drop name, keep following group text
            i = j; continue
        if c == "$":
            j = s.index("$", i + 1)
            math = s[i+1:j]
            for k, v in MATH.items():
                math = math.replace(k, v)
            math = re.sub(r"\\[A-Za-z]+", "", math).replace("{", "").replace("}", "").replace("^", "")
            buf.append(math); i = j + 1; continue
        if c == "{":
            a, j = brace(s, i); flush()
            st = dict(style)
            if a.startswith("\\bfseries"): st["b"] = True
            if a.startswith("\\itshape"): st["i"] = True
            runs += inline(a, st); i = j; continue
        if c == "}":
            i += 1; continue
        if c == "~":
            buf.append("\u00a0"); i += 1; continue
        if s.startswith("``", i):
            buf.append("“"); i += 2; continue
        if s.startswith("''", i):
            buf.append("”"); i += 2; continue
        if s.startswith("---", i):
            buf.append("—"); i += 3; continue
        if s.startswith("--", i):
            buf.append("–"); i += 2; continue
        if c == "\n":
            buf.append(" "); i += 1; continue
        buf.append(c); i += 1
    flush()
    # merge whitespace
    out = []
    for r in runs:
        r["text"] = re.sub(r"[ \t]+", " ", r["text"])
        if r["text"] == "":
            continue
        out.append(r)
    return out

def plain(s):
    return "".join(r["text"] for r in inline(s))

# ------------------------------------------------------------- tables
def colwidths(spec, total_cm=17.0):
    spec = re.sub(r"@\{\}", "", spec)
    cols = []
    i = 0
    while i < len(spec):
        c = spec[i]
        if c in "LpP" and i + 1 < len(spec) and spec[i+1] == "{":
            a, i = brace(spec, i + 1); cols.append(float(a.replace("cm", ""))); continue
        if c in "lr":
            cols.append(3.6); i += 1; continue
        if c == "c":
            cols.append(1.8); i += 1; continue
        if c in "XY":
            cols.append(None); i += 1; continue
        if c == ">":
            _, i = brace(spec, i + 1); continue
        i += 1
    known = sum(w for w in cols if w)
    n_none = sum(1 for w in cols if w is None)
    if n_none:
        rest = max(total_cm - known, 2.0 * n_none)
        cols = [w if w else rest / n_none for w in cols]
    elif known < 12 and len(cols) > 1:
        cols[-1] += total_cm - known
    return cols

def split_cells(row):
    cells, buf, d, i = [], [], 0, 0
    while i < len(row):
        c = row[i]
        if c == "\\" and i + 1 < len(row):
            buf.append(row[i:i+2]); i += 2; continue
        if c == "{": d += 1
        if c == "}": d -= 1
        if c == "&" and d == 0:
            cells.append("".join(buf)); buf = []; i += 1; continue
        buf.append(c); i += 1
    cells.append("".join(buf))
    return cells

def split_rows(t):
    rows, buf, d, i = [], [], 0, 0
    while i < len(t):
        if t.startswith("\\\\", i) and d == 0:
            rows.append("".join(buf)); buf = []; i += 2; continue
        if t[i] == "\\" and i + 1 < len(t):
            buf.append(t[i:i+2]); i += 2; continue
        if t[i] == "{": d += 1
        if t[i] == "}": d -= 1
        buf.append(t[i]); i += 1
    rows.append("".join(buf))
    return rows

def parse_table(content, spec, caption, label):
    content = re.sub(r"\\caption\{.*?\}\\label\{[^}]*\}\s*\\\\", "", content, count=1, flags=re.S)
    for k in ["\\toprule", "\\bottomrule"]:
        content = content.replace(k, "")
    if "\\endhead" in content:
        head_part = content.split("\\endfirsthead")[0]
        rest = content.split("\\endhead", 1)[1]
    else:
        head_part, rest = content.split("\\midrule", 1)
    head = split_rows(head_part.replace("\\midrule", ""))[0]
    rows = []
    for r in split_rows(rest.replace("\\midrule", "")):
        if not r.strip():
            continue
        cells = split_cells(r)
        if len(cells) == 1 and "\\multicolumn" in cells[0]:
            m = re.search(r"\\multicolumn\{(\d+)\}", cells[0])
            idx = cells[0].index("\\multicolumn")
            (_, _, txt), _ = args(cells[0], idx + len("\\multicolumn"), 3)
            rows.append({"span": int(m.group(1)), "cells": [inline(txt.strip())]})
            continue
        rows.append({"cells": [inline(c.strip()) for c in cells]})
    return {"t": "table", "caption": f"Table {labels.get(label, '?')}. " + plain(caption),
            "widths": colwidths(spec), "header": [inline(c.strip()) for c in split_cells(head)], "rows": rows}

# ------------------------------------------------------------- blocks
blocks = []
appendix = False
sec = [0, 0]
fignum = 0

def para(text):
    text = text.strip()
    if not text:
        return
    runs = inline(text)
    if runs and "".join(r["text"] for r in runs).strip():
        blocks.append({"t": "p", "runs": runs})

def parse_list(content, ordered):
    items = re.split(r"\\item\b", content)
    blocks.append({"t": "list", "ordered": ordered, "items": [inline(it.strip()) for it in items[1:] if it.strip()]})

def process(s, target=None):
    global appendix, fignum
    out_blocks = blocks if target is None else target
    def add(b): out_blocks.append(b)
    i = 0
    text_buf = []
    def flush_text():
        t = "".join(text_buf); text_buf.clear()
        for p in re.split(r"\n\s*\n", t):
            p = p.strip()
            if p:
                runs = inline(p)
                if "".join(r["text"] for r in runs).strip():
                    add({"t": "p", "runs": runs})
    while i < len(s):
        m = re.compile(r"\\(section|subsection|subsubsection|appendix|begin|shotpair|shot|diagram|clearpage)\b").search(s, i)
        if not m:
            text_buf.append(s[i:]); break
        text_buf.append(s[i:m.start()])
        flush_text()
        cmd = m.group(1); j = m.end()
        if cmd == "appendix":
            appendix = True; sec[0] = 0; i = j; continue
        if cmd == "clearpage":
            i = j; continue
        if cmd in ("section", "subsection", "subsubsection"):
            star = s[j] == "*"
            if star: j += 1
            (a,), j = args(s, j, 1)
            lab = re.match(r"\s*\\label\{[^}]*\}", s[j:])
            if lab: j += lab.end()
            if cmd == "section":
                sec[0] += 1; sec[1] = 0
                num = chr(64 + sec[0]) if appendix else str(sec[0])
                add({"t": "h1", "text": (f"Appendix {num}  " if appendix else f"{num}  ") + plain(a)})
            elif cmd == "subsection":
                sec[1] += 1
                num = (chr(64 + sec[0]) if appendix else str(sec[0])) + f".{sec[1]}"
                add({"t": "h2", "text": f"{num}  " + plain(a)})
            else:
                add({"t": "h3", "text": plain(a)})
            i = j; continue
        if cmd == "shot":
            o, j = opt(s, j); (sid, what, cap), j = args(s, j, 3)
            fignum += 1
            add({"t": "shot", "id": sid, "what": inline(what), "caption": f"Figure {fignum}. " + plain(cap)})
            i = j; continue
        if cmd == "shotpair":
            o, j = opt(s, j); a, j = args(s, j, 6)
            fignum += 1
            add({"t": "shotpair", "num": fignum,
                 "a": {"id": a[0], "caption": f"({fignum}a) " + plain(a[1]), "what": inline(a[2])},
                 "b": {"id": a[3], "caption": f"({fignum}b) " + plain(a[4]), "what": inline(a[5])}})
            i = j; continue
        if cmd == "diagram":
            o, j = opt(s, j); (f, cap), j = args(s, j, 2)
            fignum += 1
            frac = 1.0
            if o:
                mm = re.match(r"([0-9.]+)\\linewidth", o)
                frac = float(mm.group(1)) if mm else 1.0
            add({"t": "image", "file": "figures/" + f, "frac": frac, "caption": f"Figure {fignum}. " + plain(cap)})
            i = j; continue
        if cmd == "begin":
            (env,), j = args(s, j, 1)
            end = s.index("\\end{" + env + "}", j)
            content = s[j:end]
            after = end + len("\\end{" + env + "}")
            if env in ("itemize", "enumerate"):
                o, k = opt(content, 0)
                parse_list(content[k:] if o is not None else content, env == "enumerate")
                if target is not None:
                    out_blocks.append(blocks.pop())
            elif env in ("cmd", "conf"):
                title = None
                if env == "conf":
                    o, k = opt(content, 0)
                    if o is not None:
                        title = plain(o); content = content[k:]
                lines = content.strip("\n").split("\n")
                add({"t": "code", "dark": env == "cmd", "title": title, "lines": lines})
            elif env == "longtable":
                (spec,), k = args(content, 0, 1)
                cap = re.search(r"\\caption\{(.*?)\}\\label\{([^}]*)\}", content, re.S)
                add(parse_table(content[k:], spec, cap.group(1), cap.group(2)))
            elif env == "table":
                cap = re.search(r"\\caption\{(.*?)\}\\label\{([^}]*)\}", content, re.S)
                tb = re.search(r"\\begin\{tabularx\}\{\\linewidth\}\{(.*?)\}\n(.*?)\\end\{tabularx\}", content, re.S)
                add(parse_table(tb.group(2), tb.group(1), cap.group(1), cap.group(2)))
            elif env == "tcolorbox":
                o, k = opt(content, 0)
                title = re.search(r"title=([^,\]]+)", o or "")
                inner = []
                process(content[k:], inner)
                add({"t": "box", "title": title.group(1) if title else "", "blocks": inner})
            elif env == "thebibliography":
                (_,), k = args(content, 0, 1)
                items = re.split(r"\\bibitem\{[^}]*\}", content[k:])
                add({"t": "h1", "text": "References"})
                for n, it in enumerate([x for x in items if plain(x).strip()], 1):
                    add({"t": "p", "runs": [{"text": f"[{n}] "}] + inline(it.strip()), "small": True})
            else:
                text_buf.append(content)
            i = after; continue
    flush_text()

process(body)
OUT.write_text(json.dumps({"blocks": blocks, "figures": fignum}, ensure_ascii=False, indent=0))
print("blocks", len(blocks), "figures", fignum)
