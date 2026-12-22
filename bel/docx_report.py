"""
Word (.docx) report for one finding: description, classification, exploitation path with code,
exploitability conditions, witness, reproduction, remediation and references.
"""
import io
import os
import re
import time

from docx import Document
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.oxml import OxmlElement
from docx.oxml.ns import qn
from docx.shared import Pt, RGBColor, Cm

from . import __version__, attack

# BEL brand: deep navy, sea green wave, coral forbidden zone
NAVY = RGBColor(0x0F, 0x1B, 0x2D)
ACCENT = RGBColor(0x0E, 0x8C, 0x76)
RED = RGBColor(0xE8, 0x48, 0x3B)
GREY = RGBColor(0x5B, 0x67, 0x7A)
NAVY_HEX, RED_TINT_HEX = "0F1B2D", "FDECEA"
FONT, MONO = "Arial", "Consolas"
LOGO = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "web", "bel-logo.png")

SEVERITY = {
    "Critical": {78, 94, 502, 1336, 611},
    "High": {89, 22, 918, 787, 862, 639, 943, 915, 1321, 347, 134, 79, 798, 321},
    "Medium": {601, 369, 129, 125, 328, 338, 1333, 625, 489, 295, 942},
}

GENERIC = {
    "dataflow": "Data controlled by the attacker reaches a sensitive operation (a sink) without being neutralised. "
                "The analysis proved that at least one input exists that travels from the entry point to the sink "
                "and contains the dangerous content defined by the rule.",
    "bounds": "An index or a length controlled by the program's input can fall outside the bounds of a buffer or "
              "array. The analysis proved that a concrete input exists that makes the access go out of bounds.",
    "arith": "An arithmetic operation can be forced into an invalid state (for example a division by zero), "
             "which crashes the program or the request.",
    "authz": "A sensitive operation can be reached without the authorization check that protects it elsewhere, "
             "or a record chosen by the user is used without checking that it belongs to them.",
    "misuse": "A security-relevant API is used with a dangerous configuration on a reachable path.",
}


def _severity(cwe, confidence):
    sev = next((k for k, v in SEVERITY.items() if cwe in v), "Medium")
    if confidence == "medium" and sev == "Critical":
        sev = "High"
    return sev


def _shade(cell, hex_fill):
    tcPr = cell._tc.get_or_add_tcPr()
    shd = OxmlElement("w:shd")
    shd.set(qn("w:val"), "clear")
    shd.set(qn("w:color"), "auto")
    shd.set(qn("w:fill"), hex_fill)
    tcPr.append(shd)


def _mono(par, text, size=8.5, color=None):
    r = par.add_run(text)
    r.font.name = "Consolas"
    r._element.rPr.rFonts.set(qn("w:eastAsia"), "Consolas")
    r.font.size = Pt(size)
    if color is not None:
        r.font.color.rgb = color
    return r


def _code_block(doc, lines, highlight=None):
    t = doc.add_table(rows=1, cols=1)
    t.alignment = WD_TABLE_ALIGNMENT.CENTER
    cell = t.rows[0].cells[0]
    _shade(cell, "F3F5F8")
    cell.paragraphs[0].paragraph_format.space_after = Pt(0)
    first = True
    for n, txt in lines:
        p = cell.paragraphs[0] if first else cell.add_paragraph()
        first = False
        p.paragraph_format.space_after = Pt(0)
        p.paragraph_format.space_before = Pt(0)
        _mono(p, f"{n:>5}  ", color=GREY)
        _mono(p, txt.replace("\t", "    "), color=RED if n == highlight else None)
    doc.add_paragraph()


def _kv_table(doc, rows):
    t = doc.add_table(rows=0, cols=2)
    t.style = "Table Grid"
    for k, v in rows:
        cells = t.add_row().cells
        _shade(cells[0], "EEF3F8")
        cells[0].width, cells[1].width = Cm(4.2), Cm(12.3)
        rk = cells[0].paragraphs[0].add_run(k)
        rk.bold = True
        rk.font.size = Pt(9.5)
        rv = cells[1].paragraphs[0].add_run(str(v))
        rv.font.size = Pt(9.5)
    doc.add_paragraph()


def _h(doc, text, level=1):
    h = doc.add_heading(text, level=level)
    for r in h.runs:
        r.font.color.rgb = NAVY
    return h


def _brand_styles(doc):
    """One sans-serif family everywhere, brand colours, no default theme fonts."""
    for name in ("Normal", "Title", "Heading 1", "Heading 2", "Heading 3", "List Bullet"):
        try:
            st = doc.styles[name]
        except KeyError:
            continue
        st.font.name = FONT
        rpr = st.element.get_or_add_rPr()
        fonts = rpr.find(qn("w:rFonts"))
        if fonts is None:
            fonts = OxmlElement("w:rFonts")
            rpr.append(fonts)
        for attr in ("w:ascii", "w:hAnsi", "w:eastAsia", "w:cs"):
            fonts.set(qn(attr), FONT)
        for attr in ("w:asciiTheme", "w:hAnsiTheme", "w:eastAsiaTheme", "w:cstheme"):
            if fonts.get(qn(attr)) is not None:
                del fonts.attrib[qn(attr)]
    doc.styles["Normal"].font.size = Pt(10)
    doc.styles["Normal"].font.color.rgb = RGBColor(0x1F, 0x29, 0x37)
    for name, size in (("Title", 20), ("Heading 1", 13), ("Heading 2", 11)):
        st = doc.styles[name]
        st.font.size = Pt(size)
        st.font.bold = True
        st.font.color.rgb = NAVY
    h1 = doc.styles["Heading 1"].paragraph_format
    h1.space_before, h1.space_after = Pt(14), Pt(4)
    # the Title style draws a blue rule under the text: remove it
    ppr = doc.styles["Title"].element.get_or_add_pPr()
    for b in ppr.findall(qn("w:pBdr")):
        ppr.remove(b)


def _header_footer(doc):
    for s in doc.sections:
        hp = s.header.paragraphs[0]
        if os.path.exists(LOGO):
            hp.add_run().add_picture(LOGO, width=Cm(0.9))
        r = hp.add_run("  BEL")
        r.bold, r.font.size, r.font.color.rgb, r.font.name = True, Pt(11), NAVY, FONT
        r = hp.add_run("   finding report")
        r.font.size, r.font.color.rgb, r.font.name = Pt(9), GREY, FONT
        fp = s.footer.paragraphs[0]
        fp.alignment = WD_ALIGN_PARAGRAPH.CENTER
        r = fp.add_run(f"BEL {__version__}  ·  confidential: share only with the owners of the analysed code")
        r.font.size, r.font.color.rgb, r.font.name = Pt(8), GREY, FONT


def finding_docx(app, fid, flow=None):
    """`flow`: PNG with the drawing of the vulnerable flow, made by the page."""
    data = app.data
    f = next(x for x in data["findings"] if x["id"] == fid)
    c = f["classification"] or {}
    cwe = c.get("cwe")
    catalog = app.clf.catalog
    desc = ""
    if cwe and str(cwe) in catalog.w:
        desc = catalog.w[str(cwe)].get("description", "")
    prop = (f.get("features") or {}).get("property", "")
    sev = ((f.get("attack_vector") or {}).get("severity") or "").capitalize() or _severity(cwe, f.get("confidence"))

    doc = Document()
    _brand_styles(doc)
    for s in doc.sections:
        s.left_margin = s.right_margin = Cm(2.2)
        s.top_margin, s.bottom_margin = Cm(2.4), Cm(2)
        s.header_distance = Cm(1)
    _header_footer(doc)

    title = doc.add_heading(f"{c.get('id', 'UNCLASSIFIED')}  {c.get('name', '')}", level=0)
    for run in title.runs:
        run.font.color.rgb = NAVY
    p = doc.add_paragraph()
    rr = p.add_run(f"Suggested severity: {sev}")
    rr.bold = True
    rr.font.color.rgb = RED if sev in ("Critical", "High") else ACCENT
    p.add_run(f"     Confidence: {f.get('confidence')}     "
              f"{'Reachable by the attacker' if f.get('attacker_controlled') else 'Depends on internal state only'}")

    _h(doc, "Summary")
    chain = " <- ".join(f"CWE-{x}" for x in c.get("chain", [])) or c.get("id", "")
    method = ("Formal: Z3 found a concrete input (witness) satisfying path condition AND forbidden zone"
              if f.get("witness") else "Formal: Z3 proved the forbidden zone reachable on the path")
    if "loop" in (f.get("evidence") or "") and "invariant" in (f.get("evidence") or ""):
        method += "; found in a generic loop iteration (inductive invariants)"
    _kv_table(doc, [
        ("Location", f"{f['file']}:{f['line']}"),
        ("Code", f.get("sink", "")),
        ("Entry point", f"{f['entry']}  ({f['entry_file']})"),
        ("Classification", f"{c.get('id')} {c.get('name', '')}"),
        ("CWE hierarchy (MITRE)", chain),
        ("Detection", method),
        ("Project", data.get("coverage", {}).get("root", "")),
        ("Date / tool", f"{time.strftime('%Y-%m-%d %H:%M')}  ·  BEL {__version__}"),
    ])

    _h(doc, "Description")
    doc.add_paragraph(GENERIC.get(prop, "") or "Security property violated on a reachable path.")
    if desc:
        q = doc.add_paragraph()
        q.add_run("MITRE: ").bold = True
        q.add_run(desc)
    if f.get("power"):
        q = doc.add_paragraph()
        q.add_run("Attacker power: ").bold = True
        q.add_run(f["power"])
    vec = f.get("attack_vector")
    if vec:
        _h(doc, "Attack vector")
        for k, t in attack.lines(vec):
            q = doc.add_paragraph()
            q.add_run(k[:1].upper() + k[1:] + ": ").bold = True
            q.add_run(t)
    if f.get("evidence"):
        q = doc.add_paragraph()
        q.add_run("Evidence: ").bold = True
        q.add_run(f["evidence"])

    if flow:
        _h(doc, "Vulnerable flow")
        doc.add_picture(io.BytesIO(flow), width=Cm(16.5))
        doc.paragraphs[-1].alignment = WD_ALIGN_PARAGRAPH.CENTER

    _h(doc, "Exploitation path")
    tbl = doc.add_table(rows=1, cols=3)
    tbl.style = "Table Grid"
    tbl.autofit = False
    hdr = tbl.rows[0].cells
    hdr[0].width, hdr[1].width, hdr[2].width = Cm(1), Cm(6.5), Cm(9)
    for cell, txt in zip(hdr, ("#", "Location", "Step")):
        _shade(cell, NAVY_HEX)
        run = cell.paragraphs[0].add_run(txt)
        run.bold = True
        run.font.color.rgb = RGBColor(0xFF, 0xFF, 0xFF)
        run.font.size = Pt(9.5)
    for i, step in enumerate(f["trace"], 1):
        cells = tbl.add_row().cells
        cells[0].width, cells[1].width, cells[2].width = Cm(1), Cm(6.5), Cm(9)
        cells[0].paragraphs[0].add_run(str(i)).font.size = Pt(9)
        _mono(cells[1].paragraphs[0], f"{step['file']}:{step['line']}", size=8.5)
        rn = cells[2].paragraphs[0].add_run(step["note"])
        rn.font.size = Pt(9)
        if step["kind"] == "sink":
            rn.bold = True
            rn.font.color.rgb = RED
            _shade(cells[2], RED_TINT_HEX)
    doc.add_paragraph()
    sink = next((x for x in f["trace"] if x["kind"] == "sink"), None)
    sink_lines = {n for n, _ in (sink or {}).get("context", [])}
    for step in f["trace"]:
        if step["kind"] == "entry" and sink and step["file"] == sink["file"] and step["line"] in sink_lines:
            continue                      # same snippet as the vulnerable line
        if step["kind"] in ("entry", "sink") and step.get("context"):
            doc.add_paragraph().add_run(
                ("Entry point" if step["kind"] == "entry" else "Vulnerable line") + f" ({step['file']}:{step['line']})"
            ).bold = True
            _code_block(doc, step["context"], highlight=step["line"])

    _h(doc, "Exploitability conditions (reduced)")
    labels = {"attacker": "The attacker must", "auth": "Access control", "state": "System state"}
    any_c = False
    for k in ("attacker", "auth", "state"):
        for cond in f["conditions"].get(k, []):
            any_c = True
            bp = doc.add_paragraph(style="List Bullet")
            bp.add_run(f"{labels[k]}: ").bold = True
            _mono(bp, cond, size=9)
    if not any_c:
        doc.add_paragraph("None: any input that reaches this point exploits it.")

    wit = [(k, v["value"]) for k, v in (f.get("witness") or {}).items() if v.get("category") == "attacker"]
    if wit:
        _h(doc, "Witness (concrete input found by the solver)")
        _kv_table(doc, wit)

    _h(doc, "Reproduction")
    rp = doc.add_paragraph()
    _mono(rp, f.get("reproducer", ""), size=9.5)

    _h(doc, "Remediation")
    doc.add_paragraph(f.get("fix", ""))

    _h(doc, "References")
    for x in c.get("chain", [])[:3]:
        doc.add_paragraph(f"CWE-{x}: https://cwe.mitre.org/data/definitions/{x}.html", style="List Bullet")

    note = doc.add_paragraph()
    note.paragraph_format.space_before = Pt(14)
    rn = note.add_run(
        "Method and limits: BEL translates the code into a common model and asks the Z3 SMT solver whether an "
        "input exists that follows the path and enters the forbidden zone defined by the rule. The result holds with "
        "respect to that model (rules, unrolled loops, library models); confirm it on the running system before "
        "reporting it as exploitable.")
    rn.font.size = Pt(8.5)
    rn.italic = True
    rn.font.color.rgb = GREY

    buf = io.BytesIO()
    doc.save(buf)
    slug = re.sub(r"[^A-Za-z0-9]+", "-", f"{c.get('id', 'finding')}-{f['file'].split('/')[-1]}-{f['line']}").strip("-")
    return buf.getvalue(), f"bel-{slug}.docx"
