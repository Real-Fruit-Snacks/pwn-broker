"""Generate the two small-screen README panels from the RFS artwork."""
from pathlib import Path
from xml.etree import ElementTree as ET

ASSETS = Path(__file__).resolve().parents[1] / "assets"
NS = "{http://www.w3.org/2000/svg}"


def build(theme):
    source = ET.parse(ASSETS / f"cover-{theme}.svg").getroot()
    svg = ET.Element(NS + "svg", {
        "width": "820", "height": "328", "viewBox": "0 0 820 328",
        "role": "img", "aria-label": source.get("aria-label", ""),
    })
    defs = ET.SubElement(svg, NS + "defs")
    for node in source.iter(NS + "linearGradient"):
        if node.get("id") in {"cyc-h", "disc"} or node.get("id", "").startswith("f-"):
            defs.append(node)
    day = theme == "light"
    ground = "#F5F7F9" if day else "#060C16"
    ridge = "#B9DDF2" if day else "#193C5A"
    shade = "#83B8DF" if day else "#102638"
    ET.SubElement(svg, NS + "rect", width="820", height="328", fill=ground)
    ET.SubElement(svg, NS + "circle", cx="753", cy="133", r="48", fill="url(#disc)")
    for y in (131, 138, 146, 155, 165):
        ET.SubElement(svg, NS + "rect", x="693", y=str(y), width="128", height="3", fill=ground)
    for line, fill in [
        ("M304 328 524 254 602 265 705 183 741 203 805 158 820 166V328Z", ridge),
        ("M640 328 732 220 783 217 820 169V328Z", shade),
        ("M405 328 520 274 600 257 683 247 781 298 820 271V328Z", "url(#f-steel)"),
        ("M519 328 637 296 691 260 747 280 704 277 629 311Z", "url(#f-ice)"),
    ]:
        ET.SubElement(svg, NS + "path", d=line, fill=fill)
    art = source.find(".//*[@id='art-object']")
    text = source.find(".//*[@id='lettering']")
    if art is None or text is None:
        raise ValueError("The cover needs an illustration and outlined title")
    group = ET.SubElement(svg, NS + "g", transform="translate(229 -19) scale(.525 .643)")
    group.append(art)
    text.set("transform", "translate(-42 -112)")
    for path in list(text)[:2]:
        existing = path.get("transform", "")
        path.set("transform", f"translate(-27 -66) scale(1.35) {existing}".strip())
    svg.append(text)
    ET.register_namespace("", NS[1:-1])
    ET.indent(svg)
    return ET.tostring(svg, encoding="unicode") + "\n"


if __name__ == "__main__":
    for name in ("dark", "light"):
        (ASSETS / f"panel-{name}.svg").write_text(build(name), encoding="utf-8", newline="\n")
