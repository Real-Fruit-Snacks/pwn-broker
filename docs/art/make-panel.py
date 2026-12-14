"""Reframe both master covers for the small-screen README picture."""

from pathlib import Path
from xml.etree import ElementTree as ET

ASSETS = Path(__file__).resolve().parents[1] / "assets"
NS = "{http://www.w3.org/2000/svg}"
WIDTH, HEIGHT = 820, 328


def layer(source, name):
    group = source.find(f".//*[@id='{name}']")
    if group is None:
        raise ValueError(f"Missing {name} in the cover illustration")
    return group


def simplify(sky):
    """Thin small ripples and trees, preserving the silhouettes and their clip paths."""
    for group in sky:
        if group.get("class") in {"water0", "water1", "stars"} or group.get(
            "clip-path"
        ):
            group[:] = list(group)[::2]

    for element in list(sky):
        pose = element.get("transform", "")
        if (
            pose.startswith("translate(")
            and ") scale(" in pose
            and "scale(1 -" not in pose
        ):
            # The tight crop omits the foreground forests at both outer edges.
            x = float(pose[10:].split()[0])
            if x < 220 or x > 1190:
                sky.remove(element)

    for path in sky.iter(NS + "path"):
        data = path.get("d", "")
        if len(data) < 1200 or not data.startswith("M") or "," not in data:
            continue
        ridge, line, base = data.partition("L")
        points = ridge[1:].split()
        if line and all(p.count(",") == 1 for p in points):
            # At this size a pair of source samples spans roughly two pixels.
            path.set("d", "M" + " ".join(points[:-1:2] + points[-1:]) + "L" + base)


def build(theme):
    source = ET.parse(ASSETS / f"cover-{theme}.svg").getroot()
    svg = ET.Element(
        NS + "svg",
        {
            "width": str(WIDTH),
            "height": str(HEIGHT),
            "viewBox": f"0 0 {WIDTH} {HEIGHT}",
            "role": "img",
            "aria-label": source.attrib["aria-label"],
        },
    )
    for node in source:
        if node.tag in {NS + "title", NS + "desc", NS + "style"}:
            svg.append(node)

    ground = "#F5F7F9" if theme == "light" else "#050507"
    defs = ET.SubElement(svg, NS + "defs")
    for node in source.iter(NS + "linearGradient"):
        key = node.get("id", "")
        if key in {"cyc-h", "rule"} or key.startswith("f-"):
            defs.append(node)
    veil = ET.SubElement(defs, NS + "linearGradient", id="reading-field")
    for pos, opacity in [(".43", "1"), (".55", ".91"), (".64", ".38"), (".74", "0")]:
        ET.SubElement(
            veil,
            NS + "stop",
            {
                "offset": pos,
                "stop-color": ground,
                "stop-opacity": opacity,
            },
        )

    size = {"width": str(WIDTH), "height": str(HEIGHT)}
    ET.SubElement(svg, NS + "rect", size, fill=ground)
    sky = layer(source, "alpine-scene")
    simplify(sky)
    # The lake is 1600 by 800, with the sun centered at x = 870.
    sky.set("transform", "translate(340.3 0) scale(.41)")
    svg.append(sky)
    ET.SubElement(svg, NS + "rect", size, fill="url(#reading-field)")

    # Scale the object and its ledge together. Preserve the original aspect ratio.
    art = layer(source, "foreground")
    art.set("transform", f"translate(116 0) scale({HEIGHT / 560:.9f})")
    svg.append(art)

    title = layer(source, "lettering")
    title.set("transform", "translate(-29 -76) scale(.875)")
    signature = layer(title, "signature")
    signature.set(
        "transform", signature.attrib["transform"] + " translate(0 -12) scale(1.45)"
    )
    svg.append(title)
    ET.register_namespace("", NS[1:-1])
    ET.indent(svg)
    return ET.tostring(svg, encoding="unicode") + "\n"


if __name__ == "__main__":
    for name in ("dark", "light"):
        (ASSETS / f"panel-{name}.svg").write_text(
            build(name), encoding="utf-8", newline="\n"
        )
