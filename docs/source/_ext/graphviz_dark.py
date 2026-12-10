"""Write a -dark.svg beside each Graphviz SVG in the source tree.

The drawings come from Org dot blocks, drawn in dark teal on a transparent
background. A dark rendering swaps them for light lines and text, keeps the
yellow and coral nodes, and inverts the dark-teal nodes. stackhands_a11y
then pairs the two files and the stylesheet shows the one for the theme.
"""

import os
import xml.etree.ElementTree as ET

SVG = "http://www.w3.org/2000/svg"
LINE = "#B2DFDB"
TEXT = "#E0F2F1"
BOX = "#12332F"
TEAL = "#004d40"
DARK_TEXT = "#111113"
SHAPES = ("polygon", "path", "ellipse", "polyline")

ET.register_namespace("", SVG)
ET.register_namespace("xlink", "http://www.w3.org/1999/xlink")


def _tag(element):
    return element.tag.rsplit("}", 1)[-1]


def _set(element, **attrs):
    for key, value in attrs.items():
        element.set(key, value)


def _node(group):
    shapes = [e for e in group if _tag(e) in SHAPES]
    texts = [e for e in group if _tag(e) == "text"]
    fill = (shapes[0].get("fill", "") if shapes else "").lower()
    if fill == TEAL:
        shape_fill, text_fill = LINE, TEAL
    elif fill in ("#ff655d",):
        shape_fill, text_fill = fill, DARK_TEXT
    elif fill == "#f1db4b":
        shape_fill, text_fill = fill, TEAL
    else:
        shape_fill, text_fill = BOX, TEXT
    for shape in shapes:
        _set(shape, fill=shape_fill, stroke=LINE)
    for text in texts:
        _set(text, fill=text_fill)


def _edge(group):
    for element in group:
        kind = _tag(element)
        if kind == "text":
            _set(element, fill=TEXT)
        elif kind in SHAPES:
            fill = element.get("fill", "none")
            _set(element, stroke=LINE)
            if fill != "none":
                _set(element, fill=LINE)


def darken(source):
    """The dark rendering of Graphviz SVG text, or None when it is not one."""
    root = ET.fromstring(source)
    groups = {"node": _node, "edge": _edge}
    found = False
    for group in root.iter("{%s}g" % SVG):
        kind = group.get("class")
        if kind in groups:
            groups[kind](group)
            found = True
        elif kind == "graph":
            for element in group:
                if _tag(element) == "polygon":
                    _set(element, fill="none", stroke="none")
    if not found:
        return None
    return ET.tostring(root, encoding="unicode")


def _write_twins(app):
    for folder, _, names in os.walk(app.srcdir):
        for name in names:
            if not name.endswith(".svg") or name.endswith("-dark.svg"):
                continue
            path = os.path.join(folder, name)
            with open(path, encoding="utf-8") as handle:
                source = handle.read()
            if 'class="node"' not in source:
                continue
            dark = darken(source)
            if dark is not None:
                with open(path[:-4] + "-dark.svg", "w", encoding="utf-8") as out:
                    out.write(dark)


def setup(app):
    app.connect("builder-inited", _write_twins)
    return {"parallel_read_safe": True, "parallel_write_safe": True}
