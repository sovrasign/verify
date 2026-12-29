"""Check the file the `letter-set` tool wrote with other code than the tool's and the engine's.

    python -I check_set.py <folder the tool wrote> <folder with the fonts>

It reads the served file with its own reader, recomputes every hash up to the roots in table.rs,
then draws every letter twice: from its drawing, as a glyph of a PDF Type 3 font rendered by PDFium,
and from the Noto font it was made from, by FreeType. The two pictures must agree. Needs numpy,
Pillow and pypdfium2; writes nothing.
"""

import hashlib
import json
import re
import struct
import sys
import zlib
from pathlib import Path

import numpy as np
import pypdfium2 as pdfium
from PIL import Image, ImageDraw, ImageFont

SET = b"signpdf-letters-v1"
FONTS = ["NotoSans-Regular.ttf"] + [f"NotoSansCJK{r}-Regular.otf" for r in ("sc", "tc", "jp", "kr")]
CELL, SIZE, ACROSS = 96, 56, 40  # pixels, pixels an em, letters a row and rows a sheet
LIMIT = 0.08  # the most two pictures of one letter may differ, see `apart`
LEFT, BASE = 20, 68  # where a letter's origin is in its cell


def sha(b):
    return hashlib.sha256(b).digest()


def leaf(cp, regions, index, count, procedure):
    return sha(
        b"\0" + struct.pack(">I", len(SET)) + SET + struct.pack(">IBBB", cp, regions, index, count)
        + struct.pack(">I", len(procedure)) + procedure
    )


def root(level):
    if len(level) == 1:
        return level[0]
    k = 1
    while k * 2 < len(level):
        k *= 2
    return sha(b"\1" + root(level[:k]) + root(level[k:]))


def groups(pack, block_size, first):
    """Each group of a part of the served file: its number and its group file."""
    assert len(pack) == block_size * len(first)
    for b, start in enumerate(first):
        block, at, n = pack[b * block_size : (b + 1) * block_size], 0, 0
        while at + 6 <= len(block):
            number, size = struct.unpack(">IH", block[at : at + 6])
            if number == 0:
                break
            assert n or number == start
            yield number, zlib.decompress(block[at + 6 : at + 6 + size], -15)
            at, n = at + 6 + size, n + 1
        assert not any(block[at:]), "a block's padding is not empty"


def read(folder):
    index = json.loads((folder / "index.json").read_text("utf-8"))
    leaves, drawings = {}, {}
    file, block, used = (folder / index["file"]).read_bytes(), index["block"], 0
    assert hashlib.sha256(file).hexdigest() == index["sha256"]
    assert index["file"] == f"letters-{index['sha256'][:16]}.bin"
    for part in index["parts"].values():
        assert part["from"] == used, "the parts follow each other"
        used += len(part["first"])
        for number, g in groups(file[part["from"] * block : used * block], block, part["first"]):
            assert g[:5] == b"SPLG\x01" and struct.unpack(">I", g[5:9])[0] == number
            count, at, these = g[9], 10, []
            for i in range(count):
                low, regions, size = struct.unpack(">BBH", g[at : at + 4])
                at += 4
                cp = number * 16 + low
                if size == 0:
                    assert low == regions == 0
                    these.append(g[at : at + 32])
                    at += 32
                else:
                    these.append(leaf(cp, regions, i, count, g[at : at + size]))
                    drawings[cp, regions] = g[at : at + size]
                    at += size
            assert len(g) == at + 1 + 32 * g[at]
            assert leaves.setdefault(number, these) == these, "two parts disagree on a group"
    assert len(file) == used * block
    table = (folder / "table.rs").read_text("utf-8")
    runs, roots = table.split("pub static ROOTS")
    runs, high = runs.split("pub static HIGH")
    pinned = [bytes(map(int, r.split(","))) for r in re.findall(r"\[(\d[\d, ]+)\]", roots)]
    tops = [root(leaves[n]) for n in sorted(leaves)]
    per = -(-len(tops) // 256)
    assert [root(tops[i : i + per]) for i in range(0, len(tops), per)] == pinned
    widths = {}
    for start, n, width in re.findall(r"\(0x([0-9A-F]+), (\d+), (\d+)\)", runs):
        for cp in range(int(start, 16), int(start, 16) + int(n)):
            widths[cp] = int(width)
    high_width = int(re.search(r"HIGH_WIDTH: u16 = (\d+);", high)[1])
    for low, bits, n in re.findall(r"\(0x([0-9A-F]+), (\d+), (\d+)\)", high):
        for cp in range(int(n)):
            widths[(int(bits) << 16) + int(low, 16) + cp] = high_width
    assert set(widths) == {cp for cp, _ in drawings}
    for (cp, _), d in drawings.items():
        assert int(d.split()[0]) == widths[cp], hex(cp)
    return drawings


NUMBER = re.compile(rb"-?\d+")


def check_procedure(d):
    """A drawing is `w 0 llx lly urx ury d1`, then closed paths of integers and one fill."""
    head, _, body = d.partition(b"\n")
    w, zero, x1, y1, x2, y2, op = head.split(b" ")
    assert op == b"d1" and zero == b"0" and int(w) > 0
    if not body:
        return
    lines = body.split(b"\n")
    assert lines[-2:] == [b"f", b""]
    is_open = False
    for line in lines[:-2]:
        *numbers, op = line.split(b" ")
        assert all(NUMBER.fullmatch(n) for n in numbers)
        assert len(numbers) == {b"m": 2, b"l": 2, b"c": 6, b"h": 0}[op]
        assert is_open != (op == b"m")
        is_open = op != b"h"
        for x, y in zip(numbers[::2], numbers[1::2]):
            assert int(x1) <= int(x) <= int(x2) and int(y1) <= int(y) <= int(y2)
    assert not is_open


def spread(a):
    """Each pixel takes the darkest value of itself and its eight neighbours."""
    p = np.pad(a, 1)
    n = a.shape[0]
    return np.max([p[y : y + n, x : x + n] for y in range(3) for x in range(3)], axis=0)


def apart(a, b):
    """The share of the ink of two pictures that is more than a pixel from the other's."""
    out = np.maximum(a - spread(b), 0).sum() + np.maximum(b - spread(a), 0).sum()
    return out / max(a.sum(), b.sum())


def sheet_pdf(cells):
    side = CELL * ACROSS
    objects = [b"<</Type/Catalog/Pages 2 0 R>>", b"<</Type/Pages/Kids[3 0 R]/Count 1>>"]
    fonts, content = b"", b"BT\n"
    first_font = 5
    for f in range(0, len(cells), 200):
        part = cells[f : f + 200]
        number = first_font + f // 200 * 201
        fonts += b"/F%d %d 0 R" % (f, number)
        names = b"".join(b"/g%d" % i for i in range(len(part)))
        procs = b"".join(b"/g%d %d 0 R" % (i, number + 1 + i) for i in range(len(part)))
        widths = b" ".join(d.split()[0] for _, d in part)
        objects_f = [
            b"<</Type/Font/Subtype/Type3/FontBBox[0 0 0 0]/FontMatrix[.001 0 0 .001 0 0]/FirstChar 1"
            b"/LastChar %d/Widths[%s]/Encoding<</Type/Encoding/Differences[1%s]>>/CharProcs<<%s>>"
            b"/Resources<<>>>>" % (len(part), widths, names, procs)
        ] + [b"<</Length %d>>stream\n%s\nendstream" % (len(d), d) for _, d in part]
        objects_f += [b"null"] * (201 - len(objects_f))
        fonts_objects.extend(objects_f)
        for i in range(len(part)):
            row, col = divmod(f + i, ACROSS)
            content += b"/F%d %d Tf 1 0 0 1 %d %d Tm <%02x> Tj\n" % (
                f, SIZE, col * CELL + LEFT, side - row * CELL - BASE, i + 1)
    content += b"ET"
    objects.append(
        b"<</Type/Page/Parent 2 0 R/MediaBox[0 0 %d %d]/Contents 4 0 R/Resources<</Font<<%s>>>>>>"
        % (side, side, fonts))
    objects.append(b"<</Length %d>>stream\n%s\nendstream" % (len(content), content))
    objects += fonts_objects
    fonts_objects.clear()
    out, offsets = b"%PDF-1.7\n", []
    for i, o in enumerate(objects):
        offsets.append(len(out))
        out += b"%d 0 obj\n%s\nendobj\n" % (i + 1, o)
    start = len(out)
    out += b"xref\n0 %d\n0000000000 65535 f \n" % (len(objects) + 1)
    out += b"".join(b"%010d 00000 n \n" % o for o in offsets)
    return out + b"trailer<</Size %d/Root 1 0 R>>\nstartxref\n%d\n%%%%EOF" % (len(objects) + 1, start)


fonts_objects = []


def main():
    folder, fonts = Path(sys.argv[1]), Path(sys.argv[2])
    drawings = read(folder)
    print(f"{len(drawings)} drawings: every hash leads to its pinned root, every width agrees")
    for d in drawings.values():
        check_procedure(d)
    faces = [ImageFont.truetype(str(fonts / f), SIZE, layout_engine=ImageFont.Layout.BASIC) for f in FONTS]
    # Which font a letter comes from: Noto Sans when it has the letter, else its first region's.
    sans = code_points(fonts / FONTS[0])
    cells = sorted(drawings.items())
    worst, mixed, forms, compared, before = [], [], [], 0, None
    for s in range(0, len(cells), ACROSS * ACROSS):
        part = cells[s : s + ACROSS * ACROSS]
        pdf = pdfium.PdfDocument(sheet_pdf([(k, d) for k, d in part]))
        ours = 255 - np.asarray(pdf[0].render(scale=1, grayscale=True).to_pil().convert("L"), dtype=float)
        want = Image.new("L", (CELL * ACROSS, CELL * ACROSS), 0)
        draw = ImageDraw.Draw(want)
        for i, ((cp, regions), _) in enumerate(part):
            row, col = divmod(i, ACROSS)
            face = 0 if cp in sans else 1 + (regions & -regions).bit_length() - 1
            draw.text((col * CELL + LEFT, row * CELL + BASE), chr(cp), 255, faces[face], anchor="ls")
        want = np.asarray(want, dtype=float)
        for i, ((cp, regions), d) in enumerate(part):
            row, col = divmod(i, ACROSS)
            box = np.s_[row * CELL : (row + 1) * CELL, col * CELL : (col + 1) * CELL]
            a, b = ours[box], want[box]
            if max(a.sum(), b.sum()) == 0:
                assert chr(cp).isspace(), hex(cp)
                continue
            assert min(a.sum(), b.sum()) > 0, f"U+{cp:04X} is drawn by one of the two only"
            # FreeType moves edges to whole pixels, PDFium does not: count what is further away.
            worst.append((apart(a, b), cp, regions))
            # Of the pictures of this letter and of the one before it, its own is the nearer one, by one
            # of the two measures (FreeType's moved edges can hide a small accent from the first).
            if before is not None and before[0] != d:
                compared += 1
                other = before[1]
                if np.abs(a - b).sum() >= np.abs(a - other).sum() and apart(a, b) >= apart(a, other):
                    (forms if before[2] == cp else mixed).append(f"U+{cp:04X}")
            before = (d, b, cp)
    worst.sort(reverse=True)
    values = np.array([w[0] for w in worst])
    print(f"{len(worst)} letters drawn twice: ink more than a pixel (18/1000 em) apart: at the middle {np.median(values):.3f}, "
          f"at 99.9% {np.quantile(values, 0.999):.3f}, the largest:")
    for v, cp, regions in worst[:12]:
        print(f"  {v:.3f} U+{cp:04X} for regions {regions}")
    assert worst[0][0] < LIMIT, "a drawing does not look like its letter"
    print(f"{compared} compared with the letter before them: {len(mixed)} nearer to it {mixed}")
    print(f"and {len(forms)} nearer to the same character's form for another region: {forms}")
    assert not mixed
    print("OK")


def code_points(path):
    """The code points of a TrueType font's format 4 and 12 tables."""
    d = path.read_bytes()
    tables = {}
    for i in range(struct.unpack(">H", d[4:6])[0]):
        tag, _, at, _ = struct.unpack(">4sIII", d[12 + 16 * i : 28 + 16 * i])
        tables[tag] = at
    base, found = tables[b"cmap"], set()
    for i in range(struct.unpack(">H", d[base + 2 : base + 4])[0]):
        at = base + struct.unpack(">I", d[base + 8 + 8 * i : base + 12 + 8 * i])[0]
        form = struct.unpack(">H", d[at : at + 2])[0]
        if form == 12:
            for g in range(struct.unpack(">I", d[at + 12 : at + 16])[0]):
                a, b, _ = struct.unpack(">III", d[at + 16 + 12 * g : at + 28 + 12 * g])
                found.update(range(a, b + 1))
        elif form == 4:
            n = struct.unpack(">H", d[at + 6 : at + 8])[0]
            ends = struct.unpack(f">{n // 2}H", d[at + 14 : at + 14 + n])
            starts = struct.unpack(f">{n // 2}H", d[at + 16 + n : at + 16 + 2 * n])
            for a, b in zip(starts, ends):
                found.update(range(a, b + 1))
    return found


main()
