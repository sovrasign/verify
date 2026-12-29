# The fonts of the letter set

The set `signpdf-letters-v1` is made from five files, and from no others: the tool refuses any file
whose SHA-256 is not below. They are not in this repository.

| File | Bytes | SHA-256 |
| --- | --- | --- |
| `NotoSans-Regular.ttf` | 431,364 | `f3961a9cde016d41a4879aecda1474d3a36d6bf54fa0e4643de029cc2248b0e8` |
| `NotoSansCJKsc-Regular.otf` | 16,437,364 | `2c76254f6fc379fddfce0a7e84fb5385bb135d3e399294f6eeb6680d0365b74b` |
| `NotoSansCJKtc-Regular.otf` | 16,435,884 | `dce08bd4fd91aa8aa76ed8fea4b694c2dfb8550f67871e326843212ddbeb88b4` |
| `NotoSansCJKjp-Regular.otf` | 16,467,736 | `68a3fc98800b2a27b371f2fb79991daf3633bd89309d4ffaa6946fd587f375b5` |
| `NotoSansCJKkr-Regular.otf` | 16,433,112 | `6bcb2a0703aa137e874fc2dffa85f6c21ba9a67fa329e81b8c801663af7e992a` |

- **Noto Sans 2.015**: `fonts/NotoSans/unhinted/ttf/` of
  https://github.com/notofonts/notofonts.github.io, tag `noto-monthly-release-2026.12.01`
  (commit `7a35fe3411ec512a8a0ed9f9e7ace74a24ea3444`).
- **Noto Sans CJK 2.004**: `Sans/OTF/<language>/` of https://github.com/notofonts/noto-cjk, tag
  `Sans2.004` (commit `523d033d6cb47f4a80c58a35753646f5c3608a78`).

## Make the set again

```sh
cd core
cargo run --release -p letter-set -- <folder with the fonts> <new folder>
python -I letter-set/check_set.py <new folder> <folder with the fonts>
```

The first command writes `table.rs` (the same bytes as `signpdf-core/src/letters/table.rs`),
`index.json` and `letters.txt` (the same as in [`set/`](set/)), the one file a host serves, its
`LICENSE.txt`, and `sample.bin` (the same as `signpdf-core/tests/letters/sample.bin`). The second
reads them with other code, recomputes every hash, and compares each letter as PDFium draws it from
the set with the same letter as FreeType draws it from the font.

The file (about 54 MB) is not in this repository: a host makes it, and checks it against the SHA-256
in [`set/index.json`](set/index.json), whose first 16 digits are in the file's name.

## Licence

Both fonts are under the SIL Open Font License 1.1, and so is the set, which that licence calls a
Modified Version: another format, fewer letters, rounded numbers. What each clause asks, and what
answers it:

| Clause | What it asks | What answers it |
| --- | --- | --- |
| Definition and condition 3, reserved names | A changed font may not use a name the copyright notice reserves. | No name is reserved: "Reserved Font Name" follows none of the notices inside the five files (read on 26 December 2026: copyright, trademark, licence), nor those in [`licenses/`](licenses/). The set still has its own name, `signpdf-letters-v1`, because Noto is a trademark of Google. |
| Condition 3, in a PDF | The same, for the name a document shows. | A signed document names no font. The drawings are Type 3 fonts, which have no font name; the resources are `/L0`, `/L1`, a glyph is `/u4E00`, and the proof is `/SPDF_Letter`. |
| Condition 2, notice and licence | Each copy has the copyright notices and the licence, as text files or in the files' own fields. | The tool writes both in `LICENSE.txt`. A host serves it beside the set, at an address of its own, and names it where it lists the open-source software it uses. An image or archive with the set or with the five fonts holds it too. |
| Condition 1, not sold by itself | The font may be sold only inside other software. | The set comes with a signing service or with the engine. Nobody is charged for it. |
| Condition 4, no endorsement | The authors' names may not promote the changed font. | The notice names them for the copyright only, and says that they did not make or endorse the set. |
| Condition 5, the same licence | The font and its changes stay under this licence, whole. | `LICENSE.txt` says so; `REUSE.toml` says so for the drawings in this repository. |
| Preamble and condition 5, documents | The licence does not apply to a document made with the font. | A signed PDF, and a certificate, may hold the drawings they show without a notice. A drawing taken out of a PDF to make a font is under the licence again. |

This is our own reading, not a lawyer's advice.

`table.rs` has no drawing: it lists code points, widths and hashes, and is under the engine's
licence.
