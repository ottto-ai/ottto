"""Freeze ctok 1.4.0's v4.8 model. Run offline with Python 3.13 -I and
regex 2026.5.9, passing the unpacked wheel directory as argument.
No Python dependency at build time.

Take a new vocabulary only from a public ctok release, and pin its hash here.
Never query a provider's counting endpoint to build, tune, check or extend it.
A model that no release covers uses this newest vocabulary.
"""
import hashlib
import struct
import sys
import unicodedata
from importlib import import_module, metadata
from pathlib import Path

sys.path.insert(0, str(Path(sys.argv[1]).resolve()))
import regex
from ctok.main import _document, _model

n = import_module("ctok.normalize")
assert metadata.version("ctok") == "1.4.0" and metadata.version("regex") == "2026.5.9"
assert unicodedata.unidata_version == "15.1.0"
pieces = Path(sys.argv[1], "ctok/data/pieces_v4_7.json").read_bytes()
assert (
    hashlib.sha256(pieces).hexdigest()
    == "a785fc240010c855f3d9a498fbd422ee389752dd151f1d5eef57ca8c85c19993"
)
model = _model("v4.8")
assert not (model.frame_bow or model.turn_markers or model.fold_quotes or model.allcaps_min)
assert max(map(len, model.vocab)) <= 32
assert {n.BOW_G, n.EOW_G, n.SHIFT_G} <= model.vocab
# No piece crosses a word's edge, so `Words` can count each word alone.
for piece in model.vocab:
    assert n.EOW_G not in piece[:-1] and n.SHIFT_G not in piece[1:]
    assert n.BOW_G not in piece.removeprefix(n.SHIFT_G)[1:]
dst = Path(__file__).resolve().parents[1] / "src/snapshots/session_start/start_token_meter/ctok"

# A breadth-first reverse trie. Keep ASCII directly addressable from the root.
root = {i: {} for i in range(128)}
for word in model.vocab:
    node = root
    for c in reversed(word):
        node = node.setdefault(ord(c), {})
    node[-1] = True

# Incomplete UTF-8 prefixes cannot collide with scalar keys above Unicode.
prefixes = _document("pieces_v4_7.json")["tokens"]["bytes_fallback"]
for p in prefixes:
    assert len(p) in (4, 6)
    root[0x110000 + int(p, 16)] = {-1: True}

nodes = [(0, root)]
with (dst / "v4_7.bin").open("wb") as out:
    for key, node in nodes:
        terminal = node.pop(-1, False)
        assert len(node) < 0x8000
        out.write(struct.pack("<IHH", key, len(nodes), len(node) | terminal << 15))
        nodes.extend(sorted(node.items()))


# Pin the Python and regex character properties used by normalize._runs.
def properties(c):
    cls = n.classify(c)
    if cls == n.HARD:
        kind = 4 + ["letter", "number", "punct"].index(n._hard_kind(c))
    else:
        kind = [n.WORDY, n.SPACE, n.DIGIT, n.PUNCT, "turn"].index(cls)
    flags = (
        n._stray_mark(c),
        n._hard_bow(c),
        n._is_selector(c),
        n._is_upper(c) and c not in "İẞ",
    )
    return kind | sum(int(bool(flag)) << bit for bit, flag in enumerate(flags, 3))


(dst / "classes.bin").write_bytes(bytes(properties(chr(i)) for i in range(65536)))

# New assignments are inert for the reference NFC. Store maximal ranges.
assigned = regex.compile(r"\p{Assigned}")
ranges = []
for i in range(0x110000):
    if unicodedata.category(chr(i)) == "Cn" and assigned.fullmatch(chr(i)):
        if ranges and ranges[-1][1] == i:
            ranges[-1][1] += 1
        else:
            ranges.append([i, i + 1])
(dst / "new_chars.bin").write_bytes(b"".join(struct.pack("<II", *r) for r in ranges))
