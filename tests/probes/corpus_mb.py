# tools/corpus.py mb on a fake mountandblade-decomp tree: status, source, symbol and flags come from the
# match/manifests sidecars (its tools/common/sidecars.py); an old match/slices manifest row counts only for an
# address no sidecar lists, never over src/ (M&B's ne1 run: 6 false MATCHes from slice copies, e.g. 0x403c50).
sys.path.insert(0, os.path.join(HERE, "tools"))
import corpus as _corpus
import tempfile as _tf


def corpus_mb_tests():
    with _tf.TemporaryDirectory() as md:
        def put(rel, text):
            p = os.path.join(md, rel)
            os.makedirs(os.path.dirname(p), exist_ok=True)
            with open(p, "w") as f:
                f.write(text)
        put("src/game/a.cpp", "// @ 0x401000\nvoid f() {}\n")
        put("src/game/b.cpp", "// @ 0x403c50\nvoid g() {}\n")
        put("match/manifests/game/a.manifest.txt",
            "../src/game/a.cpp  ?f@@YAXXZ  00401000  /O2 /MT /Gy /EHsc /TP\n"
            "../src/game/a.cpp  ?h@@YAXXZ  00401100\n")
        put("match/manifests/game/a.nonmatching.txt", "00401200  57  a note\n1825 vs 1868 = 43 bytes\n00401100  3  stale\n")
        put("match/manifests/game/b.nonmatching.txt", "00403c50  579  CD3DEnumeration::EnumerateDeviceCombos: ...\n")
        put("match/manifests/game/c.partial.txt", "00405000  0  not decompiled\n")
        put("match/slices/s00403ab0/manifest.txt",
            "slices/s00403ab0/s00403ab0.cpp  ?EnumerateDeviceCombos@D3DEnum@@QAEJXZ  00403c50  /O2 /MT /Gy /EHsc /TP\n"
            "slices/s00406000/s00406000.cpp  ?k@@YAXXZ  00406000\n")
        st = _corpus.mb_status(md)
        src = lambda rel: os.path.join(md, rel)
        check("corpus mb: manifest rows (src/ path, symbol, own flags or M&B's default /O2 /MT /Gy /TP)",
              (st[0x401000], st[0x401100]),
              (("matched", src("src/game/a.cpp"), "?f@@YAXXZ", ("/O2", "/MT", "/Gy", "/EHsc", "/TP")),
               ("matched", src("src/game/a.cpp"), "?h@@YAXXZ", ("/O2", "/MT", "/Gy", "/TP"))))
        check("corpus mb: a nonmatching row is its sidecar's source, no symbol, the flags of that source's manifest rows",
              st[0x401200][:3] + (st[0x401200][3] in (("/O2", "/MT", "/Gy", "/EHsc", "/TP"), ("/O2", "/MT", "/Gy", "/TP")),),
              ("nonmatching", src("src/game/a.cpp"), None, True))
        check("corpus mb: a slice's manifest row never wins over the src/ sidecar (0x403c50 stays nonmatching in b.cpp)",
              st[0x403c50], ("nonmatching", src("src/game/b.cpp"), None, ("/O2", "/MT", "/Gy", "/TP")))
        check("corpus mb: partial rows, slice-only rows, and no number of a note's continuation line",
              (st[0x405000][0], st[0x406000][:2], 0x1825 in st),
              ("partial", ("matched", src("match/slices/s00406000/s00406000.cpp")), False))


corpus_mb_tests()
