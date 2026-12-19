#!/usr/bin/env python3
"""Regression tests for rkarc (run from the repository root or via make test)."""

import hashlib
import os
import subprocess
import sys
import tempfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXE = ROOT / "rkarc.exe"
TESTDATA = ROOT / "testdata"

METHODS = ["0", "5", "6", "7", "8", "9", "11", "12", "14", "15"]
CIPHERS = [
    "square",
    "rijndael-128",
    "rijndael-192",
    "rijndael-256",
    "twofish-128",
    "twofish-192",
    "twofish-256",
]
ENCRYPTED_SAMPLES = [
    "enc_square.rk",
    "enc_rijndael128.rk",
    "enc_rijndael192.rk",
    "enc_rijndael256.rk",
    "enc_twofish128.rk",
    "enc_twofish192.rk",
    "enc_twofish256.rk",
    "enccur_square.rk",
    "enccur_rijndael128.rk",
    "enccur_rijndael192.rk",
    "enccur_rijndael256.rk",
    "enccur_twofish128.rk",
    "enccur_twofish192.rk",
    "enccur_twofish256.rk",
]
SAMPLE_EXPECT = [
    ("legacy_rolz.rk", "wrtest.txt"),
    ("legacy_ppmd.rk", "wrtest.txt"),
    ("legacy_ppmz.rk", "wrtest.txt"),
    ("legacy_bslsb.rk", "wrtest.txt"),
    ("legacy_bsmsb.rk", "wrtest.txt"),
    ("legacy_store.rk", "wrtest.txt"),
    ("method05.rk", "wrtest.bin"),
    ("method06.rk", "wrtest.bin"),
    ("method07.rk", "wrtest.bin"),
    ("method08.rk", "wrtest.bin"),
    ("method09.rk", "wrtest.bin"),
    ("method12.rk", "wrtest.bin"),
    ("method14.rk", "wrtest.txt"),
    ("method14_dict.rk", "dicttest.txt"),
]
MULTI_PLAIN_HASHES = {
    "a.bin": "9665620ee581b9f7060f71de27827b17cda83b4b48fadc1c18c24b59a48687cb",
    "b.bin": "d9999b50beead1a1760d839fb282ae13a8e49ba9accd6eb296c40302ba35f47a",
    "c.bin": "8636c9677997bc869b610edce1517b54da5482e6fe58595063761bad51b9f8cc",
}
MULTI_ENC_HASH = "b7c6e85f6220540e75f427c9fb0ba3935348b0fc970442b2187863dccca47e27"

passed = 0
failed = 0


def check(cond, name):
    global passed, failed
    if cond:
        passed += 1
        print("PASS", name)
    else:
        failed += 1
        print("FAIL", name)


def run(args, input_text=None, env_extra=None):
    env = os.environ.copy()
    if env_extra:
        env.update(env_extra)
    return subprocess.run(
        [str(EXE)] + [str(a) for a in args],
        cwd=str(ROOT),
        input=input_text,
        text=True,
        encoding="utf-8",
        errors="replace",
        capture_output=True,
        env=env,
    )


def find_one(directory, name):
    hits = list(Path(directory).rglob(name))
    return hits[0] if hits else None


def same_file(path, expected):
    if path is None:
        return False
    return hashlib.sha256(Path(path).read_bytes()).digest() == hashlib.sha256(
        Path(expected).read_bytes()
    ).digest()


def sha256_file(path):
    if path is None:
        return ""
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def test_multivolume_samples():
    with tempfile.TemporaryDirectory() as td:
        res = run(["extract", TESTDATA / "multi_plain.rk", td])
        ok = res.returncode == 0
        for name, expected in MULTI_PLAIN_HASHES.items():
            ok = ok and sha256_file(find_one(td, name)) == expected
        check(ok, "extract multi-volume plain sample")

    with tempfile.TemporaryDirectory() as td:
        res = run(["extract", "-p", "testpass", TESTDATA / "multi_enc.rk", td])
        check(
            res.returncode == 0
            and sha256_file(find_one(td, "secret.bin")) == MULTI_ENC_HASH,
            "extract multi-volume encrypted sample",
        )
    res = run(["list", "-p", "testpass", TESTDATA / "multi_enc.rk"])
    check(res.returncode == 0 and "secret.bin" in res.stdout,
          "list multi-volume encrypted sample")
    res = run(["list", "-p", "wrong", TESTDATA / "multi_enc.rk"])
    check(res.returncode != 0, "reject wrong password on multi-volume sample")


def test_multivolume_create():
    with tempfile.TemporaryDirectory() as td:
        arc = Path(td) / "plain.rk"
        res = run(
            ["create", "-v", "600", arc, TESTDATA / "wrtest.txt",
             TESTDATA / "wrtest.bin"]
        )
        out = Path(td) / "out_plain"
        ext = run(["extract", arc, out])
        check(
            res.returncode == 0
            and (Path(td) / "plain.k00").exists()
            and (Path(td) / "plain.k01").exists()
            and ext.returncode == 0
            and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt")
            and same_file(find_one(out, "wrtest.bin"), TESTDATA / "wrtest.bin"),
            "create/extract multi-volume plain",
        )

        long_a = "longfile_a_" + ("a" * 60) + ".bin"
        long_b = "longfile_b_" + ("b" * 60) + ".bin"
        data_a = bytes((i * 73 + 11) & 255 for i in range(350))
        data_b = bytes((i * 41 + 5) & 255 for i in range(350))
        (Path(td) / long_a).write_bytes(data_a)
        (Path(td) / long_b).write_bytes(data_b)
        enc_arc = Path(td) / "enc.rk"
        res = run(
            ["create", "-e", "aes256", "-p", "testpass",
             "--volume-size", "480", enc_arc,
             Path(td) / long_a, Path(td) / long_b]
        )
        out2 = Path(td) / "out_enc"
        ext = run(["extract", "-p", "testpass", enc_arc, out2])
        fa = find_one(out2, long_a)
        fb = find_one(out2, long_b)
        check(
            res.returncode == 0
            and (Path(td) / "enc.k00").exists()
            and (Path(td) / "enc.k01").exists()
            and ext.returncode == 0
            and fa is not None and fa.read_bytes() == data_a
            and fb is not None and fb.read_bytes() == data_b,
            "create/extract multi-volume encrypted",
        )

        suffix_arc = Path(td) / "suffix.rk"
        res = run(["create", "-v", "1k", suffix_arc, TESTDATA / "wrtest.txt"])
        check(res.returncode == 0 and suffix_arc.exists(),
              "volume size suffix parsing")


def test_samples():
    for sample, expected in SAMPLE_EXPECT:
        with tempfile.TemporaryDirectory() as td:
            res = run(["extract", TESTDATA / sample, td])
            got = find_one(td, expected)
            check(
                res.returncode == 0 and same_file(got, TESTDATA / expected),
                f"extract {sample}",
            )


def test_encrypted_samples():
    expected = "Hello encrypted WinRK archive! " * 20
    for name in ENCRYPTED_SAMPLES:
        with tempfile.TemporaryDirectory() as td:
            res = run(["extract", "-p", "testpass", TESTDATA / name, td])
            got = find_one(td, "hello.txt")
            text = got.read_text(encoding="latin-1") if got else ""
            check(res.returncode == 0 and text == expected, f"decrypt {name}")
    res = run(["list", "-p", "wrong", TESTDATA / "enc_square.rk"])
    check(res.returncode != 0 and "invalid password" in res.stderr,
          "reject wrong password")
    res = run(["list", TESTDATA / "enc_square.rk"])
    check(res.returncode != 0 and "password required" in res.stderr,
          "reject missing password")


def test_create_roundtrip():
    for method in METHODS:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "out.rk"
            res = run(
                ["create", "-m", method, arc, TESTDATA / "wrtest.txt",
                 TESTDATA / "wrtest.bin"]
            )
            if res.returncode != 0:
                check(False, f"create method {method}")
                continue
            out = Path(td) / "out"
            res2 = run(["extract", arc, out])
            check(
                res2.returncode == 0
                and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt")
                and same_file(find_one(out, "wrtest.bin"), TESTDATA / "wrtest.bin"),
                f"create/extract method {method}",
            )


def test_method14_options():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        text = t / "mixed.txt"
        text.write_bytes(
            bytes(range(0x70, 0x100)) * 2
            + b"Hello, world! Modern method14 profile; punctuation.\r\n" * 10
        )
        arc = t / "m14opts.rk"
        res = run([
            "create", "-m", "14", "--ppmd-memory", "8", "--ppmd-order", "8",
            "--text-outer", "3", "--charset", "80-ff", arc, text,
        ])
        out = t / "out"
        ext = run(["extract", arc, out])
        data = arc.read_bytes() if arc.exists() else b""
        payload = b""
        if len(data) >= 18:
            ln = int.from_bytes(data[14:18], "little")
            payload = data[18:18 + ln]
        check(
            res.returncode == 0 and ext.returncode == 0
            and same_file(find_one(out, "mixed.txt"), text)
            and len(payload) >= 13
            and int.from_bytes(payload[0:2], "little") == 3
            and payload[2] == 14
            and int.from_bytes(payload[3:5], "little") == 0x1C07
            and payload[5] == 0x0A
            and int.from_bytes(payload[6:10], "little") == 1
            and payload[10] == 0
            and payload[11:13] == b"\x80\x00",
            "method14 profile/outer/charset header",
        )

        # Defaults remain outer type 2, order 12, 20 MiB, and custom charset
        # metadata when the matching dictionary is available.
        arc_def = t / "m14def.rk"
        res_def = run(["create", "-m", "14", arc_def, text])
        out_def = t / "out_def"
        ext_def = run(["extract", arc_def, out_def])
        check(
            res_def.returncode == 0 and ext_def.returncode == 0
            and same_file(find_one(out_def, "mixed.txt"), text),
            "method14 default profile",
        )

        # Multi-volume path uses the same model/profile options.
        arc_mv = t / "m14mv.rk"
        res_mv = run([
            "create", "-m", "14", "--ppmd-memory", "8", "--ppmd-order", "6",
            "--text-outer", "4", "--charset", "80-ff", "-v", "800",
            arc_mv, text,
        ])
        out_mv = t / "out_mv"
        ext_mv = run(["extract", arc_mv, out_mv])
        check(
            res_mv.returncode == 0 and ext_mv.returncode == 0
            and same_file(find_one(out_mv, "mixed.txt"), text),
            "method14 multi-volume profile/outer/charset",
        )

        bad_order = run([
            "create", "-m", "14", "--ppmd-order", "17", t / "bad1.rk", text,
        ])
        bad_mem = run([
            "create", "-m", "14", "--ppmd-memory", "0", t / "bad2.rk", text,
        ])
        bad_method = run([
            "create", "-m", "11", "--ppmd-order", "8", t / "bad3.rk", text,
        ])
        bad_frag = run([
            "create", "-m", "14", "--text-outer", "2",
            "--text-fragment", "0x00", t / "bad4.rk", text,
        ])
        check(
            bad_order.returncode != 0 and bad_mem.returncode != 0
            and bad_method.returncode != 0 and bad_frag.returncode != 0,
            "reject invalid method14 options",
        )


def test_encrypted_roundtrip():
    for cipher in CIPHERS:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "out.rk"
            res = run(
                ["create", "-m", "11", "-e", cipher, "-p", "testpass", arc,
                 TESTDATA / "wrtest.txt"]
            )
            listed = run(["list", "-p", "testpass", arc])
            out = Path(td) / "out"
            res2 = run(["extract", "-p", "testpass", arc, out])
            check(
                res.returncode == 0
                and listed.returncode == 0
                and res2.returncode == 0
                and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt"),
                f"encrypted roundtrip {cipher}",
            )
    for method in METHODS:
        with tempfile.TemporaryDirectory() as td:
            arc = Path(td) / "out.rk"
            res = run(
                ["create", "-m", method, "-e", "aes128", "-p", "testpass", arc,
                 TESTDATA / "wrtest.txt"]
            )
            out = Path(td) / "out"
            res2 = run(["extract", "-p", "testpass", arc, out])
            check(
                res.returncode == 0
                and res2.returncode == 0
                and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt"),
                f"encrypted method {method}",
            )


def test_sfx():
    with tempfile.TemporaryDirectory() as td:
        stub = Path(td) / "stub.bin"
        stub.write_bytes(b"MZ" + b"test stub" * 16)
        for encrypted in (False, True):
            arc = Path(td) / ("enc.exe" if encrypted else "plain.exe")
            extra = ["-e", "square", "-p", "testpass"] if encrypted else []
            res = run(
                ["create-sfx", "-m", "11"] + extra
                + [arc, stub, TESTDATA / "wrtest.txt"]
            )
            out = Path(td) / ("out_enc" if encrypted else "out_plain")
            ext = ["-p", "testpass"] if encrypted else []
            res2 = run(["extract"] + ext + [arc, out])
            check(
                res.returncode == 0
                and res2.returncode == 0
                and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt"),
                "encrypted SFX" if encrypted else "unencrypted SFX",
            )


def test_multivolume_sfx():
    with tempfile.TemporaryDirectory() as td:
        stub = Path(td) / "stub.bin"
        stub.write_bytes(b"MZ" + b"sfx stub" * 8)
        data_a = bytes((i * 53 + 9) & 255 for i in range(450))
        data_b = bytes((i * 29 + 3) & 255 for i in range(450))
        fa = Path(td) / "alpha.bin"
        fb = Path(td) / "beta.bin"
        fa.write_bytes(data_a)
        fb.write_bytes(data_b)
        arc = Path(td) / "multi.exe"
        res = run(["create-sfx", "-v", "600", arc, stub, fa, fb])
        out1 = Path(td) / "out_exe"
        ext1 = run(["extract", arc, out1])
        rk = Path(td) / "multi.rk"
        out2 = Path(td) / "out_rk"
        ext2 = run(["extract", rk, out2])
        alt = Path(td) / "multi.bin"
        alt.write_bytes(arc.read_bytes())
        out_alt = Path(td) / "out_alt"
        ext_alt = run(["extract", alt, out_alt])
        ga = find_one(out1, "alpha.bin")
        gb = find_one(out1, "beta.bin")
        ga_alt = find_one(out_alt, "alpha.bin")
        check(
            res.returncode == 0
            and (Path(td) / "multi.k01").exists()
            and rk.exists()
            and ext1.returncode == 0 and ext2.returncode == 0
            and ext_alt.returncode == 0
            and ga_alt is not None and ga_alt.read_bytes() == data_a
            and ga is not None and ga.read_bytes() == data_a
            and gb is not None and gb.read_bytes() == data_b,
            "multi-volume SFX roundtrip",
        )

        data_c = bytes((i * 97 + 13) & 255 for i in range(900))
        fc = Path(td) / "gamma.bin"
        fc.write_bytes(data_c)
        earc = Path(td) / "enc.exe"
        res = run(
            ["create-sfx", "-v", "500", "-e", "aes256", "-p", "testpass",
             earc, stub, fc]
        )
        out3 = Path(td) / "out_enc"
        ext3 = run(["extract", "-p", "testpass", earc, out3])
        g3 = find_one(out3, "gamma.bin")
        check(
            res.returncode == 0
            and (Path(td) / "enc.k01").exists()
            and (Path(td) / "enc.rk").exists()
            and ext3.returncode == 0
            and g3 is not None and g3.read_bytes() == data_c,
            "multi-volume encrypted SFX roundtrip",
        )


def test_legacy_create():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        empty = t / "empty.bin"
        empty.write_bytes(b"")
        text = t / "alpha.txt"
        text.write_text("legacy WinRK text\n" * 80)
        binary = t / "beta.bin"
        binary.write_bytes(bytes((i * 29 + 7) & 255 for i in range(4000)))

        arc = t / "legacy.rk"
        res = run(["create", "--legacy", arc, text, binary, empty])
        data = arc.read_bytes()
        cd = data.rfind(b"\xcd", 0, len(data) - 46)
        header = data[cd + 5:cd + 5 + 68] if cd >= 0 else b""
        pos = 13
        markers = []
        while cd >= 0 and pos < cd:
            markers.append(data[pos])
            pos += 9 + int.from_bytes(data[pos + 1:pos + 5], "little")
        out = t / "out_legacy"
        ext = run(["extract", arc, out])
        check(
            res.returncode == 0
            and header[4:8] == b"\x01\x01\x00\x01"
            and markers == [0xA0, 0xA0, 0xA0, 0xA2, 0xA4, 0xA6]
            and ext.returncode == 0
            and same_file(find_one(out, "alpha.txt"), text)
            and same_file(find_one(out, "beta.bin"), binary)
            and find_one(out, "empty.bin") is not None
            and find_one(out, "empty.bin").stat().st_size == 0,
            "create/extract legacy stored archive",
        )

        bad_method = run(["create", "--legacy", "-m", "11", t / "bad.rk", text])
        check(bad_method.returncode != 0, "reject legacy create with modern method")

        # Legacy compressed payload methods: ROLZ, PPMD/PPMZ and
        # BitStream LSB/MSB.
        for method, codec_flags in (("rolz", 4), ("ppmd", 8), ("ppmz", 8),
                                    ("legacy-ppmd", 8), ("legacy-ppmz", 8),
                                    ("1", 8),
                                    ("bitstream-lsb", 0x40),
                                    ("bitstream-msb", 0x40)):
            marc = t / f"legacy_{method}.rk"
            res = run(["create", "--legacy", "-m", method, marc,
                       text, binary, empty])
            mdata = marc.read_bytes()
            mcd = mdata.rfind(b"\xcd", 0, len(mdata) - 46)
            mhdr = mdata[mcd + 5:mcd + 5 + 68] if mcd >= 0 else b""
            mout = t / f"out_{method}"
            ext = run(["extract", marc, mout])
            check(
                res.returncode == 0 and ext.returncode == 0
                and mhdr[4:8] == b"\x01\x01\x00\x01"
                and int.from_bytes(mhdr[56:60], "little") == codec_flags
                and same_file(find_one(mout, "alpha.txt"), text)
                and same_file(find_one(mout, "beta.bin"), binary)
                and find_one(mout, "empty.bin") is not None,
                f"legacy compressed method {method}",
            )

        # Repetitive data should use ROLZ match tokens, not only literals.
        pat = t / "rolz_pattern.bin"
        pat.write_bytes(b"abcd" * 4096)
        parc = t / "legacy_rolz_pattern.rk"
        res = run(["create", "--legacy", "-m", "rolz", parc, pat])
        pout = t / "out_rolz_pattern"
        ext = run(["extract", parc, pout])
        check(
            res.returncode == 0 and ext.returncode == 0
            and same_file(find_one(pout, "rolz_pattern.bin"), pat)
            and parc.stat().st_size < 512,
            "legacy ROLZ match tokens",
        )

        # Known-answer check against the original WinRK 1.14 generic PPMD
        # stream (the 5-byte prefix of rand.bin).  This also guards the
        # distinct model flags used for generic streams vs text wrappers.
        prefix = t / "ppmd_prefix.bin"
        prefix.write_bytes(bytes.fromhex("1a892cd088"))
        karc = t / "legacy_ppmd_known.rk"
        res = run(["create", "--legacy", "-m", "ppmd", karc, prefix])
        kdata = karc.read_bytes()
        check(
            res.returncode == 0
            and bytes.fromhex("0100010000000206001000") in kdata
            and bytes.fromhex("0d7e1ca480c6ea7200") in kdata,
            "legacy PPMD stream matches WinRK 1.14",
        )

        # Legacy compressed method with encryption and multi-volume split.
        emarc = t / "legacy_rolz_enc_multi.rk"
        res = run(
            ["create", "--legacy", "-m", "rolz", "-v", "600",
             "-e", "square", "-p", "testpass", emarc, text, binary]
        )
        emout = t / "out_legacy_rolz_enc_multi"
        ext = run(["extract", "-p", "testpass", emarc, emout])
        check(
            res.returncode == 0
            and (t / "legacy_rolz_enc_multi.k00").exists()
            and ext.returncode == 0
            and same_file(find_one(emout, "alpha.txt"), text)
            and same_file(find_one(emout, "beta.bin"), binary),
            "legacy encrypted multi-volume ROLZ",
        )

        for method in ("ppmd", "ppmz"):
            emarc = t / f"legacy_{method}_enc_multi.rk"
            res = run(
                ["create", "--legacy", "-m", method, "-v", "600",
                 "-e", "square", "-p", "testpass", emarc, text, binary]
            )
            emout = t / f"out_legacy_{method}_enc_multi"
            ext = run(["extract", "-p", "testpass", emarc, emout])
            check(
                res.returncode == 0
                and (t / f"legacy_{method}_enc_multi.k00").exists()
                and ext.returncode == 0
                and same_file(find_one(emout, "alpha.txt"), text)
                and same_file(find_one(emout, "beta.bin"), binary),
                f"legacy encrypted multi-volume {method}",
            )

        # Legacy unsalted encryption with every cipher.
        for cipher in CIPHERS:
            earc = t / f"legacy_{cipher}.rk"
            res = run(
                ["create", "--legacy", "-m", "store", "-e", cipher,
                 "-p", "testpass", earc, text]
            )
            eout = t / f"out_{cipher}"
            ext = run(["extract", "-p", "testpass", earc, eout])
            check(
                res.returncode == 0
                and ext.returncode == 0
                and same_file(find_one(eout, "alpha.txt"), text),
                f"legacy encrypted roundtrip {cipher}",
            )
        wrong = run(["list", "-p", "wrong", t / "legacy_rijndael-256.rk"])
        check(wrong.returncode != 0, "reject wrong password on legacy archive")

        pwfile = t / "legacy_utf8_pw.txt"
        pwfile.write_bytes("caf\u00e9\u5bc6\u7801".encode("utf-8"))
        uarc = t / "legacy_utf8.rk"
        res = run(
            ["create", "--legacy", "-e", "square",
             "--password-file-utf8", pwfile, uarc, text]
        )
        uout = t / "out_legacy_utf8"
        ext = run(
            ["extract", "--password-file-utf8", pwfile, uarc, uout]
        )
        check(
            res.returncode == 0 and ext.returncode == 0
            and same_file(find_one(uout, "alpha.txt"), text),
            "legacy Unicode password KDF",
        )

        stub = t / "stub.sfx"
        stub.write_bytes(b"MZ" + b"legacy sfx stub" * 16)
        sfx = t / "legacy_setup.exe"
        res = run(["create-sfx", "--legacy", sfx, stub, text, binary])
        sout = t / "out_sfx"
        ext = run(["extract", sfx, sout])
        check(
            res.returncode == 0
            and ext.returncode == 0
            and same_file(find_one(sout, "alpha.txt"), text)
            and same_file(find_one(sout, "beta.bin"), binary),
            "create/extract legacy SFX",
        )

        for method in ("ppmd", "ppmz"):
            pfx = t / f"legacy_{method}_setup.exe"
            res = run(
                ["create-sfx", "--legacy", "-m", method, pfx, stub,
                 text, binary, empty]
            )
            pout = t / f"out_{method}_sfx"
            ext = run(["extract", pfx, pout])
            check(
                res.returncode == 0 and ext.returncode == 0
                and same_file(find_one(pout, "alpha.txt"), text)
                and same_file(find_one(pout, "beta.bin"), binary)
                and find_one(pout, "empty.bin") is not None,
                f"create/extract legacy {method} SFX",
            )

        # Legacy multi-volume plain, encrypted and multi-volume SFX.
        multi = t / "legacy_multi.rk"
        res = run(["create", "--legacy", "-v", "600", multi, text, binary])
        mout = t / "out_multi"
        ext = run(["extract", multi, mout])
        check(
            res.returncode == 0
            and (t / "legacy_multi.k00").exists()
            and (t / "legacy_multi.k01").exists()
            and ext.returncode == 0
            and same_file(find_one(mout, "alpha.txt"), text)
            and same_file(find_one(mout, "beta.bin"), binary),
            "create/extract legacy multi-volume",
        )

        multi_enc = t / "legacy_multi_enc.rk"
        res = run(
            ["create", "--legacy", "-v", "600", "-e", "twofish-256",
             "-p", "testpass", multi_enc, text, binary]
        )
        meout = t / "out_multi_enc"
        ext = run(["extract", "-p", "testpass", multi_enc, meout])
        check(
            res.returncode == 0
            and (t / "legacy_multi_enc.k00").exists()
            and ext.returncode == 0
            and same_file(find_one(meout, "alpha.txt"), text)
            and same_file(find_one(meout, "beta.bin"), binary),
            "create/extract legacy multi-volume encrypted",
        )

        msfx = t / "legacy_multi.exe"
        res = run(["create-sfx", "--legacy", "-v", "600", msfx, stub,
                   text, binary])
        msout = t / "out_multi_sfx"
        ext = run(["extract", msfx, msout])
        check(
            res.returncode == 0
            and (t / "legacy_multi.k01").exists()
            and (t / "legacy_multi.rk").exists()
            and ext.returncode == 0
            and same_file(find_one(msout, "alpha.txt"), text)
            and same_file(find_one(msout, "beta.bin"), binary),
            "create/extract legacy multi-volume SFX",
        )

        empty_arc = t / "legacy_empty.rk"
        res = run(["create", "--legacy", empty_arc])
        lst = run(["list", empty_arc])
        ext = run(["extract", empty_arc, t / "out_empty"])
        check(
            res.returncode == 0 and lst.returncode == 0
            and lst.stdout.strip() == "" and ext.returncode == 0,
            "legacy empty archive",
        )


def test_legacy_text_wrapper():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        text = t / "mixed.txt"
        text.write_bytes(
            bytes(range(0x70, 0x100)) * 3
            + b"Hello, world! Legacy text wrapper; punctuation.\r\n" * 20
        )
        cases = [
            ("2", "rolz", ["80-ff"], [0x00, 0x80]),
            ("3", "ppmd", ["70-7f,80-ff"], None),
            ("4", "ppmz", ["80-ff"], None),
            ("2", "bitstream-lsb", [], None),
            ("3", "bitstream-msb", ["80-ff"], None),
            ("2", "ppmz", ["80-ff"], None),
            ("3", "ppmz", ["80-ff"], None),
            ("4", "rolz", ["70-7f", "80-ff"], [0x80]),
        ]
        inner = {"rolz": 0, "ppmd": 1, "ppmz": 1,
                 "bitstream-lsb": 3, "bitstream-msb": 4}
        for idx, (outer, method, ranges, descs) in enumerate(cases):
            arc = t / f"textwrap_{idx}.rk"
            opts = ["create", "--legacy", "-m", method,
                    "--legacy-text", outer]
            for r in ranges:
                opts += ["--legacy-charset", r]
            for dsc in (descs if descs is not None else [0x00]):
                opts += ["--legacy-text-fragment", hex(dsc)]
            opts.append(arc)
            opts.append(text)
            res = run(opts)
            out = t / f"out_textwrap_{idx}"
            ext = run(["extract", arc, out])
            data = arc.read_bytes()
            ln = int.from_bytes(data[14:18], "little")
            payload = data[18:18 + ln]
            m = inner[method]
            prefix = 7 if m == 0 else (11 if m == 1 else 4)
            flags = payload[prefix]
            frag_count = int.from_bytes(payload[prefix + 1:prefix + 5], "little")
            got_descs = list(payload[prefix + 5:prefix + 5 + frag_count])
            want_descs = descs if descs is not None else [0x00]
            meta = b""
            for r in ranges:
                for part in r.split(","):
                    a, b = [int(x, 16) for x in part.split("-")]
                    meta += bytes([a, 0 if b == 0xFF else b + 1])
                    if b == 0xFF:
                        break
            if ranges and not ranges[-1].endswith("-ff"):
                meta += b"\x00"
            want_flags = 0x02 | (0x08 if ranges else 0)
            meta_at = prefix + 5 + frag_count
            got_meta = payload[meta_at:meta_at + len(meta)] if meta else b""
            check(
                res.returncode == 0 and ext.returncode == 0
                and same_file(find_one(out, "mixed.txt"), text)
                and payload[0] == int(outer) and payload[1] == 0
                and payload[2] == m and flags == want_flags
                and got_descs == want_descs and got_meta == meta,
                f"legacy text wrapper outer {outer} {method}",
            )
            if method == "ppmz":
                # Known-answer checks for the PPMZ text-mode model updates
                # (PPMD-style aux context chain and speed-up bookkeeping).
                ppmz_stream_hashes = {
                    "2": "10946b2081a5ea3747fbbfabfb5391f8cd963d145239cb3ac0e0c9f01d2f08fe",
                    "3": "978a5bb297fa9c47f7f97c812d99d2056aba43f30edaae28ce81157776b7538b",
                    "4": "dec1d4ac3d84480a69ff33b593730fd8221c266d869f56a40996d60bd5b523b8",
                }
                main = payload[meta_at + len(meta):]
                check(
                    hashlib.sha256(main).hexdigest() == ppmz_stream_hashes[outer],
                    f"legacy text wrapper outer {outer} ppmz known stream",
                )

        # Option validation.
        bad = run(["create", "--legacy", "-m", "rolz",
                   "--legacy-text", "5", t / "bad.rk", text])
        check(bad.returncode != 0, "reject invalid legacy text outer type")
        bad = run(["create", "--legacy", "-m", "rolz",
                   "--legacy-charset", "ff-80", t / "bad.rk", text])
        check(bad.returncode != 0, "reject invalid legacy charset range")
        bad = run(["create", "--legacy", "-m", "rolz",
                   "--legacy-charset", "80-ff,70-7f", t / "bad.rk", text])
        check(bad.returncode != 0, "reject charset range after 0xff end")
        bad = run(["create", "--legacy", "-m", "store",
                   "--legacy-text", "2", t / "bad.rk", text])
        check(bad.returncode != 0, "reject legacy text wrapper on store")
        bad = run(["create", "-m", "rolz", "--legacy-text", "2",
                   t / "bad.rk", text])
        check(bad.returncode != 0, "reject legacy text option without --legacy")

        earc = t / "textwrap_enc.rk"
        res = run(["create", "--legacy", "-m", "ppmd", "--legacy-text", "3",
                   "--legacy-charset", "80-ff", "-e", "square",
                   "-p", "testpass", earc, text])
        eout = t / "out_textwrap_enc"
        ext = run(["extract", "-p", "testpass", earc, eout])
        check(
            res.returncode == 0 and ext.returncode == 0
            and same_file(find_one(eout, "mixed.txt"), text),
            "legacy encrypted text wrapper",
        )


def test_text_side_channel():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        text = t / "lines.txt"
        text.write_bytes(
            b"Short line\r\nSecond line\n\n"
            + b"Long line: " + b"x" * 180 + b"\n"
            + b"End without newline"
        )
        raw = t / "all.bin"
        raw.write_bytes(bytes(range(256)) * 2)

        def block_payload(arc):
            data = arc.read_bytes()
            if len(data) < 18:
                return b""
            ln = int.from_bytes(data[14:18], "little")
            return data[18:18 + ln]

        marc = t / "m_side.rk"
        empty = t / "empty.txt"
        empty.write_bytes(b"")
        res = run(["create", "-m", "14", "--side-channel", marc,
                   text, raw, empty])
        mout = t / "mout"
        ext = run(["extract", marc, mout])
        tst = run(["test", marc])
        mp = block_payload(marc)
        mfrag = int.from_bytes(mp[6:10], "little") if len(mp) >= 10 else 0
        check(
            res.returncode == 0 and ext.returncode == 0 and tst.returncode == 0
            and len(mp) >= 10 and (mp[5] & 1) == 1 and mfrag >= 1
            and mp[10] == 0x80
            and same_file(find_one(mout, "lines.txt"), text)
            and same_file(find_one(mout, "all.bin"), raw)
            and find_one(mout, "empty.txt") is not None
            and find_one(mout, "empty.txt").read_bytes() == b"",
            "modern method14 side-channel roundtrip",
        )

        # More than 4096 generated side-channel fragments.
        many = t / "many.txt"
        many.write_bytes(
            b"0123456789abcdefghijklmnopqrstuvwxyz"
            b"ABCDEFGHIJKLMNOPQRSTUVWXYZ" * 4000
        )
        many_arc = t / "m_many.rk"
        res = run(["create", "-m", "14", "--side-channel", many_arc, many])
        many_out = t / "m_many_out"
        ext = run(["extract", many_arc, many_out])
        check(
            res.returncode == 0 and ext.returncode == 0
            and same_file(find_one(many_out, "many.txt"), many),
            "modern side-channel over 4096 fragments",
        )

        # Modern side-channel with outer type, custom charset, model profile
        # and multi-volume splitting.
        mar2 = t / "m_side_opts.rk"
        res2 = run([
            "create", "-m", "14", "--side-channel", "--ppmd-memory", "8",
            "--ppmd-order", "8", "--text-outer", "3", "--charset", "80-ff",
            "-v", "700", mar2, text,
        ])
        mout2 = t / "mout2"
        ext2 = run(["extract", mar2, mout2])
        check(
            res2.returncode == 0 and ext2.returncode == 0
            and same_file(find_one(mout2, "lines.txt"), text),
            "modern method14 side-channel options/multi-volume",
        )

        inner = {"rolz": 0, "ppmd": 1, "ppmz": 1,
                 "bitstream-lsb": 3, "bitstream-msb": 4}
        cases = [
            ("rolz", "2", [], False),
            ("ppmd", "3", ["80-ff"], False),
            ("ppmz", "4", [], True),
            ("bitstream-lsb", "2", ["80-ff"], False),
            ("bitstream-msb", "3", [], True),
            ("rolz", "4", ["c0-d6"], False),
        ]
        for idx, (method, outer, ranges, enc) in enumerate(cases):
            arc = t / f"l_side_{idx}.rk"
            opts = ["create", "--legacy", "-m", method, "--legacy-text", outer,
                    "--side-channel"]
            for r in ranges:
                opts += ["--legacy-charset", r]
            if enc:
                opts += ["-e", "square", "-p", "testpass"]
            opts += [arc, text]
            res = run(opts)
            out = t / f"lout_{idx}"
            ext_opts = ["extract"]
            if enc:
                ext_opts += ["-p", "testpass"]
            ext_opts += [arc, out]
            ext = run(ext_opts)
            tst_opts = ["test"] + (["-p", "testpass"] if enc else []) + [arc]
            tst = run(tst_opts)
            lp = block_payload(arc)
            prefix = 7 if inner[method] == 0 else (
                11 if inner[method] == 1 else 4)
            if enc:
                fields_ok = True
            else:
                lflags = lp[prefix] if len(lp) > prefix else 0
                lfrag = (int.from_bytes(lp[prefix + 1:prefix + 5], "little")
                         if len(lp) >= prefix + 5 else 0)
                descs_ok = (len(lp) >= prefix + 5 + lfrag
                            and all(b == 0x80 for b in
                                    lp[prefix + 5:prefix + 5 + lfrag]))
                fields_ok = (lflags & 1) == 1 and lfrag >= 1 and descs_ok
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and fields_ok
                and same_file(find_one(out, "lines.txt"), text),
                f"legacy side-channel {method} outer {outer}",
            )

        mvsrc = t / "side_mv.bin"
        mvsrc.write_bytes(b"multi-volume side-channel line\r\n" * 60
                          + bytes(range(256)) * 3)
        mvarc = t / "l_side_mv.rk"
        res = run([
            "create", "--legacy", "-m", "rolz", "--legacy-text", "2",
            "--side-channel", "-v", "500", mvarc, mvsrc,
        ])
        mvout = t / "l_side_mv_out"
        ext = run(["extract", mvarc, mvout])
        tst = run(["test", mvarc])
        check(
            res.returncode == 0 and ext.returncode == 0
            and tst.returncode == 0 and (t / "l_side_mv.k00").exists()
            and same_file(find_one(mvout, "side_mv.bin"), mvsrc),
            "legacy side-channel multi-volume",
        )

        bad = run(["create", "--legacy", "-m", "store", "--legacy-text", "2",
                   "--side-channel", t / "bad1.rk", text])
        bad2 = run(["create", "--legacy", "-m", "rolz", "--side-channel",
                    t / "bad2.rk", text])
        bad3 = run(["create", "--legacy", "-m", "rolz", "--legacy-text", "2",
                    "--side-channel", "--legacy-text-fragment", "0x80",
                    t / "bad3.rk", text])
        bad4 = run(["create", "-m", "11", "--side-channel",
                    t / "bad4.rk", text])
        check(
            bad.returncode != 0 and bad2.returncode != 0
            and bad3.returncode != 0 and bad4.returncode != 0,
            "reject invalid side-channel combinations",
        )


def test_adaptive_side_channel():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        long_file = t / "long.txt"
        long_file.write_bytes(
            b"a" * 67 + b"\n"
            + (b"word " * 20).strip() + b"\n"
            + b"x" * 255 + b"\n"
            + b"y" * 256 + b"\n"
            + (b"abcde " * 100).strip() + b"\n"
            + b"z" * 300
        )
        indent_file = t / "indent.txt"
        indent_file.write_bytes(
            b"First line long enough\n"
            b"    second line\n"
            b"        deeper indented line\n"
            b"   trailing indented partial"
        )

        def parse_wrapper(arc, legacy, inner):
            data = arc.read_bytes()
            ln = int.from_bytes(data[14:18], "little")
            p = data[18:18 + ln]
            pos = (7 if inner == 0 else (11 if inner == 1 else 4)) \
                if legacy else 5
            flags = p[pos]
            pos += 1
            frag_count = int.from_bytes(p[pos:pos + 4], "little")
            pos += 4
            pos += frag_count
            if flags & 8:
                while True:
                    a = p[pos]
                    pos += 1
                    if a == 0:
                        break
                    b = p[pos]
                    pos += 1
                    if b == 0:
                        break
            frags = []
            for _ in range(frag_count):
                vals = list(int.from_bytes(p[pos + 4 * j:pos + 4 * j + 4],
                                           "little") for j in range(4))
                pos += 16
                side = p[pos:pos + vals[0]]
                pos += vals[0]
                frags.append((vals, side))
            sc0 = int.from_bytes(p[pos:pos + 4], "little")
            sc1 = int.from_bytes(p[pos + 4:pos + 8], "little")
            return flags, frags, sc0, sc1

        cases = [
            ("14", None, False),
            ("rolz", 0, True),
            ("ppmd", 1, True),
            ("ppmz", 1, True),
            ("bitstream-lsb", 3, True),
            ("bitstream-msb", 4, True),
        ]
        for method, inner, legacy in cases:
            label = "modern" if not legacy else f"legacy {method}"
            long_arc = t / (label.replace(" ", "_") + "_long.rk")
            opts = ["create", "-m", method, "--side-channel"]
            if legacy:
                opts = ["create", "--legacy", "-m", method,
                        "--legacy-text", "2", "--side-channel"]
            res = run(opts + [long_arc, long_file])
            out = t / (label.replace(" ", "_") + "_long_out")
            ext = run(["extract", long_arc, out])
            flags, frags, sc0, sc1 = parse_wrapper(
                long_arc, legacy, inner if inner is not None else 14)
            check(
                res.returncode == 0 and ext.returncode == 0
                and same_file(find_one(out, "long.txt"), long_file)
                and (flags & 1) == 1 and sc0 > 0
                and any(v[0] > 4 for v, side in frags),
                f"adaptive long-line arithmetic {label}",
            )

            ind_arc = t / (label.replace(" ", "_") + "_indent.rk")
            res = run(opts + [ind_arc, indent_file])
            out = t / (label.replace(" ", "_") + "_indent_out")
            ext = run(["extract", ind_arc, out])
            flags, frags, sc0, sc1 = parse_wrapper(
                ind_arc, legacy, inner if inner is not None else 14)
            check(
                res.returncode == 0 and ext.returncode == 0
                and same_file(find_one(out, "indent.txt"), indent_file)
                and sc1 > 0 and any(v[2] > 0 for v, side in frags),
                f"adaptive side stream B indentation {label}",
            )


def test_overlapping_custom_charset():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        text = t / "overlap.txt"
        text.write_bytes(
            b"Short line with text and punctuation.\r\n"
            b"Legacy test; quick brown fox!\nABC xyz\n"
        )
        cases = [
            ("2", "rolz", ["70-7f"], False),
            ("3", "ppmd", ["70-7f,80-ff"], False),
            ("3", "ppmz", ["70-7f,80-ff"], True),
            ("4", "rolz", ["70-7f"], True),
            ("2", "bitstream-lsb", ["70-7f"], True),
        ]
        for idx, (outer, method, ranges, side) in enumerate(cases):
            arc = t / f"ov_{idx}.rk"
            opts = ["create", "--legacy", "-m", method,
                    "--legacy-text", outer]
            for r in ranges:
                opts += ["--legacy-charset", r]
            if side:
                opts += ["--side-channel"]
            opts += [arc, text]
            res = run(opts)
            out = t / f"ovout_{idx}"
            ext = run(["extract", arc, out])
            tst = run(["test", arc])
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0
                and same_file(find_one(out, "overlap.txt"), text),
                f"overlapping custom charset legacy outer {outer} {method}",
            )

        for side in (False, True):
            arc = t / f"ov_modern_{side}.rk"
            opts = ["create", "-m", "14", "--text-outer", "3",
                    "--charset", "70-7f,80-ff"]
            if side:
                opts.append("--side-channel")
            opts += [arc, text]
            res = run(opts)
            out = t / f"ov_modern_out_{side}"
            ext = run(["extract", arc, out])
            check(
                res.returncode == 0 and ext.returncode == 0
                and same_file(find_one(out, "overlap.txt"), text),
                f"overlapping custom charset modern side={side}",
            )


def test_archive_modification():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        a = t / "a.txt"
        a.write_bytes(b"Alpha content\n" * 40)
        b = t / "b.bin"
        b.write_bytes(bytes(range(256)) * 3)
        c = t / "c.txt"
        c.write_bytes(b"Charlie file")
        d = t / "d.txt"
        d.write_bytes(b"Delta replacement")

        def extract_files(arc, out, extra=()):
            if out.exists():
                import shutil
                shutil.rmtree(out)
            res = run(["extract"] + list(extra) + [arc, out])
            got = {}
            if res.returncode == 0:
                for p in out.rglob("*"):
                    if p.is_file():
                        got[str(p.relative_to(out)).replace("\\", "/")] = p.read_bytes()
            return res, got

        arc = t / "mod.rk"
        res = run(["create", "-m", "11", arc, a, b])
        res = run(["append", arc, c])
        ext, got = extract_files(arc, t / "out_append")
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {"a.txt": a.read_bytes(), "b.bin": b.read_bytes(),
                        "c.txt": c.read_bytes()},
            "archive append",
        )

        d.write_bytes(b"Delta replacement v2")
        res = run(["update", arc, d])
        ext, got = extract_files(arc, t / "out_update")
        check(
            res.returncode == 0 and ext.returncode == 0
            and got.get("d.txt") == d.read_bytes(),
            "archive update",
        )

        res = run(["rename", arc, "a.txt", "nested\\renamed.txt"])
        ext, got = extract_files(arc, t / "out_rename")
        check(
            res.returncode == 0 and ext.returncode == 0
            and "a.txt" not in got
            and got.get("nested/renamed.txt") == a.read_bytes(),
            "archive rename",
        )

        res = run(["delete", arc, "b.bin"])
        ext, got = extract_files(arc, t / "out_delete")
        check(
            res.returncode == 0 and ext.returncode == 0
            and sorted(got) == ["c.txt", "d.txt", "nested/renamed.txt"],
            "archive delete",
        )

        res = run(["repack", arc])
        ext, got = extract_files(arc, t / "out_repack")
        check(
            res.returncode == 0 and ext.returncode == 0
            and sorted(got) == ["c.txt", "d.txt", "nested/renamed.txt"],
            "archive repack",
        )

        # Errors leave the archive usable.
        bad_append = run(["append", arc, c])
        bad_delete = run(["delete", arc, "missing.txt"])
        bad_rename = run(["rename", arc, "missing.txt", "x.txt"])
        bad_path = run(["delete", arc, "..\\outside"])
        ext, got = extract_files(arc, t / "out_errors")
        check(
            bad_append.returncode != 0 and bad_delete.returncode != 0
            and bad_rename.returncode != 0 and bad_path.returncode != 0
            and ext.returncode == 0
            and sorted(got) == ["c.txt", "d.txt", "nested/renamed.txt"],
            "archive modification errors",
        )

        # Format conversion modern -> legacy -> modern.
        leg = t / "legacy.rk"
        res = run(["convert", "--format", "legacy", "-m", "rolz", arc, leg])
        ext, got = extract_files(leg, t / "out_legacy")
        ldata = leg.read_bytes() if leg.exists() else b""
        lrev = 0
        if len(ldata) > 100:
            hl = int.from_bytes(ldata[-50:-46], "little")
            lrev = int.from_bytes(ldata[len(ldata) - 55 - hl + 9:
                                         len(ldata) - 55 - hl + 11], "little")
        check(
            res.returncode == 0 and ext.returncode == 0 and lrev == 0x0101
            and sorted(got) == ["c.txt", "d.txt", "nested/renamed.txt"],
            "archive convert to legacy",
        )

        mod2 = t / "modern2.rk"
        res = run(["convert", "--format", "modern", "-m", "11", leg, mod2])
        ext, got = extract_files(mod2, t / "out_modern2")
        mdata = mod2.read_bytes() if mod2.exists() else b""
        mrev = 0
        if len(mdata) > 100:
            hl = int.from_bytes(mdata[-50:-46], "little")
            mrev = int.from_bytes(mdata[len(mdata) - 55 - hl + 9:
                                          len(mdata) - 55 - hl + 11], "little")
        check(
            res.returncode == 0 and ext.returncode == 0 and mrev == 0x0301
            and sorted(got) == ["c.txt", "d.txt", "nested/renamed.txt"],
            "archive convert to modern",
        )

        # Legacy archive modification preserves legacy format/codec family.
        legmod = t / "legmod.rk"
        res = run(["create", "--legacy", "-m", "ppmd", legmod, a])
        res2 = run(["append", legmod, c])
        ext, got = extract_files(legmod, t / "out_legmod")
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0
            and got == {"a.txt": a.read_bytes(), "c.txt": c.read_bytes()},
            "legacy archive append",
        )

        # Encrypted archive modification keeps encryption and requires password.
        enc = t / "enc.rk"
        res = run(["create", "-m", "11", "-e", "square", "-p", "pw", enc, a])
        res2 = run(["append", "-p", "pw", enc, b])
        ext, got = extract_files(enc, t / "out_enc", ("-p", "pw"))
        nopw = run(["append", enc, c])
        wrong = run(["append", "-p", "wrong", enc, c])
        ext_after, got_after = extract_files(enc, t / "out_enc2", ("-p", "pw"))
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0 and ext_after.returncode == 0
            and got == {"a.txt": a.read_bytes(), "b.bin": b.read_bytes()}
            and got_after == got
            and nopw.returncode != 0 and wrong.returncode != 0,
            "encrypted archive modification",
        )

        # Multi-volume source/destination modification and cleanup.
        mv = t / "mv.rk"
        big1 = t / "big1.bin"
        big1.write_bytes(bytes((i * 37) & 0xFF for i in range(1800)))
        big2 = t / "big2.bin"
        big2.write_bytes(bytes((i * 91) & 0xFF for i in range(1800)))
        res = run(["create", "-m", "0", "-v", "500", mv, big1, big2])
        res2 = run(["append", "-v", "500", mv, c])
        ext, got = extract_files(mv, t / "out_mv")
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0
            and got == {"big1.bin": big1.read_bytes(),
                        "big2.bin": big2.read_bytes(),
                        "c.txt": c.read_bytes()}
            and (t / "mv.k00").exists(),
            "multi-volume archive append",
        )
        res = run(["delete", mv, "big1.bin"])
        ext, got = extract_files(mv, t / "out_mv2")
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {"big2.bin": big2.read_bytes(),
                        "c.txt": c.read_bytes()}
            and not (t / "mv.k00").exists(),
            "multi-volume archive delete to single volume",
        )

        # Empty archive modification.
        emp = t / "empty_mod.rk"
        res = run(["create", emp])
        res2 = run(["repack", emp])
        lres = run(["list", emp])
        check(
            res.returncode == 0 and res2.returncode == 0
            and lres.returncode == 0 and lres.stdout.strip() == "",
            "empty archive repack",
        )


def test_sfx_modification():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        stub = t / "stub.exe"
        stub.write_bytes(b"MZ" + b"sfx test stub payload" * 40)
        a = t / "a.txt"
        a.write_bytes(b"Alpha SFX member\n" * 30)
        b = t / "b.bin"
        b.write_bytes(bytes(range(256)) * 3)
        c = t / "c.txt"
        c.write_bytes(b"Charlie added")
        big = t / "big.bin"
        big.write_bytes(bytes((i * 13) & 0xFF for i in range(3000)))

        def sfx_prefix(path):
            data = path.read_bytes()
            foot = len(data) - 46
            if data[foot:foot + 1] != b"\xac":
                return None
            base = int.from_bytes(data[foot + 5:foot + 13], "little")
            return data[:base], data[base:]

        def extract_files(arc, out, extra=()):
            if out.exists():
                import shutil
                shutil.rmtree(out)
            res = run(["extract"] + list(extra) + [arc, out])
            got = {}
            if out.exists():
                for p in out.rglob("*"):
                    if p.is_file():
                        got[str(p.relative_to(out)).replace("\\", "/")] = p.read_bytes()
            return res, got

        # Single-volume modern SFX in-place modification.
        sfx = t / "install.exe"
        res = run(["create-sfx", "-m", "11", sfx, stub, a, b])
        prefix0 = sfx_prefix(sfx)
        res2 = run(["append", sfx, c])
        prefix1 = sfx_prefix(sfx)
        ext, got = extract_files(sfx, t / "out_sfx")
        listed = run(["list", sfx])
        tst = run(["test", sfx])
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0 and listed.returncode == 0
            and tst.returncode == 0
            and prefix0 is not None and prefix1 is not None
            and prefix1[0] == prefix0[0]
            and not (t / "install.rk").exists()
            and got == {"a.txt": a.read_bytes(), "b.bin": b.read_bytes(),
                        "c.txt": c.read_bytes()},
            "single-volume SFX append/prefix preservation",
        )

        res = run(["rename", sfx, "a.txt", "nested/a2.txt"])
        ext, got = extract_files(sfx, t / "out_sfx2")
        check(
            res.returncode == 0 and ext.returncode == 0
            and sfx_prefix(sfx)[0] == prefix0[0]
            and sorted(got) == ["b.bin", "c.txt", "nested/a2.txt"]
            and got["nested/a2.txt"] == a.read_bytes(),
            "single-volume SFX rename",
        )

        res = run(["delete", sfx, "b.bin"])
        ext, got = extract_files(sfx, t / "out_sfx3")
        check(
            res.returncode == 0 and ext.returncode == 0
            and sfx_prefix(sfx)[0] == prefix0[0]
            and sorted(got) == ["c.txt", "nested/a2.txt"],
            "single-volume SFX delete",
        )

        # Encrypted legacy SFX append.
        esfx = t / "enc_sfx.exe"
        res = run(["create-sfx", "--legacy", "-m", "rolz", "-e", "square",
                   "-p", "pw", esfx, stub, a])
        eprefix = sfx_prefix(esfx)
        res2 = run(["append", "-p", "pw", esfx, b])
        ext, got = extract_files(esfx, t / "out_esfx", ("-p", "pw"))
        nopw = run(["append", esfx, c])
        wrong = run(["append", "-p", "wrong", esfx, c])
        ext_after, _ = extract_files(esfx, t / "out_esfx2", ("-p", "pw"))
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0 and ext_after.returncode == 0
            and sfx_prefix(esfx)[0] == eprefix[0]
            and got == {"a.txt": a.read_bytes(), "b.bin": b.read_bytes()}
            and nopw.returncode != 0 and wrong.returncode != 0,
            "encrypted SFX modification",
        )

        # Multi-volume SFX: append with -v, then delete without -v to contract
        # to a single executable and remove stale volumes.
        msfx = t / "multi.exe"
        res = run(["create-sfx", "-m", "0", "-v", "500", msfx, stub, big, a])
        mprefix = sfx_prefix(msfx)
        res2 = run(["append", "-v", "500", msfx, c])
        ext, got = extract_files(msfx, t / "out_msfx")
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0
            and sfx_prefix(msfx)[0] == mprefix[0]
            and (t / "multi.rk").exists() and (t / "multi.k01").exists()
            and got == {"big.bin": big.read_bytes(), "a.txt": a.read_bytes(),
                        "c.txt": c.read_bytes()},
            "multi-volume SFX append",
        )

        res = run(["delete", msfx, "big.bin"])
        ext, got = extract_files(msfx, t / "out_msfx2")
        check(
            res.returncode == 0 and ext.returncode == 0
            and sfx_prefix(msfx)[0] == mprefix[0]
            and not (t / "multi.rk").exists()
            and not (t / "multi.k01").exists()
            and got == {"a.txt": a.read_bytes(), "c.txt": c.read_bytes()},
            "multi-volume SFX contraction",
        )

        # Modifying via the final .rk of a multi-volume SFX updates volume 0.
        msfx2 = t / "multi2.exe"
        res = run(["create-sfx", "-m", "0", "-v", "500", msfx2, stub, big])
        mprefix2 = sfx_prefix(msfx2)
        res2 = run(["append", "-v", "500", t / "multi2.rk", c])
        ext, got = extract_files(t / "multi2.rk", t / "out_msfx3")
        check(
            res.returncode == 0 and res2.returncode == 0
            and ext.returncode == 0
            and sfx_prefix(msfx2)[0] == mprefix2[0]
            and got == {"big.bin": big.read_bytes(), "c.txt": c.read_bytes()},
            "multi-volume SFX append via final .rk",
        )


def test_unicode_filenames():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        d = t / "\u5de5\u4f5c\u76ee\u9304 \u0442\u0435\u0441\u0442"
        d.mkdir()
        f1 = d / "\u043f\u0440\u0438\u0432\u0435\u0442_\u043c\u0438\u0440 \U0001f600.txt"
        f1.write_bytes(("Unicode file content\n" * 20).encode("utf-8"))
        f2 = d / "caf\u00e9_\u0444\u0430\u0439\u043b.bin"
        f2.write_bytes(bytes(range(256)) * 3)
        f3 = d / "\u043d\u043e\u0432\u044b\u0439 \u0444\u0430\u0439\u043b.txt"
        f3.write_bytes(b"new unicode file")
        n1 = "\u043f\u0440\u0438\u0432\u0435\u0442_\u043c\u0438\u0440 \U0001f600.txt"
        n2 = "caf\u00e9_\u0444\u0430\u0439\u043b.bin"
        n3 = "\u043d\u043e\u0432\u044b\u0439 \u0444\u0430\u0439\u043b.txt"

        def get_files(out):
            got = {}
            if out.exists():
                for p in out.rglob("*"):
                    if p.is_file():
                        got[str(p.relative_to(out)).replace("\\", "/")] = p.read_bytes()
            return got

        arc = d / "\u0430\u0440\u0445\u0438\u0432 \u0442\u0435\u0441\u0442.rk"
        res = run(["create", "-m", "11", arc, f1, f2])
        listed = run(["list", arc])
        out = d / "\u0440\u0430\u0441\u043f\u0430\u043a\u043e\u0432\u0430\u043d\u043e"
        ext = run(["extract", arc, out])
        got = get_files(out)
        check(
            res.returncode == 0 and listed.returncode == 0
            and ext.returncode == 0
            and n1 in listed.stdout and n2 in listed.stdout
            and got == {n1: f1.read_bytes(), n2: f2.read_bytes()},
            "Unicode filenames modern archive",
        )

        res = run(["append", arc, f3])
        renamed = "\u043f\u0430\u043f\u043a\u0430/\u043f\u0435\u0440\u0435\u0438\u043c\u0435\u043d\u043e\u0432\u0430\u043d.txt"
        res2 = run(["rename", arc, n1, renamed])
        res3 = run(["delete", arc, n2])
        out2 = d / "\u0432\u044b\u0432\u043e\u0434 \u0430\u0440\u0445\u0438\u0432\u0430"
        ext = run(["extract", arc, out2])
        got = get_files(out2)
        check(
            res.returncode == 0 and res2.returncode == 0
            and res3.returncode == 0 and ext.returncode == 0
            and sorted(got) == sorted([renamed, n3])
            and got[renamed] == f1.read_bytes()
            and got[n3] == f3.read_bytes(),
            "Unicode filenames modification",
        )

        leg = d / "\u043b\u0435\u0433\u0430\u0441\u0438 \u0430\u0440\u0445\u0438\u0432.rk"
        res = run(["create", "--legacy", "-m", "rolz", leg, f1, f2])
        outl = d / "\u0432\u044b\u0432\u043e\u0434 \u043b\u0435\u0433\u0430\u0441\u0438"
        ext = run(["extract", leg, outl])
        got = get_files(outl)
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {n1: f1.read_bytes(), n2: f2.read_bytes()},
            "Unicode filenames legacy archive",
        )

        stub = d / "stub \u0442\u0435\u0441\u0442.exe"
        stub.write_bytes(b"MZ" + b"unicode sfx stub" * 30)
        sfx = d / "\u0443\u0441\u0442\u0430\u043d\u043e\u0432\u0449\u0438\u043a \U0001f600.exe"
        res = run(["create-sfx", "-m", "11", sfx, stub, f1, f2])
        outs = d / "\u0432\u044b\u0432\u043e\u0434 sfx"
        ext = run(["extract", sfx, outs])
        got = get_files(outs)
        res2 = run(["append", sfx, f3])
        outs2 = d / "\u0432\u044b\u0432\u043e\u0434 sfx2"
        ext2 = run(["extract", sfx, outs2])
        got2 = get_files(outs2)
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {n1: f1.read_bytes(), n2: f2.read_bytes()}
            and res2.returncode == 0 and ext2.returncode == 0
            and got2 == {n1: f1.read_bytes(), n2: f2.read_bytes(),
                         n3: f3.read_bytes()},
            "Unicode filenames SFX modification",
        )

        pw = "\u043f\u0430\u0440\u043e\u043b\u044c \U0001f600"
        enc = d / "\u043f\u0430\u0440\u043e\u043b\u044c.rk"
        res = run(["create", "-m", "11", "-e", "square",
                   "--password-utf8", pw, enc, f3])
        oute = d / "\u0432\u044b\u0432\u043e\u0434 \u0448\u0438\u0444\u0440"
        ext = run(["extract", "--password-utf8", pw, enc, oute])
        check(
            res.returncode == 0 and ext.returncode == 0
            and get_files(oute) == {n3: f3.read_bytes()},
            "Unicode direct password/path arguments",
        )


def test_compression_profiles_and_block_splitting():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        data_a = bytes((i * 73 + 11) & 255 for i in range(1000))
        data_b = b"Block split text line.\r\n" * 70
        data_c = b"Gamma appended payload " * 40
        fa = t / "alpha.bin"
        fb = t / "beta.txt"
        fc = t / "gamma.txt"
        empty = t / "empty.bin"
        fa.write_bytes(data_a)
        fb.write_bytes(data_b)
        fc.write_bytes(data_c)
        empty.write_bytes(b"")
        expected = {
            "alpha.bin": data_a,
            "beta.txt": data_b,
            "empty.bin": b"",
        }

        def cd_info(path):
            data = path.read_bytes()
            if len(data) < 59:
                return None
            body = int.from_bytes(data[-50:-46], "little")
            cd = len(data) - 55 - body
            if cd < 0 or data[cd] != 0xCD:
                return None
            h = cd + 5
            return {
                "files": int.from_bytes(data[h + 8:h + 12], "little"),
                "frags": int.from_bytes(data[h + 24:h + 28], "little"),
                "blocks": int.from_bytes(data[h + 40:h + 44], "little"),
                "flags": int.from_bytes(data[h + 56:h + 60], "little"),
            }

        def first_payload(path):
            data = path.read_bytes()
            ln = int.from_bytes(data[14:18], "little")
            return data[18:18 + ln]

        def extracted(arc, out, extra=()):
            res = run(["extract"] + list(extra) + [arc, out])
            got = {}
            if out.exists():
                for p in out.rglob("*"):
                    if p.is_file():
                        got[p.name] = p.read_bytes()
            return res, got

        # Higher-level modern profiles select the documented codec/profile
        # and round-trip every member (including an empty file).
        modern_profiles = (
            ("store", None, None),
            ("fast", 11, None),
            ("normal", 15, None),
            ("high", 14, ((12 - 1) << 10) | (32 - 1)),
            ("max", 14, ((16 - 1) << 10) | (128 - 1)),
        )
        for prof, method, packed in modern_profiles:
            arc = t / f"prof_modern_{prof}.rk"
            res = run(["create", "--profile", prof, arc, fa, fb, empty])
            out = t / f"out_prof_modern_{prof}"
            ext, got = extracted(arc, out)
            tst = run(["test", arc])
            payload = first_payload(arc) if res.returncode == 0 else b""
            if prof == "store":
                hdr_ok = payload[:2] == b"\x00\x00"
            elif prof in ("fast", "normal"):
                hdr_ok = (len(payload) >= 3 and payload[:2] == b"\x01\x00"
                          and payload[2] == method)
            else:
                hdr_ok = (len(payload) >= 5 and payload[:2] == b"\x02\x00"
                          and payload[2] == 14
                          and int.from_bytes(payload[3:5], "little") == packed)
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and got == expected and hdr_ok,
                f"compression profile modern {prof}",
            )

        legacy_profiles = (
            ("store", 0),
            ("fast", 4),
            ("normal", 4),
            ("high", 8),
            ("max", 8),
        )
        for prof, flag in legacy_profiles:
            arc = t / f"prof_legacy_{prof}.rk"
            res = run(["create", "--legacy", "--profile", prof,
                       arc, fa, fb, empty])
            out = t / f"out_prof_legacy_{prof}"
            ext, got = extracted(arc, out)
            tst = run(["test", arc])
            info = cd_info(arc) if res.returncode == 0 else None
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and got == expected
                and info is not None and info["flags"] == flag,
                f"compression profile legacy {prof}",
            )

        # Explicit options override profile defaults; explicit -m overrides
        # the profile method (without pulling in method-14-only defaults).
        opt_arc = t / "prof_explicit.rk"
        res = run([
            "create", "--profile", "max", "--ppmd-memory", "8",
            "--ppmd-order", "6", "--text-outer", "3", "--charset", "80-ff",
            opt_arc, fb,
        ])
        out = t / "out_prof_explicit"
        ext, got = extracted(opt_arc, out)
        payload = first_payload(opt_arc) if res.returncode == 0 else b""
        packed = ((6 - 1) << 10) | (8 - 1)
        check(
            res.returncode == 0 and ext.returncode == 0
            and got.get("beta.txt") == data_b and len(payload) >= 6
            and payload[:2] == b"\x03\x00" and payload[2] == 14
            and int.from_bytes(payload[3:5], "little") == packed
            and (payload[5] & 8) != 0,
            "profile explicit method14/model overrides",
        )

        ov_arc = t / "prof_override_method.rk"
        res = run(["create", "--profile", "max", "-m", "11", ov_arc, fa])
        out = t / "out_prof_override_method"
        ext, got = extracted(ov_arc, out)
        payload = first_payload(ov_arc) if res.returncode == 0 else b""
        legacy_ov = t / "prof_override_legacy.rk"
        res2 = run(["create", "--legacy", "--profile", "max", "-m", "rolz",
                    legacy_ov, fa])
        out2 = t / "out_prof_override_legacy"
        ext2, got2 = extracted(legacy_ov, out2)
        info2 = cd_info(legacy_ov) if res2.returncode == 0 else None
        check(
            res.returncode == 0 and ext.returncode == 0
            and got.get("alpha.bin") == data_a
            and len(payload) >= 3 and payload[:2] == b"\x01\x00"
            and payload[2] == 11
            and res2.returncode == 0 and ext2.returncode == 0
            and got2.get("alpha.bin") == data_a
            and info2 is not None and info2["flags"] == 4,
            "explicit method overrides profile method",
        )

        bad_profile = run(["create", "--profile", "bogus",
                           t / "bad_profile.rk", fa])
        bad_block = run(["create", "--block-size", "nope",
                         t / "bad_block.rk", fa])
        bad_ppm = run(["create", "--legacy", "--profile", "max",
                       "--ppmd-memory", "8", t / "bad_ppm.rk", fa])
        bad_m11 = run(["create", "-m", "11", "--ppmd-order", "8",
                       t / "bad_m11.rk", fa])
        check(
            bad_profile.returncode != 0 and bad_block.returncode != 0
            and bad_ppm.returncode != 0 and bad_m11.returncode != 0,
            "reject invalid profile/block/ppmd combinations",
        )

        # Bounded block splitting creates multiple data blocks per file and
        # maps every fragment to its block for both modern and legacy codecs.
        for method in ("store", "11", "15", "14"):
            arc = t / f"split_modern_{method}.rk"
            res = run(["create", "-m", method, "-b", "300",
                       arc, fa, fb, empty])
            info = cd_info(arc) if res.returncode == 0 else None
            out = t / f"out_split_modern_{method}"
            ext, got = extracted(arc, out)
            tst = run(["test", arc])
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and got == expected
                and info is not None and info["files"] == 3
                and info["blocks"] > 3 and info["frags"] >= info["blocks"],
                f"block splitting modern method {method}",
            )

        for method, flag in (("store", 0), ("rolz", 4), ("ppmd", 8),
                             ("ppmz", 8)):
            arc = t / f"split_legacy_{method}.rk"
            res = run(["create", "--legacy", "-m", method,
                       "--block-size", "300", arc, fa, fb, empty])
            info = cd_info(arc) if res.returncode == 0 else None
            out = t / f"out_split_legacy_{method}"
            ext, got = extracted(arc, out)
            tst = run(["test", arc])
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and got == expected
                and info is not None and info["flags"] == flag
                and info["blocks"] > 3 and info["frags"] >= info["blocks"],
                f"block splitting legacy method {method}",
            )

        # --no-split / zero block size leave one block per file.
        nosplit = t / "nosplit.rk"
        res = run(["create", "-m", "11", "-b", "300", "--no-split",
                   nosplit, fa, fb, empty])
        info = cd_info(nosplit) if res.returncode == 0 else None
        out = t / "out_nosplit"
        ext, got = extracted(nosplit, out)
        zero_split = t / "zero_split.rk"
        res2 = run(["create", "-m", "11", "--block-size", "0",
                    zero_split, fa, fb, empty])
        info2 = cd_info(zero_split) if res2.returncode == 0 else None
        out2 = t / "out_zero_split"
        ext2, got2 = extracted(zero_split, out2)
        check(
            res.returncode == 0 and ext.returncode == 0 and got == expected
            and info is not None and info["blocks"] == 3
            and res2.returncode == 0 and ext2.returncode == 0
            and got2 == expected
            and info2 is not None and info2["blocks"] == 3,
            "disable block splitting",
        )

        # Side-channel wrapper fragments still map to their split blocks.
        for label, opts in (
            ("modern", ["create", "-m", "14", "--side-channel",
                        "-b", "280"]),
            ("legacy", ["create", "--legacy", "-m", "ppmd",
                        "--legacy-text", "2", "--side-channel", "-b", "280"]),
        ):
            arc = t / f"split_side_{label}.rk"
            res = run(opts + [arc, fb])
            info = cd_info(arc) if res.returncode == 0 else None
            out = t / f"out_split_side_{label}"
            ext, got = extracted(arc, out)
            tst = run(["test", arc])
            check(
                res.returncode == 0 and ext.returncode == 0
                and tst.returncode == 0 and got.get("beta.txt") == data_b
                and info is not None and info["blocks"] > 1,
                f"block splitting side-channel {label}",
            )

        # Encrypted multi-volume SFX and legacy multi-volume splitting.
        stub = t / "stub.exe"
        stub.write_bytes(b"MZ" + b"split sfx stub" * 12)
        sfx = t / "split_mv.exe"
        res = run([
            "create-sfx", "--profile", "fast", "-b", "300", "-v", "700",
            "-e", "square", "-p", "splitpass", sfx, stub, fa, fb,
        ])
        info = cd_info(Path(td) / "split_mv.rk") if res.returncode == 0 else None
        out = t / "out_split_mv_sfx"
        ext, got = extracted(sfx, out, ["-p", "splitpass"])
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {"alpha.bin": data_a, "beta.txt": data_b}
            and info is not None and info["blocks"] > 2,
            "block splitting encrypted multi-volume SFX",
        )

        lmv = t / "split_legacy_mv.rk"
        res = run([
            "create", "--legacy", "-m", "ppmd", "-b", "300", "-v", "700",
            "-e", "square", "-p", "splitpass", lmv, fa, fb,
        ])
        out = t / "out_split_legacy_mv"
        ext, got = extracted(lmv, out, ["-p", "splitpass"])
        info = cd_info(lmv) if res.returncode == 0 else None
        check(
            res.returncode == 0 and ext.returncode == 0
            and got == {"alpha.bin": data_a, "beta.txt": data_b}
            and info is not None and info["blocks"] > 2 and info["flags"] == 9,
            "block splitting encrypted multi-volume legacy",
        )

        # Profile and block controls work through staged modification and
        # conversion, preserving the source method unless overridden.
        mod = t / "mod_split.rk"
        res = run(["create", "-m", "0", mod, fa, fb, empty])
        repack = run(["repack", "--profile", "fast", "-b", "250", mod])
        info = cd_info(mod) if repack.returncode == 0 else None
        payload = first_payload(mod) if repack.returncode == 0 else b""
        out = t / "out_mod_repack"
        ext, got = extracted(mod, out)
        check(
            res.returncode == 0 and repack.returncode == 0
            and ext.returncode == 0 and got == expected
            and info is not None and info["blocks"] > 3
            and len(payload) >= 3 and payload[:2] == b"\x01\x00"
            and payload[2] == 11,
            "repack with profile and block splitting",
        )

        append = run(["append", "-b", "250", mod, fc])
        out = t / "out_mod_append"
        ext, got = extracted(mod, out)
        tst = run(["test", mod])
        payload2 = first_payload(mod) if append.returncode == 0 else b""
        check(
            append.returncode == 0 and ext.returncode == 0
            and tst.returncode == 0
            and got == dict(expected, **{"gamma.txt": data_c})
            and len(payload2) >= 3 and payload2[:2] == b"\x01\x00"
            and payload2[2] == 11,
            "append preserves profile method with block splitting",
        )

        conv = t / "conv_legacy_split.rk"
        conv_res = run(["convert", "--legacy", "--profile", "high",
                        "-b", "220", mod, conv])
        info = cd_info(conv) if conv_res.returncode == 0 else None
        out = t / "out_conv_legacy_split"
        ext, got = extracted(conv, out)
        tst = run(["test", conv])
        check(
            conv_res.returncode == 0 and ext.returncode == 0
            and tst.returncode == 0
            and got == dict(expected, **{"gamma.txt": data_c})
            and info is not None and info["flags"] == 8
            and info["blocks"] > 4,
            "convert with legacy profile and block splitting",
        )


def test_empty_archives():
    with tempfile.TemporaryDirectory() as td:
        arc = Path(td) / "empty.rk"
        res = run(["create", arc])
        listed = run(["list", arc])
        out = Path(td) / "out"
        ext = run(["extract", arc, out])
        check(
            res.returncode == 0
            and listed.returncode == 0
            and listed.stdout.strip() == ""
            and ext.returncode == 0,
            "empty unencrypted archive",
        )
        enc = Path(td) / "empty_enc.rk"
        res = run(["create", "-e", "square", "-p", "testpass", enc])
        listed = run(["list", "-p", "testpass", enc])
        wrong = run(["list", "-p", "wrong", enc])
        check(
            res.returncode == 0
            and listed.returncode == 0
            and listed.stdout.strip() == ""
            and wrong.returncode != 0,
            "empty encrypted archive",
        )


def test_integrity_command():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        payload = b"UNIQUE_INTEGRITY_PAYLOAD_" * 128
        f = t / "check.bin"
        f.write_bytes(payload)
        arc = t / "check.rk"
        res = run(["create", arc, f])
        tst = run(["test", arc])
        check(
            res.returncode == 0 and tst.returncode == 0 and "OK:" in tst.stdout,
            "test command verifies archive",
        )
        sample = run(["test", TESTDATA / "method14.rk"])
        check(sample.returncode == 0, "test command verifies compressed archive")
        earc = t / "check_enc.rk"
        eres = run(["create", "-e", "square", "-p", "testpass", earc, f])
        etst = run(["test", "-p", "testpass", earc])
        check(
            eres.returncode == 0 and etst.returncode == 0,
            "test command verifies encrypted archive",
        )
        blob = bytearray(arc.read_bytes())
        pos = blob.find(payload[:32])
        if pos >= 0:
            blob[pos] ^= 0xFF
        bad = t / "bad.rk"
        bad.write_bytes(blob)
        badt = run(["test", bad])
        check(pos >= 0 and badt.returncode != 0, "test command detects corruption")


def test_unsafe_member_paths():
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        sub = t / "sub"
        sub.mkdir()
        victim = t / "victim.txt"
        victim.write_bytes(b"do not overwrite" * 8)
        arc = t / "evil.rk"
        proc = subprocess.run(
            [str(EXE), "create", str(arc), "..\\victim.txt"],
            cwd=str(sub), stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True,
        )
        victim.unlink()
        out = t / "out"
        ext = run(["extract", arc, out])
        check(
            proc.returncode == 0 and ext.returncode != 0
            and not victim.exists(),
            "reject unsafe archive member path",
        )


def test_password_sources():
    with tempfile.TemporaryDirectory() as td:
        env_arc = Path(td) / "env.rk"
        res = run(
            ["create", "-e", "aes256", "--password-env", "RK_TEST_PW",
             env_arc, TESTDATA / "wrtest.txt"],
            env_extra={"RK_TEST_PW": "testpass"},
        )
        out = Path(td) / "envout"
        res2 = run(
            ["extract", "--password-env", "RK_TEST_PW", env_arc, out],
            env_extra={"RK_TEST_PW": "testpass"},
        )
        check(
            res.returncode == 0
            and res2.returncode == 0
            and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt"),
            "password-env",
        )

        pwfile = Path(td) / "pw.txt"
        pwfile.write_bytes(b"testpass\r\n")
        file_arc = Path(td) / "file.rk"
        res = run(
            ["create", "-e", "twofish-192", "--password-file", pwfile,
             file_arc, TESTDATA / "wrtest.txt"]
        )
        listed = run(
            ["list", "--password-file=" + str(pwfile), file_arc]
        )
        check(res.returncode == 0 and listed.returncode == 0, "password-file")

        out2 = Path(td) / "stdinout"
        res = run(
            ["extract", "--password-stdin", file_arc, out2],
            input_text="testpass\n",
        )
        check(
            res.returncode == 0
            and same_file(find_one(out2, "wrtest.txt"), TESTDATA / "wrtest.txt"),
            "password-stdin",
        )

        res = run(["list", "--password-prompt", file_arc], input_text="testpass\n")
        check(res.returncode == 0, "password-prompt")

        # Unicode password via UTF-8/UTF-16 BOM files and forced UTF-8 files.
        uni = "caf\u00e9\u5bc6\u7801!?"
        u8_bom = Path(td) / "pw_u8_bom.txt"
        u8_bom.write_bytes(b"\xef\xbb\xbf" + uni.encode("utf-8") + b"\r\n")
        u16le = Path(td) / "pw_u16le.txt"
        u16le.write_bytes(
            b"\xff\xfe" + uni.encode("utf-16-le") + "\r\n".encode("utf-16-le")
        )
        u16be = Path(td) / "pw_u16be.txt"
        u16be.write_bytes(b"\xfe\xff" + uni.encode("utf-16-be"))
        u8_nobom = Path(td) / "pw_u8_nobom.txt"
        u8_nobom.write_bytes(uni.encode("utf-8"))
        uni_arc = Path(td) / "uni.rk"
        res = run(
            ["create", "-m", "11", "-e", "aes256", "--password-file", u8_bom,
             uni_arc, TESTDATA / "wrtest.txt"]
        )
        listed = run(["list", "--password-file", u16le, uni_arc])
        out = Path(td) / "uniout"
        ext = run(["extract", "--password-file", u16be, uni_arc, out])
        check(
            res.returncode == 0
            and listed.returncode == 0
            and ext.returncode == 0
            and same_file(find_one(out, "wrtest.txt"), TESTDATA / "wrtest.txt"),
            "Unicode password BOM files",
        )

        uni_arc2 = Path(td) / "uni2.rk"
        res = run(
            ["create", "-e", "twofish-192", "--password-file-utf8", u8_nobom,
             uni_arc2, TESTDATA / "wrtest.txt"]
        )
        listed = run(
            ["list", "--password-file-utf8", u8_nobom, uni_arc2]
        )
        wrong = run(["list", "--password-file", u8_nobom, uni_arc2])
        check(
            res.returncode == 0
            and listed.returncode == 0
            and wrong.returncode != 0,
            "forced UTF-8 password file",
        )

        direct_arc = Path(td) / "direct_utf8.rk"
        res = run(
            ["create", "-e", "square", "--password-utf8", "testpass",
             direct_arc, TESTDATA / "wrtest.txt"]
        )
        listed = run(["list", "-p", "testpass", direct_arc])
        check(res.returncode == 0 and listed.returncode == 0,
              "password-utf8 direct option")


def main():
    if not EXE.exists():
        print("rkarc.exe not found; build it first", file=sys.stderr)
        return 2
    test_samples()
    test_encrypted_samples()
    test_multivolume_samples()
    test_multivolume_create()
    test_create_roundtrip()
    test_method14_options()
    test_encrypted_roundtrip()
    test_legacy_create()
    test_legacy_text_wrapper()
    test_text_side_channel()
    test_adaptive_side_channel()
    test_overlapping_custom_charset()
    test_archive_modification()
    test_sfx_modification()
    test_unicode_filenames()
    test_compression_profiles_and_block_splitting()
    test_sfx()
    test_multivolume_sfx()
    test_empty_archives()
    test_integrity_command()
    test_unsafe_member_paths()
    test_password_sources()
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
