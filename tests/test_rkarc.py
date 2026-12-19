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
    test_encrypted_roundtrip()
    test_sfx()
    test_empty_archives()
    test_password_sources()
    print(f"\n{passed} passed, {failed} failed")
    return 1 if failed else 0


if __name__ == "__main__":
    sys.exit(main())
