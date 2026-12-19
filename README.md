# rkarc - WinRK archive command line tool

A small C89 command line archiver that can create and unpack WinRK (`.rk`)
archives and WinRK self-extracting archives (SFX).

See `FORMAT.md` for a detailed description of the container, metadata,
codec, checksum, and SFX layout.

## Building

With MinGW gcc / mingw32-make:

```
set PATH=C:\msys64\mingw64\bin;%PATH%
mingw32-make
```

With Microsoft Visual C++ 6.0:

```
build_msvc6.bat
```

The result is `rkarc.exe`.  The sources are plain C89 (no C99/GNU extensions).

Run the regression suite with:

```
mingw32-make test
```

## Usage

```
rkarc create [-m <method>] [-e <cipher> -p <password>] [-v <volume-size>] <archive.rk> [<file>...]
rkarc create-sfx [-m <method>] [-e <cipher> -p <password>] <out.exe> <stub.exe> [<file>...]
rkarc extract [-p <password>] <archive.rk|archive.exe> [destination-directory]
rkarc list [-p <password>] <archive.rk|archive.exe>
```

Aliases: `c`, `a`, `add` for create; `sfx` for create-sfx; `x`, `unpack`
for extract; `l`, `t`, `test` for list.

Options may use `--method`, `--encrypt`/`--cipher`, and `--password`; attached
forms such as `-ppassword`, `--password=password` and `-eaes256` also work.
Passwords can alternatively come from `--password-env <var>`,
`--password-file <file>`, `--password-stdin`, or `--password-prompt`;
the file/stdin forms take the first line and strip trailing CR/LF.  With
`--password-prompt`, echo is disabled when reading from a console.

Non-ASCII passwords use the system ANSI code page by default.  For portable
Unicode input use `--password-utf8 <pw>`, `--password-env-utf8 <var>`,
`--password-file-utf8 <file>`, or `--password-stdin-utf8`.  `--password-file`
also auto-detects UTF-8, UTF-16LE, and UTF-16BE BOMs; console
`--password-prompt` reads Unicode input directly.

Adding `-v`/`--volume-size <bytes>` (accepting `k`/`m` suffixes) creates a
multi-volume `.rk` archive split into sibling `<base>.k00`, `<base>.k01`, ...
volumes plus the final `<base>.rk`.  Extraction and listing automatically
load the sibling volumes for both plain and encrypted archives.

Examples:

```
rkarc create test.rk hello.txt data.bin
rkarc create -m 11 test.rk hello.txt data.bin
rkarc create -m 11 -e twofish-256 -p secret enc.rk hello.txt
rkarc create -v 1m big.rk file1.bin file2.bin
rkarc list -p secret enc.rk
rkarc extract -p secret enc.rk out
set RK_PASS=secret
rkarc create -e aes256 --password-env RK_PASS enc.rk hello.txt

rkarc create-sfx setup.exe rk_english.sfx hello.txt data.bin
rkarc extract setup.exe out
```

## Format / compatibility notes

* Archives use the WinRK v2/format-3 container layout: 13-byte volume header,
  `0xA0` data-block frames, `0xC2`/`0xC4`/`0xC6` compressed metadata sections
  (FastCompressor arithmetic-coded streams, implemented bit-exactly in
  `src/fastdec.c`), `0xCD` archive directory header and `0xAC` volume footer
  with the WinRK SHA-1 volume checksum.
* File payloads created by `rkarc` are stored (`0x00` method) by default and
  can be compressed with `-m` using the WinRK codecs below; created archives
  are readable by the original WinRK and by this tool.
* Legacy WinRK 1.14 archives are also readable: markers
  `0xA2`/`0xA4`/`0xA6` with big-endian field metadata and legacy codecs
  (ROLZ method 0, PPMD/PPMZ method 1, BitStream LSB/MSB methods 3/4).
  The legacy samples in `testdata/legacy_*.rk` verify these paths.
* Archive encryption is supported for both formats:
  - legacy WinRK 1.14 unsalted encryption is readable (`testdata/enc_*.rk`),
  - current WinRK salted encryption is readable (`testdata/enccur_*.rk`),
  - encrypted empty archives are readable,
  - `rkarc create`/`create-sfx` with `-e <cipher> -p <password>` writes
    modern WinRK v2 salted-encrypted archives using a random salt; these
    created encrypted archives were also verified by extracting them with
    the original WinRK executable.
  All encrypted test samples use password `testpass`.
  Ciphers: `square` (1), `rijndael-128`/`aes` (2), `rijndael-192` (3),
  `rijndael-256` (4), `twofish-128` (5), `twofish-192` (6), `twofish-256` (7).
  Encryption uses ECB with zero padding to 128-bit blocks; both KDFs and the
  WinRK password verifier are implemented in `src/rkcrypt.c`.  Passwords
  from command-line/file options use the system ANSI code page by default;
  `--password-utf8` and the `*-utf8` variants accept UTF-8, password files
  auto-detect UTF-8/UTF-16 BOMs, and prompts read Unicode console input.
  All forms are converted to UTF-16LE before hashing, matching Unicode
  passwords entered in WinRK on Windows.  Empty archives can be created
  (zero input files), and both unencrypted and encrypted SFX archives are
  supported.
* Multi-volume `.rk` archives are supported: `extract`/`list` load sibling
  `.k00`, `.k01`, ... volumes, and `create -v <bytes>` splits data and
  metadata frames across volumes.  Legacy and encrypted multi-volume archives
  are handled; multi-volume SFX archives are not implemented.
* Compression and decompression support the standard WinRK archive codecs:
  - stored blocks (method 0, default),
  - PWCM (method 5) in `src/pwcmdec.c` - real context-mixing encoder,
  - FPW1-FPW4 (methods 6-9) in `src/fpwdec.c` - LZ/context encoder with
    cost-optimal parser and ROLZ match finder,
  - Fast mode 0 / ROLZ2 (method 11) in `src/fastdec.c` / `src/fastenc.c` - real
    match-finding Fast encoder with cost-optimal parsing,
  - LZ77 / Fast without history hash (method 12) - real LZ/hash-chain
    encoder,
  - PPMdJ with the WinRK text-block wrapper, external `.rkdict` dictionaries,
    custom charset parsing and side-channel text formatting (method 14,
    outer block types 2/3/4) in `src/ppmdjdec.c` - adaptive PPM model encoder,
  - Fast mode 1 / ROLZ3 (method 15, including the secondary context model
    reconstructed from `rk_english.sfx`) - real match-finding encoder,
  - legacy WinRK 1.14 ROLZ (`src/rolzlegdec.c`), BitStream LSB/MSB
    (`src/bslegdec.c`), and legacy PPMD/PPMZ (`src/ppmdlegdec.c`) decoders for
    reading old archives.
* Creation method selector:
  `rkarc create [-m <method>] [-e <cipher> -p <password>] <archive.rk> [<file>...]`
  Methods: `store`/`0`, `pwcm`/`5`, `fpw1`..`fpw4`/`6`..`9`, `fast`/`rolz2`/`11`,
  `lz77`/`12`, `ppmd`/`ppmdj`/`14`, `rolz3`/`fast15`/`15`. The same `-m`,
  `-e` and `-p` options work with `create-sfx`.
* Sample archives for the codecs are in `testdata/` and are verified by
  extracting them and comparing against `testdata/wrtest.bin`,
  `testdata/wrtest.txt`, and `testdata/dicttest.txt`. `tests/test_rkarc.py`
  also covers encryption, cipher roundtrips, SFX, empty archives and
  password-source options.
* Limitations: codecs/handlers not used by the standard WinRK profiles
  (BZip2/ZIP and other legacy external handlers) are not implemented.
  Legacy archive extraction is supported; archive creation continues to use
  the modern WinRK v2 container and codecs.
* Fragment CRCs use WinRK's CRC-32 variant (MSB-first polynomial 0x04C11DB7).
