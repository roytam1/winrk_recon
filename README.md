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

## Usage

```
rkarc create [-m <method>] <archive.rk> <file>...
rkarc create-sfx [-m <method>] <out.exe> <stub.exe> <file>...
rkarc extract <archive.rk|archive.exe> [destination-directory]
rkarc list <archive.rk|archive.exe>
```

Aliases: `c`, `a`, `add` for create; `sfx` for create-sfx; `x`, `unpack`
for extract; `l`, `t`, `test` for list.

Examples:

```
rkarc create test.rk hello.txt data.bin
rkarc create -m 11 test.rk hello.txt data.bin
rkarc list test.rk
rkarc extract test.rk out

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
  `rkarc create [-m <method>] <archive.rk> <file>...`
  Methods: `store`/`0`, `pwcm`/`5`, `fpw1`..`fpw4`/`6`..`9`, `fast`/`rolz2`/`11`,
  `lz77`/`12`, `ppmd`/`ppmdj`/`14`, `rolz3`/`fast15`/`15`. The same `-m`
  option works with `create-sfx`.
* Sample archives for the codecs are in `testdata/` and are verified by
  extracting them and comparing against `testdata/wrtest.bin`,
  `testdata/wrtest.txt`, and `testdata/dicttest.txt`.
* Limitations: encrypted archives, multi-volume archives, and codecs/handlers
  not used by the standard WinRK profiles (BZip2/ZIP and other legacy external
  handlers) are not implemented. Legacy archive extraction is supported;
  archive creation continues to use the modern WinRK v2 container and codecs.
* Fragment CRCs use WinRK's CRC-32 variant (MSB-first polynomial 0x04C11DB7).
