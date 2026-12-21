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
rkarc create [-m <method>] [-e <cipher> -p <password>] [-v <volume-size>] [--profile <name>] [-b <block-size>] [--legacy] <archive.rk> [<file>...]
rkarc create-sfx [-m <method>] [-e <cipher> -p <password>] [-v <volume-size>] [--profile <name>] [-b <block-size>] [--legacy] <out.exe> <stub.exe> [<file>...]
rkarc extract [-p <password>] <archive.rk|archive.exe> [destination-directory]
rkarc list [-p <password>] <archive.rk|archive.exe>
rkarc test [-p <password>] <archive.rk|archive.exe>
rkarc append [opts] <archive.rk> <file>...
rkarc update [opts] <archive.rk> <file>...
rkarc delete [opts] <archive.rk> <member>...
rkarc rename [opts] <archive.rk> <old-member> <new-member>
rkarc repack|repair [opts] <archive.rk>
rkarc convert [opts] <src.rk> <dst.rk>
```

Aliases: `c`, `a`, `add` for create; `sfx` for create-sfx; `x`, `unpack`
for extract; `l`/`list` for list; `t`/`test` for integrity verification
(decompresses all fragments and checks CRCs without writing files);
`ap` for append; `upd` for update; `del`/`rm` for delete; `ren` for rename;
`conv` for convert.
Extraction rejects unsafe archive member paths (absolute/drive paths and
`..` components).

### Archive modification
The modification commands re-stage all members and rebuild the archive:

- `append`: add new files; fails if the member name already exists.
- `update`: replace existing members, or add new ones.
- `delete`: remove one or more member paths.
- `rename`: rename one member (creates destination directories as needed).
- `repack` / `repair`: rebuild an archive without changing its members.
- `convert`: rebuild a source archive to a destination, using `--format legacy|modern`
  or `--legacy` to choose the target container format.

Common create options are accepted (`-m`, `-e`, `-p`/password sources, `-v`,
`--legacy`, `--format`, `--profile`, `--block-size`, wrapper/charset/
side-channel options).  Without an
explicit format option, in-place commands preserve the source container format.
Encrypted sources preserve their cipher method and require the password;
`-e` can select a different cipher.  Without `-m`, an existing compatible
codec method is preserved when possible, otherwise stored (`0`) is used.
`-v` rebuilds multi-volume output; old sibling volume files are removed when
the replacement has fewer volumes.  These commands also modify single-volume
and multi-volume SFX `.exe` archives in place (or via the final `.rk` sibling
of a multi-volume SFX), preserving the original PE stub and SFX config block
byte-for-byte and rebuilding the executable archive around it.  SFX volume
layouts are contracted to a single `.exe` when `-v` is omitted.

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

Command-line arguments are read from the Windows Unicode command line and
handled as UTF-8 internally.  File and directory paths, archive member names,
Unicode directories, spaces, and emoji/Cyrillic/non-ANSI names work regardless
of the system ANSI code page. Member names are stored as UTF-8 strings;
extraction decodes valid UTF-8 names as Unicode and falls back to the system
ANSI code page for older/legacy archives containing ANSI-encoded names.
Default `-p` password handling remains ANSI-code-page based unless a
`--password-utf8` form is used.

Adding `-v`/`--volume-size <bytes>` (accepting `k`/`m` suffixes) creates a
multi-volume archive split into sibling `<base>.k00`, `<base>.k01`, ...
volumes plus the final `<base>.rk`.  For `create-sfx`, volume 0 is the SFX
executable `<out.exe>`, intermediate volumes start at `<base>.k01`, and the
final archive is `<base>.rk`.  Extraction and listing automatically load the
sibling volumes for plain and encrypted archives, whether invoked on the
final `.rk`, on the SFX `.exe`, or on another SFX volume-0 filename whose
`.rk` sibling is the final archive.

`--legacy` (or `--format legacy` / `--format winrk114`; `--format modern`
selects the default) makes `create`/`create-sfx` write a WinRK 1.14 archive
instead of the modern v2 container.  Legacy creation supports stored data
(`-m store`/`0`), ROLZ (`-m rolz`), PPMD/PPMZ (`-m ppmd`/`legacy-ppmd`/`1`
or `-m ppmz`/`legacy-ppmz`), BitStream LSB (`-m bitstream-lsb`/`3`) and
BitStream MSB (`-m bitstream-msb`/`4`), compresses the legacy metadata
sections with ROLZ, and supports the legacy unsalted encryption scheme, SFX
wrappers, and multi-volume splitting.  `--format v2` is an alias for
`modern`.

With `--legacy` and a compressed method, outer text-wrapper blocks can be
created with:

- `--legacy-text <2|3|4>` (alias `--text-outer`): wrap each payload in
  legacy text outer type `2` (English), `3` (German), or `4` (Russian)
  instead of generic outer type `1`;
- `--legacy-charset <hex ranges>` (alias `--charset`): add custom charset
  metadata ranges (comma-separated inclusive hex byte ranges such as
  `70-7f,80-ff`); this sets wrapper flag bit 3 and uses the matching
  embedded language dictionary;
- `--legacy-text-fragment <0x00|0x80>` (alias `--text-fragment`,
  repeatable): fragment descriptor bytes (default one `0x00`; `0x80` marks
  the descriptor's compressed bit);
- `--side-channel` (aliases `--text-side-channel`, `--formatting`): emit
  the complex formatting branch (`flags` bit 0) with automatically generated
  compressed fragment descriptors, adaptive long-line arithmetic decisions,
  EOL side stream A, indentation side stream B and per-fragment formatting
  side buffers; not combinable with `--legacy-text-fragment`.

Compression profile presets can be selected with
`-P <name>` / `--profile <name>` / `--compression-profile <name>`:

| Profile | Modern method | Legacy method (`--legacy`) | Profile codec defaults |
|---|---|---|---|
| `store` | `0` | stored | - |
| `fast` (alias `fastest`, `mobile`) | `11` (ROLZ2) | ROLZ | - |
| `normal` (alias `rolz`) | `15` (ROLZ3) | ROLZ | - |
| `high` | `14` (PPMdJ/text) | PPMD | 32 MiB memory, order 12 |
| `max` (alias `maximum`, `best`, `ultra`) | `14` (PPMdJ/text) | PPMZ | 128 MiB memory, order 16 |

Profiles are command-line presets (the container has no profile record);
explicit `-m`/`--method`, `--ppmd-memory`, `--ppmd-order`, wrapper, charset
and side-channel options override the corresponding profile defaults.  An
explicit `-m` keeps a method-14-only profile from applying PPMd defaults when
the resulting method is not 14.

`-b <size>` / `--block-size <size>` (aliases `--split-size`,
`--max-block-size`, `--block-split`, accepting `k`/`m` suffixes) splits each
input file into independent compressed data blocks of at most `<size>`
uncompressed bytes.  Every split block receives its own container block
record and fragments; files can therefore span multiple blocks while the
fragment/CRC metadata still reconstructs the original file.  This works for
modern and legacy archives, stored/compressed/side-channel/text-wrapper
payloads, encrypted archives, multi-volume archives and SFX wrappers, and is
also accepted by the archive modification commands.  `--block-size 0` or
`--no-block-split` / `--no-split` uses the default one-block-per-file layout.

Modern method-14 creation (`-m 14`/`ppmd` without `--legacy`) accepts:

- `--text-outer <2|3|4>`: text wrapper outer type (default `2`);
- `--charset <ranges>` (alias `--legacy-charset`): custom charset ranges,
  using the matching outer-type `.rkdict` dictionary;
- `--ppmd-memory <1..1024>`: model memory in MiB (default `20`);
- `--ppmd-order <1..16>`: model order (default `12`; when no profile and no
  explicit order are given, rkarc tries orders 5, 8, 12 and 16 and keeps the
  smallest PPMdJ stream);
- `--side-channel` (aliases `--text-side-channel`, `--formatting`): use the
  complex formatting branch (`flags` bit 0) and create its side-channel
  streams (including adaptive long-line arithmetic decisions and non-empty
  indentation side stream B) and compressed per-fragment descriptors;
  container fragment records are generated to match the wrapper fragments.

If no custom charset is specified and the matching dictionary is available,
method-14 creation automatically uses the legacy-style `0x80..0xff` custom
charset and dictionary stream.

Examples:

```
rkarc create test.rk hello.txt data.bin
rkarc create --profile max -b 4m big.rk file1.bin file2.bin
rkarc create --legacy --profile high --block-size 1m old.rk data.bin
rkarc create --legacy old.rk hello.txt data.bin
rkarc create -m 11 test.rk hello.txt data.bin
rkarc create -m 11 -e twofish-256 -p secret enc.rk hello.txt
rkarc create -v 1m big.rk file1.bin file2.bin
rkarc list -p secret enc.rk
rkarc test -p secret enc.rk
rkarc extract -p secret enc.rk out
set RK_PASS=secret
rkarc create -e aes256 --password-env RK_PASS enc.rk hello.txt

rkarc create-sfx setup.exe rk_english.sfx hello.txt data.bin
rkarc extract setup.exe out
```

## Format / compatibility notes

* Archives use the WinRK v2/format-3 container layout by default: 13-byte
  volume header, `0xA0` data-block frames, `0xC2`/`0xC4`/`0xC6` compressed
  metadata sections (FastCompressor arithmetic-coded streams, implemented
  bit-exactly in `src/fastdec.c`), `0xCD` archive directory header and
  `0xAC` volume footer with the WinRK SHA-1 volume checksum.
  `--legacy`/`--format legacy` instead writes the WinRK 1.14 container:
  `0xA2`/`0xA4`/`0xA6` metadata sections compressed with legacy ROLZ,
  compact big-endian metadata records, stored data blocks, and legacy CD
  revision/encryption metadata.
* File payloads created by `rkarc` are stored (`0x00` method) by default and
  can be compressed with `-m` using the WinRK codecs below; created archives
  are readable by the original WinRK and by this tool.
* Legacy WinRK 1.14 archives can be read and created: markers
  `0xA2`/`0xA4`/`0xA6` with big-endian field metadata and legacy codecs
  (ROLZ method 0, PPMD/PPMZ method 1, BitStream LSB/MSB methods 3/4), plus
  legacy unsalted encryption.  `--legacy` creation writes stored, ROLZ,
  PPMD/PPMZ, and BitStream LSB/MSB payloads and ROLZ-compressed metadata;
  the legacy payloads are interoperable with WinRK 1.14.  The legacy
  samples in `testdata/legacy_*.rk` verify reading.
* Archive encryption is supported for both formats:
  - legacy WinRK 1.14 unsalted encryption is readable and writable with
    `--legacy` (`testdata/enc_*.rk`),
  - current WinRK salted encryption is readable (`testdata/enccur_*.rk`),
  - encrypted empty archives are readable,
  - `rkarc create`/`create-sfx` with `-e <cipher> -p <password>` writes
    modern WinRK v2 salted-encrypted archives using a random salt, or
    legacy unsalted-encrypted archives when `--legacy` is also given;
    both forms were verified by extracting them with the original WinRK
    executables.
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
  metadata frames across volumes.  Multi-volume SFX archives are supported too:
  volume 0 is the executable stub/volume, intermediate volumes are `.k01`,
  `.k02`, ..., and the final volume is `<base>.rk`.  Legacy, encrypted and
  multi-volume SFX archives are handled, and `--legacy` creation works with
  `-v` for plain, encrypted and SFX archives.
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
    (`src/bslegdec.c`), and legacy PPMD/PPMZ (`src/ppmdlegdec.c`) codecs for
    reading old archives, plus `src/rolzlegenc.c` for legacy metadata/data
    hash-match ROLZ streams with rep/short-match tokens, `src/bslegenc.c` for legacy BitStream LSB/MSB,
    and the PPMD/PPMZ encoder in `src/ppmdlegdec.c` (`src/ppmdlegenc.h`) for
    legacy creation.
* Creation method selector:
  `rkarc create [-m <method>] [-e <cipher> -p <password>] <archive.rk> [<file>...]`
  Methods: `store`/`0`, `pwcm`/`5`, `fpw1`..`fpw4`/`6`..`9`, `fast`/`rolz2`/`11`,
  `lz77`/`12`, `ppmd`/`ppmdj`/`14`, `rolz3`/`fast15`/`15`.  With `--legacy`,
  use `store`/`0`, `rolz`, `ppmd`/`legacy-ppmd`/`1`,
  `ppmz`/`legacy-ppmz`, `bitstream-lsb`/`3`, or `bitstream-msb`/`4`
  (`-m ppmd` means legacy PPMD when combined with `--legacy`).
  The same `-m`, `-e` and `-p` options work with `create-sfx`.
* Sample archives for the codecs are in `testdata/` and are verified by
  extracting them and comparing against `testdata/wrtest.bin`,
  `testdata/wrtest.txt`, and `testdata/dicttest.txt`. `tests/test_rkarc.py`
  also covers encryption, cipher roundtrips, SFX, empty archives, integrity
  verification (`test`) and password-source options.
* Limitations: codecs/handlers not used by the standard WinRK profiles
  (BZip2/ZIP and other legacy external handlers) are not implemented.
  Legacy WinRK 1.14 creation supports stored, ROLZ, PPMD/PPMZ and BitStream
  LSB/MSB payloads, including outer types `2`/`3`/`4` raw-text wrappers and
  side-channel formatting wrappers with fragment descriptor bytes and custom
  charset metadata.  The legacy ROLZ data encoder emits literal, hash-match,
  rep-match and short-rep tokens.  Archive modification commands rebuild
  regular `.rk` archives and SFX `.exe` wrappers (including encrypted and
  multi-volume files) through a staged extraction/recreate pass and preserve
  source format, compatible compression method, and cipher method when no
  overriding option is given.  SFX modification preserves the original stub
  and config block and rebuilds the executable wrapper around the new archive.
  Unicode paths/member names are handled through Windows wide-character
  command-line and filesystem APIs with UTF-8 internal/archive names and an
  ANSI-code-page fallback when reading legacy archives.  Higher-level
  compression profile presets (`--profile`) and size-bounded block splitting
  (`--block-size`) are supported; WinRK's content-adaptive split analyser
  heuristics beyond explicit block splitting remain outside the current
  feature set.
* Fragment CRCs use WinRK's CRC-32 variant (MSB-first polynomial 0x04C11DB7).
