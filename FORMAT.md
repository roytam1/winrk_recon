# WinRK archive format notes

This document summarizes the WinRK `.rk` container and the codecs reverse
engineered from `WinRK.exe` / `rk_english.sfx` and implemented by `rkarc`.

All multi-byte integers are little-endian unless noted otherwise.

## 1. Volume layout

A normal single-volume archive is a sequence of:

```
[13-byte volume header]
[data block frames ...]
[metadata section frames ...]
[archive directory header]
[46-byte volume footer]
```

### Volume header (13 bytes)

| Offset | Size | Value |
|---:|---:|---|
| 0 | 1 | `0xAA` |
| 1 | 4 | version? `0x00000004` |
| 5 | 4 | signature `0xDABBAD00` |
| 9 | 4 | `0x00000004` |

### Data block frames

Each data block is framed as:

```
0xA0  u32 payload_length  [payload_length bytes]  u32 payload_length
```

The payload is one of the following.

#### Stored block

```
u16 outer_type = 0x0000
raw file bytes
```

#### Generic compressed block

```
u16 outer_type = 0x0001
u8  inner_method
...
```

The remainder of the inner header depends on the method:

| Method | Name / profile | Header after outer u16 | Header size after outer u16 |
|---:|---|---|---:|
| 5 | PWCM | `u8 method=5`, `u32 mem`, stream | 5 + stream |
| 6..9 | FPW1..FPW4 | `u8 method`, `u32 mem`, stream | 5 + stream |
| 11 | Fast/ROLZ2 (mode 0, hash) | `u8 method=11`, `u32 mem`, `u8 a5`, stream | 6 + stream |
| 12 | LZ77 (mode 0, no hash) | `u8 method=12`, `u32 mem`, `u8 a5`, stream | 6 + stream |
| 14 | PPMdJ | usually wrapped by text handler, see below | |
| 15 | Fast/ROLZ3 (mode 1) | `u8 method=15`, `u32 mem`, stream (no `a5`) | 5 + stream |

For methods 6..9 the `mem` value written by WinRK profiles is normally
`0x01000000`; for methods 11/12/15 the encoded profiles use values derived
from the profile memory setting and `a5` is typically `8`.

#### Text-wrapped compressed block (outer types 2/3/4)

Text profiles using PPMdJ write an outer block whose type is one of `2`, `3`,
or `4` (`rkRK_TextDecompressHandler`):

```
u16 outer_type (2, 3 or 4)
u8  inner_method = 14
u16 packed_header
u8  flags
u32 fragment_count
... fragment descriptors / optional side streams ...
[PPMdJ arithmetic stream]
```

`packed_header`:

```
mem_bytes = ((packed_header & 0x3FF) + 1) << 20
order     = ((packed_header >> 10) & 0xF) + 1
```

For example `13 2C` (LE `0x2C13`) means 20 MB memory and model order 12.

`flags` bits observed/used:

- bit 0: compressed fragment descriptors / side-channel streams present
- bit 1: text decoding behavior
- bit 2: punctuation/text behavior
- bit 3: custom charset ranges present (parsed as ranges and used for
  custom characters / `.rkdict` dictionary lookup)

For each fragment when bit 0 is set there is a descriptor byte (high bit
indicates compressed), followed by counts/stream lengths and optional
side-channel bytes, then two auxiliary-stream byte counts. The main PPMdJ
stream follows the optional side streams. `rkarc` reads the full wrapper
layout (multi-fragment, side-channel streams, custom charsets and embedded
`.rkdict` dictionaries). Modern method-14 creation emits a single-fragment raw-text stream by default
and supports selecting outer type `2`/`3`/`4`, model memory/order, and custom
charset metadata with `--text-outer`, `--ppmd-memory`, `--ppmd-order`, and
`--charset`; the selected outer type loads the matching embedded language
dictionary. Legacy creation supports outer types `2`/`3`/`4` raw-text
wrappers with descriptor bytes and custom charset metadata
(`--legacy-text`, `--legacy-text-fragment`, `--legacy-charset`).
Side-channel stream creation (`--side-channel` / `--text-side-channel` /
`--formatting`, for both legacy `--legacy-text` wrappers and modern method
14) emits the complex formatting branch (`flags` bit 0): multiple compressed
fragments with the 16-byte descriptor and per-fragment arithmetic side
buffer, the two auxiliary stream sizes, the auxiliary EOL stream and the
auxiliary indentation stream compressed with the same inner method (raw
variant without the text flag) or raw PPMdJ for modern method 14, and the
main text token stream. The generated encoding uses host-aware formatting:
side stream A carries EOL codes, leading spaces on indented lines are moved
into side stream B, and long lines use the adaptive arithmetic formatting
branch (per-fragment LapModel/BitModel decisions for line streaming and
word-boundary anchoring) with a raw prefix/streaming segment for lines longer
than the 8-bit anchor range.
Side-channel creation also writes one container fragment record per generated
wrapper fragment (all sharing the file's block, with cumulative fragment start
offsets and per-fragment CRCs), so WinRK's block decompression driver invokes
the text handler once per wrapper fragment and advances through all of them;
both legacy 1.14 and newer WinRK containers use this fragment mapping.

### Metadata section frames

Sections use the same framing convention with distinct markers:

```
marker  u32 compressed_length  [compressed_length bytes]  u32 compressed_length
```

| Marker | Contents |
|---|---|
| `0xC2` | blocks metadata |
| `0xC4` | fragments metadata |
| `0xC6` | files metadata |

The compressed payload is a WinRK FastCompressor arithmetic stream decoded with
`mem = 0x400000`, `mode = 0`, `a5 = 8`, `has_hash = 1`.  Legacy WinRK 1.14
archives use the same framing with markers `0xA2`/`0xA4`/`0xA6` (encrypted
`0xB2`/`0xB4`/`0xB6`) whose payload is a raw legacy ROLZ stream with
`model_size = 0x200000`, over the compact big-endian metadata records
described in section 5.

#### Varint encoding

Metadata values use the WinRK variable-length integer encoding.

`varint32` (first byte determines length):

- `< 0x80`: 1 byte, value `0xxxxxxx`
- `< 0x4000`: 2 bytes, `10xxxxxx` + low 8 bits
- `< 0x200000`: 3 bytes, `110xxxxx` + 16 bits
- `< 0x10000000`: 4 bytes, `1110xxxx` + 24 bits
- otherwise: `0xF0` + 4 bytes (big-endian payload bits)

`varint64` uses the same short forms for values with high dword zero and
extends the leading-byte prefix family:

- `0xF0..0xF7`: high 3 bits in prefix, then 4 bytes of low dword
- `0xF8..0xFB`: prefix + 1 high byte + 4 low bytes
- `0xFC..0xFD`: prefix + 2 high bytes + 4 low bytes
- `0xFE`: 2-byte high prefix (1 bit) + 2 high bytes + 4 low bytes
- `0xFF`: 4 high bytes + 4 low bytes

#### Files section (`0xC6`)

In order:

1. One NUL-terminated filename string per file. `rkarc` writes member names as
   UTF-8 (ASCII names are byte-identical in every code page); when extracting
   it uses strict UTF-8 decoding first and falls back to the system ANSI code
   page for legacy archives with ANSI-encoded names.
2. One `varint32` file attribute per file (DOS attributes, archive bit
   `0x20` is normally set).
3. Four bytes per file: big-endian DOS/WinRK date word and time word:
   - date = days since 1980-01-01
   - time = seconds since midnight / 2
4. One `varint64` file size per file.

#### Fragments section (`0xC4`)

Fragment assignment is encoded as grouped runs:

```
while assigned < fragment_count:
    file_delta = varint32
    file_index = last_file_index + file_delta
    offset_inside_file = 0
    loop:
        fragment_index = varint32
        fragment_size  = varint64
        if fragment_size == 0:
            fragment covers the rest of the file
            break run
        else:
            fragment covers fragment_size bytes from offset_inside_file
            offset_inside_file += fragment_size
```

Then, in separate passes over all fragments:

1. `varint32` block-index deltas (cumulative).
2. Packed flag bytes, two fragments per byte:
   - even fragment flags = `(byte & 7) << 5`
   - odd fragment flags = `(byte & 0x38) << 2`
3. One `varint64` field (`field24`) per fragment (WinRK stores file size
   here for our created archives).
4. Four-byte `u32` little-endian CRC-32 per non-empty fragment.

#### Blocks section (`0xC2`)

1. One `varint32` field0 per block: the index of the volume containing the
   block's first frame (`0` for single-volume archives).
2. One `varint64` block offset per block, relative to that volume's
   `volume_start_offset`.

### Archive directory header (CD)

Immediately before the volume footer:

```
0xCD  u32 68  [68-byte header]  u32 68
```

68-byte header:

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 2 | creation date word |
| 2 | 2 | creation time word |
| 4 | 2 | format marker (`0x0301` modern v2, `0x0101` legacy 1.14) |
| 6 | 2 | container revision (`0x0300` modern v2, `0x0100` legacy 1.14) |
| 8 | 4 | file count |
| 12 | 4 | files section volume index |
| 16 | 8 | files section offset |
| 24 | 4 | fragment count |
| 28 | 4 | fragments section volume index |
| 32 | 8 | fragments section offset |
| 40 | 4 | block count |
| 44 | 4 | blocks section volume index |
| 48 | 8 | blocks section offset |
| 56 | 4 | flags (bit 0 = encrypted; modern archives also set `0x100`; legacy stored archives use `0` or `1`, and legacy compressed archives set codec bits such as ROLZ `0x4`, PPMD `0x8`, BitStream `0x40`) |
| 60 | 8 | total archive size (unencrypted archives) |

All section offsets are relative to `volume_start_offset`.

In an encrypted archive the header is extended immediately after the flags
field, and the `total archive size` moves to the end of the extension.  The
`u32` body length before and after the header is the full extended length:

- Legacy WinRK 1.14 (unsalted): `u8 method` (1..7), 20-byte verifier,
  `u64 total_size`; body length `89`.
- Current WinRK (salted): `u8 method | 0x80`, `keylen` bytes of random salt,
  20-byte verifier, `u64 total_size`; body length `89 + keylen`.

See "Encryption" below for the method IDs, key derivation and cipher mode.

### Volume footer (46 bytes)

| Offset | Size | Meaning |
|---:|---:|---|
| 0 | 1 | `0xAC` |
| 1 | 4 | `32` |
| 5 | 8 | `volume_start_offset` |
| 13 | 4 | volume index (0 for single volume) |
| 17 | 20 | SHA-1 volume checksum |
| 37 | 4 | `32` |
| 41 | 5 | `02 00 00 52 4B` (`..RK`) |

The trailing 9 bytes are used by readers to find the footer: read the `u32`
`32` at `EOF-9`, then step backwards `32+9` bytes from after that dword to
reach the footer start.

### Volume checksum

The 20-byte checksum is SHA-1 over the volume bytes from
`volume_start_offset` to EOF, with:

- the 20-byte footer checksum field zeroed, and
- the CD header's 8-byte `total archive size` field zeroed.

The SHA-1 digest's five 32-bit state words are stored little-endian in the
footer.

### Multi-volume archives

A multi-volume archive stores consecutive volumes in sibling files named
`<base>.k00`, `<base>.k01`, ... followed by the final archive file
`<base>.rk` (the final extension may differ for SFX).  The number of the final
volume is its zero-based `volume index` stored in the footer; intermediate
volume indices are `0..N-2`.  Each volume has its own 13-byte volume header,
its own 46-byte footer with its index and SHA-1 checksum, and its own
`volume_start_offset`.  The CD is in the final volume; its `total archive
size` is the sum of all volume file sizes.

The per-section volume-index fields in the CD (offsets `12`, `28`, `44`)
identify which volume contains the section start, and the section offset is
relative to that volume's `volume_start_offset`.  A logical data block or
metadata section can be split across consecutive volume boundaries using
frames:

```
frame = marker u8 | length u32 | payload[length] | length u32
```

- For a data block, the first frame uses `0xA0` (or `0xB0` if encrypted) and
  continuation frames in following volumes use marker `+1` (`0xA1`/`0xB1`).
- For metadata sections, the first frame uses the section marker
  (`0xC2`/`0xC4`/`0xC6`, legacy `0xA2`/`0xA4`/`0xA6`, or `+0x10` when
  encrypted) and continuation frames use marker `+1` (for example `C2 -> C3`
  or `D6 -> D7`).
- Frame chunks are concatenated across the volume boundary until the next
  frame is not the continuation marker.  Encrypted streams are split on
  16-byte block boundaries; the concatenated ciphertext is decrypted as one
  padded stream before decompression.
- The final volume can be smaller than the configured volume size or contain
  only the CD/footer if earlier volumes filled up.  Intermediate volumes end
  immediately before their 46-byte footer.

For a multi-volume SFX archive, volume 0 is the executable `<base>.exe`
containing the SFX stub, config block and a volume header at
`volume_start_offset`; if the configured volume size cannot fit frames after
the stub, volume 0 may contain only its header and footer.  Intermediate
volumes after it are named `<base>.k01`, `<base>.k02`, ... (index 0 is the
`.exe`), and the final volume is `<base>.rk`.  The first block record can
still use volume `0`/offset `13` even when its actual first frame starts in
volume `1` because the executable volume had no data space; readers skip an
empty leading volume when locating such a block.

## 2. Encryption

Encrypted archives are supported in both the legacy WinRK 1.14 unsalted form
and the current salted form.  When CD flag bit 0 is set, every data block and
every metadata section payload is encrypted with a 128-bit block cipher in
ECB mode.  The frame's stated length is the ciphertext length; the plaintext
is zero-padded to a multiple of 16 bytes before encryption (so the ciphertext
length is also a multiple of 16).  Decoders use the stored file/output sizes
and internal stream framing, ignoring the trailing zero padding.

Encrypted frames use marker `plain_marker | 0x10`:

| Frame | Plain marker(s) | Encrypted marker(s) |
|---|---|---|
| Data block | `0xA0` | `0xB0` |
| Blocks metadata | `0xC2` (legacy `0xA2`) | `0xD2` (legacy `0xB2`) |
| Fragments metadata | `0xC4` (legacy `0xA4`) | `0xD4` (legacy `0xB4`) |
| Files metadata | `0xC6` (legacy `0xA6`) | `0xD6` (legacy `0xB6`) |

Cipher method IDs and key lengths (all have a 16-byte block size):

| ID | Cipher | Key bytes |
|---:|---|---:|
| 1 | Square | 16 |
| 2 | Rijndael/AES-128 | 16 |
| 3 | Rijndael/AES-192 | 24 |
| 4 | Rijndael/AES-256 | 32 |
| 5 | Twofish-128 | 16 |
| 6 | Twofish-192 | 24 |
| 7 | Twofish-256 | 32 |

### Password conversion and key derivation

The password is converted to little-endian UTF-16 (`UTF-16LE`) bytes without
a terminator and hashed with SHA-256.  On Windows the tool converts its
password string to UTF-16 before hashing: ANSI command-line/file input uses
the system code page, while UTF-8 options, BOM-marked password files, and
Unicode console prompts decode explicitly to UTF-16.  Then 20,000 further
SHA-256 rounds are performed:

- Legacy WinRK 1.14 (unsalted, method byte 1..7):
  `H = SHA256(UTF16LE(password))`; repeat 20000 times `H = SHA256(H)`.
- Current WinRK (salted, method byte `0x80 | id`):
  `H = SHA256(UTF16LE(password))`; repeat 20000 times
  `H = SHA256(H || salt)`, where `salt` is `keylen` bytes read from the CD
  extension.

The cipher key is the first `keylen` bytes of the final `H`.

### Password verifier

WinRK stores a 20-byte verifier in the CD extension.  Start with
`SHA1(key)` using WinRK's raw SHA-1 output convention: the five standard SHA-1
state words written as little-endian bytes (equivalent to swapping each
4-byte word of the standard big-endian SHA-1 digest).  Then repeat 10,000
times `value = SHA1_raw(value)` over the 20-byte value.  The resulting 20
bytes must equal the stored verifier; otherwise the password is rejected.

## 3. CRC-32

Fragment CRCs use WinRK's CRC-32 variant:

- MSB-first bit processing
- polynomial `0x04C11DB7`
- initial value `0xFFFFFFFF`
- final XOR `0xFFFFFFFF`

Stored as a little-endian `u32` in the fragments metadata.

## 4. Self-extracting archive (SFX) wrapper

An SFX file is a Windows PE stub executable followed by:

```
[PE stub]
[varint32 config_length][config bytes]
[WinRK volume]
```

The stub is `rk_english.sfx` for this archive format. Its config block starts
at the PE overlay (the first byte after the maximum end of all PE sections).

`config bytes`:

```
u8 flags
NUL-terminated destination directory string (default "." or absolute path)
NUL-terminated post-extraction command string (may be empty)
```

Flags:

- bit 0: overwrite existing files
- bit 1: extract full pathnames
- bit 2: auto-start extraction

In an SFX:

- `volume_start_offset` in the footer is the absolute file offset of the
  volume header (`0xAA`).
- All CD section offsets and block offsets remain relative to
  `volume_start_offset`.
- The SHA-1 volume checksum covers only the volume bytes starting at
  `volume_start_offset`.

## 5. Codecs and compression

### Fast / LZ77 family (methods 11, 12, 15)

The Fast codec is an adaptive arithmetic coder using 11-bit probabilities
(2048 scale) and a ring history buffer with sliding window. Its decoded token
stream supports literal bytes, cached one-byte matches, recent-distance
matches, hash-chain matches, and predictor residuals. The block header selects:

- method 11: mode 0, hash history enabled
- method 12: mode 0, no hash history
- method 15: mode 1 with a separate adaptive secondary context model

Metadata sections always use mode 0 with `mem=0x400000`, `a5=8`, and hash
enabled.

### FPW (methods 6..9 / FPW1..FPW4)

FPW uses an arithmetic-coded LZ/context model with:

- literal tokens,
- context-history match tokens,
- cached repeat-distance match tokens,
- separate model profiles selected by method number 6..9.

The `mem` field in the block header configures model/history sizing; the
WinRK profiles tested use `0x01000000`.

### PWCM (method 5)

PWCM is a context-mixing model with match-aware context/hash predictors. It
does not use a separate byte-oriented LZ token stream; match prediction is
folded into the bit probabilities of the arithmetic coder. The block header
contains method `5` and a `u32` memory parameter.

### PPMdJ + text handler (method 14, outer block 2/3/4)

PPMdJ is an adaptive PPM-style symbol model (context orders up to the order
stored in the compact header) with range coding and exclusion. Its compressed
stream ends with WinRK's end-of-stream escape symbol (encoded as an escape at
the root context) before the arithmetic coder flush, so both `rkarc` and the
original WinRK decoder terminate cleanly. For text profiles it is wrapped by
the WinRK text handler. The wrapper stores fragment metadata, optional
side-channel formatting streams, and the main PPMdJ arithmetic stream.
External `.rkdict` dictionaries and custom charsets are supported; dictionary
lookup checks the explicit directory set by `ppmd_text_set_dict_dir`,
`RKARC_DICT_DIR`, the current directory, and the executable directory.
Method-14 creation supports configurable model memory/order and text wrapper
outer type `2`/`3`/`4`; the packed header uses 1 MiB memory units and order
`1..16`, while the selection of matching `.rkdict` / default custom charset
follows the outer type.

### Legacy WinRK 1.14 codecs and container (read/write support)

WinRK 1.14 (`orig/WinRK114.exe`) writes archives with:

- metadata section markers `0xA2`/`0xA4`/`0xA6` instead of
  `0xC2`/`0xC4`/`0xC6`;
- legacy metadata sections compressed with the raw ROLZ stream codec
  (`model_size = 0x00200000`);
- legacy metadata records encoded as minimal big-endian byte fields rather
  than varints;
- data blocks using either the generic outer type `1` (binary/non-text
  fragments) or the text-handler outer wrapper type `2` (with extra outer
  types `3`/`4` possible), and an inner codec method byte.

Legacy inner method headers after the method byte:

| Method | Variant | Header |
|---:|---|---|
| 0 | ROLZ (`rolz` / `fast`) | `u32 model_size` LE, then flags/wrapper or raw stream |
| 1 | PPMD (`ppmd`) / PPMZ (`ppmz`) | `u32 model_size` LE, `u8 variant` (`6` PPMD, `7` PPMZ), `u8`, `u8 ppm_order`, `u8`, then flags/wrapper or raw stream |
| 3 | BitStream LSB | `u8 bit_stream_order` |
| 4 | BitStream MSB | `u8 bit_stream_order` |
| 14 | PPMdJ (newer text wrapper) | compact packed header `u16` (memory/order), then flags/wrapper |

Outer type `2`/`3`/`4` wrapper records have the same fragment descriptor and
side-channel layout documented for method 14. `flags` bit 0 selects side
streams (`u32 stream_count[2]` plus zero or more auxiliary streams encoded
with the same codec), bit 1 text/punctuation behavior, bit 2 punctuation,
and bit 3 custom charset ranges. Auxiliary streams are decoded for their
declared output byte counts; their consumed input bytes locate the main
stream. The codec output is a WinRK text-token stream which must be passed
through the text handler transform (`flags`) to produce the original file
bytes.

`rkarc` reads legacy archives if the corresponding codec is implemented:
legacy ROLZ (`src/rolzlegdec.c`), legacy BitStream LSB/MSB
(`src/bslegdec.c`), and legacy PPMD/PPMZ (`src/ppmdlegdec.c`) are decoded and
verified against samples in `testdata/legacy_*.rk`.

Legacy creation is enabled with `--legacy` (or `--format legacy`/`winrk114`)
on `create` or `create-sfx`.  It writes the WinRK 1.14 container:

- File data can be stored in outer type `0` blocks (`00 00` + raw bytes),
  or compressed with the legacy payload methods `rkarc` supports: ROLZ
  (`-m rolz`, method 0), PPMD/PPMZ (`-m ppmd`/`legacy-ppmd`/`1` or
  `-m ppmz`/`legacy-ppmz`, method 1), BitStream LSB (`-m bitstream-lsb`/`3`,
  method 3), and BitStream MSB (`-m bitstream-msb`/`4`, method 4).
  These use generic outer type `1` blocks with the legacy method headers:
  ROLZ writes `u8 0`, `u32 model_size = 0x200000`, then the stream from
  `src/rolzlegenc.c` (literal, hash-match, rep-match and short-rep tokens);
  PPMD/PPMZ writes `u8 1`,
  `u32 model_size = 0x02000000`, `u32 hf = (16 << 16) | variant`
  (`variant = 6` PPMD or `7` PPMZ), then the adaptive PPMD/PPMZ stream
  from `src/ppmdlegdec.c` (`src/ppmdlegenc.h`); generic streams use
  `flags = variant`, while the text-wrapper main stream adds `0x10` to
  suppress its text-mode heuristic.  BitStream writes `u8 3/4`,
  `u8 order = 20`, then the adaptive bit-context/match-model stream from
  `src/bslegenc.c`.  All methods may be encrypted with the
  legacy unsalted KDF/ECB zero padding.
- With `--legacy-text <2|3|4>` (aliases `--text-outer`), compressed
  payloads can instead use a legacy text-wrapper header:
  `u16 outer = 2/3/4`, the same inner method byte and method header as above,
  then `u8 flags` (`0x02` text behavior plus `0x08` when custom charset
  metadata is present), `u32 fragment_count` LE, one descriptor byte per
  fragment (`--legacy-text-fragment`, `0x00` or `0x80`), optional custom
  charset range pairs (`--legacy-charset`, inclusive hex ranges encoded as
  `(start, end+1)`, with `end=0xFF` encoded as `(start, 0)` and terminated by
  a `0` range byte otherwise), and finally the codec stream over WinRK
  text-handler token bytes (`src/ppmdjdec.c`'s `winrk_text_encode_tokens`).
  Outer types select the original English/German/Russian text encoding
  tables; flag bit 3 enables custom charset/dictionary encoding.  Complex
  side-channel formatting streams (wrapper flags bit 0) can also be created
  with `--side-channel` using automatically generated fragments and matching
  container fragment records.  Custom charset ranges that overlap normal
  text-class letters are handled by escaping affected words as literal
  text-handler bytes when their encoded form would collide with custom
  charset symbols.
- Metadata sections use markers `0xA2`/`0xA4`/`0xA6` (encrypted
  `0xB2`/`0xB4`/`0xB6`) carrying the compact big-endian records above,
  compressed with raw legacy ROLZ streams.  `src/rolzlegenc.c` implements the
  original ROLZ token codec (same arithmetic coder, adaptive models, literal
  tree, rolling hash table, and match/rep/short-rep tokens) at
  `model_size = 0x200000`; it decodes in both `rkarc` and WinRK 1.14.
- The CD header uses revision bytes `0x0101`/`0x0100`; codec flags are
  `0x4` for ROLZ data, `0x8` for PPMD/PPMZ data, `0x40` for BitStream data,
  `0` for stored data when not encrypted, and bit 0 is added for encryption.
  Encrypted CD extensions use the unsalted layout (method byte `1..7`,
  20-byte verifier, `u64` total archive size), not the modern `0x80 | method`
  salted layout.
- Stored and compressed fragment records write the fragment size in the
  `field24` slot and the real WinRK CRC-32; the block, fragment and file
  fields shrink to the minimum big-endian widths needed for the value.
- Higher-level compression profiles are exposed by `rkarc` as CLI presets
  (`store`, `fast`, `normal`, `high`, `max`) selecting the method and
  method-14 memory/order defaults described above; the container carries no
  profile field.  `--block-size` splits an input file into consecutive
  fragments, each compressed as its own data block (or wrapper-fragment
  group) and referenced by explicit block/fragment metadata; block and
  fragment counts in the CD header then exceed the file count.  This uses
  the existing multi-block/multi-fragment layout and is compatible with
  modern and legacy containers, encryption, multi-volume splitting, SFX
  wrappers and staged modification/rebuild.
- `append`, `update`, `delete` and `rename` operate on regular final `.rk`
  files and SFX `.exe` volume-0 files by extracting all members into a
  temporary staging directory, applying the changes, and rebuilding the
  archive with the existing legacy or modern writer.  The source container
  format is preserved unless `--format`/`--legacy` is supplied; a compatible
  source compression method and the source encryption method/password are
  preserved automatically when no overriding `-m`/`-e` option is given.
  Temporary rebuilt volumes are committed over the destination and stale
  `.kNN` siblings are removed.
- For SFX in-place modification, the original bytes from the beginning of the
  executable through the SFX config block (up to the volume header at the
  old footer `volume_start_offset`) are copied verbatim as the new SFX prefix;
  the rebuild does not append a duplicate config block.  Single-volume SFX
  remains a single `.exe` unless `-v` requests a multi-volume layout;
  multi-volume SFX uses `<base>.exe` plus `<base>.k01...<base>.rk` and can also
  be modified through its final `.rk` path.  Omitting `-v` contracts a
  multi-volume SFX back to a single `.exe` and removes stale sibling volumes.
- `repack` / `repair` performs the same staged extraction/recreate pass without
  member changes; `convert` writes to a separate destination archive (and can
  read SFX or multi-volume sources).
- SFX wrappers and multi-volume splitting (`.k00`, `.k01`, ..., `.rk`;
  multi-volume SFX using `<name>`, `<name>.k01`, ..., `<name>.rk`) use the
  same framing and volume rules as modern archives.  Multi-volume SFX
  discovery accepts any volume-0 filename whose `.rk` sibling is the final
  volume.

Legacy payload compression methods `0` (ROLZ), `1` (PPMD/PPMZ), `3`/`4`
(BitStream) can all be read and written.  The legacy PPMD/PPMZ encoder
shares the original model implementation and arithmetic coder in
`src/ppmdlegdec.c`; its streams and flags match original WinRK 1.14 output.
The legacy ROLZ data encoder emits literal, hash-match, rep-match and
short-rep tokens.

## 6. `rkarc` implementation notes

- `src/rkarc.c`: container parsing/writing, metadata, CRC/SHA-1, CLI and
  password-source options.
- Regression tests: `tests/test_rkarc.py` (run with `mingw32-make test`).
- `src/rkcrypt.c`: SHA-256/SHA-1, WinRK legacy/salted KDFs, password
  verifier, cipher dispatch and zero-padded ECB helpers.
- `src/aes_cipher.c`: AES/Rijndael-128/192/256 block cipher.
- `src/square_cipher.c`: WinRK Square block cipher (method 1).
- `src/twofish_cipher.c`: Twofish-128/192/256 block cipher.
- `src/fastdec.c`: FastDecompressor mode 0/1, streaming decoder, metadata
  FastCompressor and Fast helper encoder.
- `src/fastenc.c`: real match-finding Fast compressor for methods 11/12/15.
- `src/fpwdec.c`: FPW decompressor and match-finding compressor (methods 6..9).
- `src/pwcmdec.c`: PWCM decompressor and context-mixing compressor (method 5).
- `src/ppmdjdec.c`: PPMdJ model + WinRK text-handler decompressor, rkdict
  loading, text transform and adaptive PPM model compressor (method 14), plus
  the generic text-wrapper stream driver shared by legacy codecs and the
  text-token encoder `winrk_text_encode_tokens` used for legacy outer types
  2/3/4 wrapper creation.
- `src/rolzlegdec.c`: legacy WinRK 1.14 ROLZ decoder (method 0 and legacy
  metadata sections).
- `src/rolzlegenc.c`: legacy ROLZ encoder with rolling hash matches and
  literal tokens, used for WinRK 1.14 metadata and data streams.
- `src/bslegdec.c`: legacy WinRK 1.14 BitStream LSB/MSB decoders (methods 3/4).
- `src/bslegenc.c` / `src/bsleg_tables.h`: matching BitStream LSB/MSB
  encoder for legacy creation.
- `src/ppmdlegdec.c`: legacy WinRK 1.14 PPMD and PPMZ decoder and shared
  model/encoder (`src/ppmdlegenc.h`, used for legacy creation).
- `testdata/`: WinRK-created method samples (`method05.rk` through
  `method14.rk`), legacy samples (`legacy_rolz.rk`, `legacy_ppmd.rk`,
  `legacy_ppmz.rk`, `legacy_bslsb.rk`, `legacy_bsmsb.rk`,
  `legacy_store.rk`), encrypted legacy samples (`enc_square.rk`,
  `enc_rijndael*.rk`, `enc_twofish*.rk`), encrypted current salted samples
  (`enccur_square.rk`, `enccur_rijndael*.rk`, `enccur_twofish*.rk`),
  multi-volume samples (`multi_plain.k00`...`multi_plain.rk` and
  `multi_enc.k00`...`multi_enc.rk`), all encrypted samples using password
  `testpass`, and expected raw files (`wrtest.bin`, `wrtest.txt`,
  `dicttest.txt`).
