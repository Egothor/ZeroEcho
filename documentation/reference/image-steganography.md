# Image steganography and carrier assessment

ZeroEcho embeds opaque binary payloads in images and extracts them using the
marked carrier and the same method identifier. The image commands ship in the
main application distribution. Replace the former `zeroecho-stegano` prefix
with `zeroecho stegano` and keep the subcommand and its options. The
[EXIF-based JPEG covert channel](../developer/ext-module.md#covert-jpeg-exif-channel)
is a separate feature under `zeroecho covert`.

From the repository root, build and run the installed application on JDK 25.

```bash
./gradlew :app:installDist
export PATH="$PWD/app/build/install/app/bin:$PATH"
zeroecho stegano
zeroecho stegano list
zeroecho stegano info --method spatial-stc
zeroecho stegano embed --help
zeroecho stegano version
```

## Choose a method

All four methods write PNG on embedding. The axis limits apply independently
to width and height, including rectangular and odd-sized images within the
supported profile.

| Method ID | Supported input | Payload and handling requirements |
| --- | --- | --- |
| `sel-32` | Opaque 8-bit grayscale PNG, 2–1024 pixels per axis, up to 8 MiB encoded | Variable capacity depends on image samples and recovery overhead. Keep dimensions and all marked samples. Recovery information is carried in the raster. |
| `i-dpvo` | Opaque 8-bit grayscale PNG, 3–1024 pixels per axis, up to 8 MiB encoded | Variable capacity depends on image samples and up to three embedding cycles. Keep dimensions, marked samples and the private `idPV` chunk immediately after IHDR. Generic PNG reserialization or metadata removal can strip this chunk. |
| `w3` | Opaque 8-bit gray or sRGB PNG or JPEG with no explicit ICC profile, 256–2560 pixels per axis, up to 3,686,400 pixels and 16 MiB encoded. PNG must be noninterlaced without transparency, animation or optional palettes. JPEG may be baseline or progressive. | Exactly 16 or 32 bytes. Embedding rejects unsuitable covers. Tested transformations include same-size JDK JPEG recompression at quality settings 0.85 and 0.75, sample-preserving PNG reserialization and sample-preserving metadata removal. Cropping, resizing, rotation and arbitrary JPEG settings or encoders are outside the qualified conditions. Tile-scale luminance patterns can be visible in smooth areas. |
| `spatial-stc` | Opaque noninterlaced 8-bit RGB PNG without animation, ICC, cICP or trailing data, 256–1024 pixels per axis, up to 16 MiB encoded | Exact capacity is the lesser of 16,384 and `floor(pixels / 48) - 16` bytes. Only green samples may change, by one level. Keep all marked samples. JPEG recompression and other sample-changing transforms are outside the supported profile. |

Payloads are recovered byte for byte from valid carriers within the method's
supported conditions. SEL-32 and I-DPVO also offer optional original-sample
recovery through their [Java APIs](../developer/ext-module.md#steganography).
The recovered image is a newly encoded PNG whose bytes and metadata may
differ from the original file. The CLI exposes payload extraction.

The commands apply no encryption, decryption or authentication. Visual
distortion scores measure sample changes. They do not establish statistical
undetectability or recovery after a transformation.

## Command syntax

Prepend `zeroecho stegano` to each command. Supply an explicit method ID for
each embedding, extraction or capacity operation.

| Command and required options | Optional arguments |
| --- | --- |
| `list` | `--json` |
| `info --method ID` | `--json` |
| `embed --method ID --carrier PATH --payload PATH --output PATH` | `--force` |
| `extract --method ID --carrier PATH --output PATH` | `--force` |
| `capacity --method ID` | `--carrier PATH` required for Spatial STC only, `--json` |
| `inspect --carrier PATH` | `--json` |
| `statistics --carrier PATH` | `--features LIST`, `--json` |
| `compare --reference PATH --modified PATH` | `--json` |
| `help` | A command name for detailed usage |
| `version` | Also available as `zeroecho stegano --version` |

For capacity, Spatial STC validates the specified carrier and reports
`kind: exact` and `maxPayloadBytes`. W3 reports `kind: fixed` and lists the
two permitted sizes without validating a carrier. SEL-32 and I-DPVO return
`kind: unsupported` because capacity depends on the cover samples.

## Embed and extract a binary file

Use a supported RGB PNG as `image.png` and a binary file as `data.bin`. The
capacity result gives the maximum number of payload bytes for that image.

```bash
zeroecho stegano capacity --method spatial-stc --carrier image.png --json
zeroecho stegano embed --method spatial-stc --carrier image.png --payload data.bin --output marked.png
zeroecho stegano extract --method spatial-stc --carrier marked.png --output recovered.bin
cmp data.bin recovered.bin
```

Use `-` for stdin at one input per command and for stdout at a binary
destination. Diagnostics go to stderr. Binary commands emit no status text
to stdout. Quote paths containing spaces. Prefix a filename beginning with
`--` with `./`.

```bash
zeroecho stegano embed --method spatial-stc --carrier image.png --payload - --output streamed.png < data.bin
zeroecho stegano extract --method spatial-stc --carrier - --output - < streamed.png > recovered-stream.bin
cmp data.bin recovered-stream.bin
```

The CLI refuses to overwrite an existing destination by default. It rejects
output paths that alias an input and existing symlink destinations.
Use `--force` to replace a regular file. The output parent directory must
already exist. The CLI stages file output in a temporary sibling of at most
16 MiB. Exclusive publication requires filesystem hard links, and replacement
requires a same-directory atomic move. Filesystems that cannot meet those
guarantees return an I/O failure. A downstream stdout failure can leave a
partial stream. Shell redirection applies its own overwrite policy.

## Inspect and compare carriers

These commands read PNG or JPEG without modifying the inputs. They also work
on images produced outside ZeroEcho.

```bash
zeroecho stegano inspect --carrier marked.png --json
zeroecho stegano statistics --carrier marked.png --features entropy,moments --json
zeroecho stegano compare --reference image.png --modified marked.png --json
```

- **`inspect`** reports physical PNG chunks or JPEG markers, dimensions,
  profile support and structural findings. For example, it checks PNG CRCs
  and reports trailing data. A recognized structurally malformed input can
  produce a report on stdout and still exit with status 6. PNG validation
  can decompress scanlines within bounds to check image-data framing.
  Inspection does not construct an image raster. An unusual private chunk
  alone does not establish that an image contains a hidden payload.
- **`statistics`** accepts a comma-separated selection from `histogram`,
  `moments`, `entropy`, `horizontal-correlation` and `lsb-pairs`. By default
  it computes all five. Results include per-channel observations such as
  empirical entropy in bits per sample and even/odd histogram balance.
  The paired-bin chi-square value is descriptive and has no calibrated
  detection threshold. Constant inputs can have undefined correlation.
- **`compare`** requires equal dimensions and the same gray or RGB
  representation. It compares aligned decoded samples without orientation
  adjustment or registration. Results include per-channel and aggregate MSE,
  MAE, PSNR, maximum absolute deviation and changed-sample proportion.
  MSE and MAE are the mean squared and mean absolute differences. PSNR
  uses a peak sample value of 255. The aggregate weights all samples equally.

Each input is limited to 16 MiB. The structural inventory is limited to
16,384 elements and 256 scans per JPEG. Numerical analysis is limited to
2560 pixels per axis, 3,686,400 pixels and a JPEG work budget of 96 million
declared pixels times scan count. It accepts noninterlaced opaque 8-bit gray
or RGB PNG without ICC or cICP and single-frame 8-bit baseline or progressive
JPEG without an explicit ICC profile. Numerical analysis requires a carrier
without trailing bytes. The PNG measurements use stored levels without gamma
or chromaticity adjustment. JPEG measurements use the decoded gray or sRGB
samples.

Use `--json` on informational and analytical commands for one UTF-8 JSON
object followed by a newline. Unavailable statistics are `null`.
For identical compared samples, `psnrDb` is `null` and `identical` is
`true`, representing positive infinite PSNR.

## Exit codes

| Code | Meaning |
| --- | --- |
| 0 | Success or requested help |
| 2 | Invalid command-line arguments |
| 3 | Input or output failure, including a protected destination |
| 4 | Unsupported method, carrier profile or operation, or an explicitly identified resource limit |
| 5 | Insufficient capacity or unsupported payload length |
| 6 | Malformed carrier |
| 7 | No acceptable payload extracted |
| 8 | Unexpected internal failure |

For status 4, diagnostics identify the unsupported profile feature when the
method can determine it, such as an alpha channel, indexed color, an explicit
ICC profile or dimensions outside the accepted range. For status 5, use the
reported payload restriction or run `capacity` for Spatial STC's byte limit.

A combined signature or framing rejection can be classified as malformed.
When a PNG or JPEG fails structural validation, run `inspect` to see any
findings the container parser can report. Once the container is accepted,
invalid or missing payload state is classified as failed extraction.
