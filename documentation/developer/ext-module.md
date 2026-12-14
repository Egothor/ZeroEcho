# Ext module

The `ext` module (`module zeroecho.ext`) provides integration APIs outside the
core cryptographic library. Components marked experimental carry the
stability limitations stated in their JavaDoc.

## Steganography

The public package `zeroecho.ext.integrations.stegano` exposes the
`SteganographyMethod` stream contract and four methods used by the
[image steganography CLI](../reference/image-steganography.md#choose-a-method).

| Java type | CLI method | Role |
| --- | --- | --- |
| `Sel32SteganographyMethod` | `sel-32` | Reversible grayscale embedding with in-raster recovery information |
| `IdpvoSteganographyMethod` | `i-dpvo` | Reversible grayscale embedding using a private PNG recovery chunk |
| `DwtDctSvdSteganographyMethod` | `w3` | Robust embedding for fixed 16-byte and 32-byte payloads |
| `SpatialStcSteganographyMethod` | `spatial-stc` | Non-reversible RGB embedding with an exact `capacity(InputStream)` query |

These implementations produce PNG through `embed(cover, ImageFormat.PNG, payload)`.
They borrow their input streams and return independent, in-memory streams
positioned at the first byte. The caller manages all streams. Calls may share
an implementation instance when they use distinct input streams.

An unsupported output format raises `IllegalArgumentException`. A malformed
carrier, unsupported input profile, insufficient capacity or stream failure is
reported through `IOException`. For unsupported features identified as
`UnsupportedCarrierProfileException`, use `getDiagnostic()` for an explanation
suitable for user-facing errors.

W3 uses a Java luminance transform and Reed–Solomon error correction.
The v1 frame contains the payload, a four-byte CRC and twelve parity bytes.
Embedding verifies extraction from its own PNG before returning it.

The following example embeds a binary file in a supported RGB cover and
extracts the payload. It uses fresh output paths.

```java
import java.io.InputStream;
import java.nio.file.Files;
import java.nio.file.Path;
import zeroecho.ext.integrations.stegano.ImageFormat;
import zeroecho.ext.integrations.stegano.SpatialStcSteganographyMethod;

SpatialStcSteganographyMethod method = new SpatialStcSteganographyMethod();
Path markedFile = Path.of("marked.png");

try (InputStream cover = Files.newInputStream(Path.of("image.png"));
     InputStream data = Files.newInputStream(Path.of("data.bin"));
     InputStream marked = method.embed(cover, ImageFormat.PNG, data)) {
    Files.copy(marked, markedFile);
}

try (InputStream marked = Files.newInputStream(markedFile);
     InputStream payload = method.extract(marked)) {
    Files.copy(payload, Path.of("recovered.bin"));
}
```

SEL-32 and I-DPVO additionally expose `recover(InputStream)`. The returned
`Recovery` record supplies independent `image()` and `payload()` streams. The
image stream encodes the original grayscale dimensions and sample values in
a new PNG. Use `extract(InputStream)` when only the payload is needed.

`LSBSteganographyMethod` remains an experimental Java API. It writes one bit
per visited pixel using a 32-bit length header. The visited pixels become
grayscale and the remainder is preserved by the embedding loop. The
capacity is `floor((width × height - 32) / 8)` bytes once the header fits.
Select a lossless output format such as PNG or BMP.

### Carrier assessment

`ImageCarrierAnalysis` offers three independent static operations over
caller-owned input streams. It does not modify the source images.

- `inspect(InputStream)` returns a `Structure` with the container inventory,
  profile observations and findings.
- `statistics(InputStream, Set<Statistic>)` returns the selected observations
  for each decoded channel. Pass a nonempty selection.
- `compare(InputStream, InputStream)` returns a `Comparison` with per-channel
  and aggregate errors. The inputs must have equal dimensions and use the same
  gray or RGB representation.

The [carrier assessment reference](../reference/image-steganography.md#inspect-and-compare-carriers)
describes the metrics, limits and interpretation.

## Covert JPEG EXIF channel

Package: `zeroecho.ext.integrations.covert.jpeg`

### `JpegExifEmbedder`

Stores a payload in one or more EXIF tag slots inside a JPEG file without altering
the pixel data or visible metadata.

| Property | Value |
| --- | --- |
| Carrier format | JPEG |
| Framing | Pack7 length framing spread across EXIF tag slots |
| Maximum payload | 1 MiB |
| Dependency | Apache Commons Imaging (must be on the module path) |

Because JPEG is a lossy format, the pixel data is unchanged by this technique —
only EXIF metadata slots are used.

```java
import zeroecho.ext.integrations.covert.jpeg.JpegExifEmbedder;
import zeroecho.ext.integrations.covert.jpeg.Slot;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;

JpegExifEmbedder embedder = new JpegExifEmbedder();
// setSlots must be called before embed or extract; use Slot.defaults() for standard EXIF slots.
embedder.setSlots(Slot.defaults());

// Embed: Path carrier, InputStream payload → OutputStream receives output JPEG
try (InputStream payload = new ByteArrayInputStream(
         "secret message".getBytes(StandardCharsets.UTF_8));
     OutputStream out = Files.newOutputStream(Path.of("output.jpg"))) {
    embedder.embed(Path.of("carrier.jpg"), payload, out);
}

// Extract: Path source, OutputStream receives recovered payload bytes
try (ByteArrayOutputStream buf = new ByteArrayOutputStream()) {
    embedder.extract(Path.of("output.jpg"), buf);
    byte[] recovered = buf.toByteArray();
}
```

The payload must not exceed 1 MiB. `embed` and `extract` throw `IOException` on
format errors or capacity overflow.

## Textual codec

Package: `zeroecho.ext.integrations.covert`

### `TextualCodec.Generator`

Generates pseudo-random text that matches a configurable character-frequency
distribution. This is useful for producing natural-looking cover text when hiding
data in text media.

The `Generator` is initialised with a `Map<Character, Double>` that maps characters
to their relative frequency (e.g. English letter frequencies). `getText(int length)`
produces a string of `length` characters drawn from that distribution.

!!! warning "Not thread-safe — create one `Generator` per thread"
    `Generator` carries mutable state. The built-in `ENGLISH` constant and the
    convenience field `EN` are not safe for concurrent use. Always create a new
    instance per thread or confine access.

```java
import zeroecho.ext.integrations.covert.TextualCodec;
import java.util.Map;

// Built-in English distribution — factory creates a fresh (non-shared) instance
TextualCodec.Generator gen = TextualCodec.Generator.english();
String coverText = gen.getText(256);

// Custom distribution: Map<Character, Double> (character → relative frequency)
TextualCodec.Generator custom = new TextualCodec.Generator(
    Map.of('e', 12.7, 't', 9.1, 'a', 8.2, ' ', 25.4));
String cover = custom.getText(128);
```
