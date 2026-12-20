/* *****************************************************************************
 * Copyright (C) 2026, Leo Galambos
 * All rights reserved.
 *
 * Redistribution and use in source and binary forms, with or without modification,
 * are permitted provided that the following conditions are met:
 *
 * 1. Redistributions of source code must retain the above copyright notice, this
 *    list of conditions and the following disclaimer.
 *
 * 2. Redistributions in binary form must reproduce the above copyright notice,
 *    this list of conditions and the following disclaimer in the documentation
 *    and/or other materials provided with the distribution.
 *
 * 3. All advertising materials mentioning features or use of this software must
 *    display the following acknowledgement:
 *    This product includes software developed by the Egothor project.
 *
 * 4. Neither the name of the copyright holder nor the names of its contributors
 *    may be used to endorse or promote products derived from this software without
 *    specific prior written permission.
 *
 * THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS "AS IS" AND
 * ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT LIMITED TO, THE IMPLIED
 * WARRANTIES OF MERCHANTABILITY AND FITNESS FOR A PARTICULAR PURPOSE ARE
 * DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT HOLDER OR CONTRIBUTORS BE LIABLE FOR
 * ANY DIRECT, INDIRECT, INCIDENTAL, SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES
 * (INCLUDING, BUT NOT LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES;
 * LOSS OF USE, DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON
 * ANY THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
 * (INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE OF THIS
 * SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
 ******************************************************************************/
package zeroecho.ext.integrations.stegano;

import java.awt.image.BufferedImage;
import java.awt.image.Raster;
import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Objects;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.ImageInputStreamImpl;
import javax.imageio.stream.MemoryCacheImageOutputStream;

/**
 * Validates encoded W3 carriers before decoding and converts their samples to
 * and from the luminance plane. The owned-buffer paths may reuse encoded
 * storage after decoding to bound the number of full-size buffers.
 */
final class DwtDctSvdImage { // NOPMD - Image framing and profile validation enforce format-dependent bounds and reject damaged input.
    private static final int JPEG_START_SCAN = 0xDA;
    private static final int MIN_JPEG_SEGMENT_REMAINDER = 3;
    /** Maximum encoded carrier length in bytes, independent of the decoded pixel limit. */
    /* package */ static final int MAX_FILE = 16 * 1024 * 1024;
    private static final int STRENGTH = 64;
    private static final int MIN = 256;
    private static final int MAX = 2560;
    private static final long MAX_PIXELS = 3_686_400;
    private static final byte[] PNG = {(byte) 0x89, 'P', 'N', 'G', 13, 10, 26, 10};
    private static final byte[] JPEG_ICC = "ICC_PROFILE\0".getBytes(StandardCharsets.US_ASCII);
    private static final int IHDR = 0x49484452;
    private static final int IDAT = 0x49444154;
    private static final int IEND = 0x49454E44;
    private static final int CHUNK_OVERHEAD = 12;

    private DwtDctSvdImage() {}

    /**
     * Marks a carrier while leaving the supplied encoded bytes intact.
     *
     * @param encoded complete supported PNG or JPEG
     * @param bits nonempty frame bit sequence, at most the available tile count
     * @return new array of marked PNG bytes
     * @throws IOException if the carrier is malformed or unsupported or PNG encoding fails
     * @throws IllegalArgumentException if the frame length exceeds the available tiles or is zero
     */
    /* package */ static byte[] mark(byte[] encoded, boolean... bits) throws IOException {
        EncodedImage marked = markOwned(new EncodedImage(encoded.clone(), encoded.length), bits);
        return Arrays.copyOf(marked.bytes(), marked.length());
    }

    /**
     * Reads an encoded carrier into operation-owned memory before format validation.
     *
     * @param source caller-owned input stream, which remains open
     * @return owned buffer and its valid encoded length
     * @throws IOException if the input exceeds the encoded bound, stalls or cannot be read
     */
    /* package */ static EncodedImage readOwned(InputStream source) throws IOException {
        try (ImageBuffer input = new ImageBuffer()) {
            RdhIo.readBounded(source, MAX_FILE, "DWT-DCT-SVD carrier exceeds its encoded size limit", input);
            return input.image();
        }
    }

    /**
     * Marks a supported carrier, allowing its encoded storage to be overwritten.
     *
     * @param encoded exclusive input buffer, which the caller relinquishes
     * @param bits nonempty frame bit sequence, at most the available tile count
     * @return owned buffer containing the marked PNG and its encoded length
     * @throws IOException if the carrier is malformed or unsupported or PNG encoding fails
     * @throws IllegalArgumentException if the frame length exceeds the available tiles or is zero
     */
    /* package */ static EncodedImage markOwned(EncodedImage encoded, boolean... bits) throws IOException {
        BufferedImage input = read(encoded.bytes(), encoded.length(), true);
        int width = input.getWidth();
        int height = input.getHeight();
        byte[] marked = luminance(input);
        W3Luminance.embed(marked, width, height, bits, STRENGTH);
        BufferedImage result = restoreColors(input, marked);
        // The reader is closed and the private input bytes are no longer needed.
        try (ImageBuffer encodedPng = new ImageBuffer(encoded.bytes())) {
            try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(encodedPng)) {
                if (!ImageIO.write(result, "png", output)) {
                    throw new IOException("No PNG writer is available");
                }
            }
            return encodedPng.image();
        }
    }

    /**
     * Reads the tile decisions without modifying the caller's encoded bytes.
     *
     * @param encoded complete supported PNG or JPEG
     * @return raw decisions in raster order before repetition voting
     * @throws IOException if the carrier is malformed, unsupported or cannot be decoded
     */
    /* package */ static boolean[] decisions(byte[] encoded) throws IOException {
        return decisions(read(encoded, encoded.length, false));
    }

    /**
     * Reads the tile decisions, allowing in-place compaction of discarded ancillary PNG chunks.
     *
     * @param encoded exclusively owned buffer and its valid encoded length
     * @return raw decisions in raster order before repetition voting
     * @throws IOException if the carrier is malformed, unsupported or cannot be decoded
     */
    /* package */ static boolean[] decisions(EncodedImage encoded) throws IOException {
        return decisions(read(encoded.bytes(), encoded.length(), true));
    }

    private static boolean[] decisions(BufferedImage input) {
        return W3Luminance.read(luminance(input), input.getWidth(), input.getHeight(), STRENGTH);
    }

    private static BufferedImage read(byte[] encoded, int length, boolean owned) throws IOException {
        if (length < PNG.length || length > MAX_FILE) {
            throw new IOException("Invalid DWT-DCT-SVD encoded image length");
        }
        boolean png = Arrays.equals(encoded, 0, PNG.length, PNG, 0, PNG.length);
        EncodedImage rasterInput;
        if (png) {
            rasterInput = pngRaster(encoded, length, owned);
        } else {
            checkJpeg(encoded, length);
            rasterInput = new EncodedImage(encoded, length);
        }
        Iterator<ImageReader> readers = ImageIO.getImageReadersByFormatName(png ? "png" : "jpeg");
        if (!readers.hasNext()) {
            throw new IOException("No DWT-DCT-SVD image reader is available");
        }
        ImageReader reader = readers.next();
        boolean[] warned = {false};
        reader.addIIOReadWarningListener((source, message) -> warned[0] = true);
        try (ArrayImageInput input = new ArrayImageInput(rasterInput)) {
            reader.setInput(input, true, true);
            checkDimensions(reader.getWidth(0), reader.getHeight(0));
            BufferedImage image = reader.read(0);
            if (warned[0]) {
                throw new IOException("Invalid DWT-DCT-SVD image data");
            }
            checkSamples(image);
            return image;
        } finally {
            reader.dispose();
        }
    }

    private static EncodedImage pngRaster(byte[] png, int encodedLength, boolean owned) throws IOException { // NOPMD - Image framing and profile validation enforce format-dependent bounds and reject damaged input.
        ByteBuffer fields = ByteBuffer.wrap(png, 0, encodedLength);
        if (encodedLength < 33 || fields.getInt(8) != 13 || fields.getInt(12) != IHDR) {
            throw new IOException("Invalid PNG header");
        }
        int width = fields.getInt(16);
        int height = fields.getInt(20);
        checkDimensions(width, height);
        int colorType = Byte.toUnsignedInt(png[25]);
        String profile = "DWT-DCT-SVD requires noninterlaced 8-bit grayscale or RGB PNG";
        if (colorType != 0 && colorType != 2) {
            throw new UnsupportedCarrierProfileException(profile,
                    "The PNG uses " + PngCarrierInspection.colorDescription(colorType)
                            + ". W3 requires grayscale or RGB samples without transparency.");
        }
        if (png[24] != Byte.SIZE) {
            throw new UnsupportedCarrierProfileException(profile,
                    "The PNG has " + Byte.toUnsignedInt(png[24]) + "-bit samples. W3 requires 8-bit samples.");
        }
        if (png[26] != 0 || png[27] != 0 || png[28] != 0) {
            String issue = png[28] == 1
                    ? "The PNG is Adam7-interlaced. W3 requires a noninterlaced PNG."
                    : "The PNG header declares an unsupported compression, filter or interlace method.";
            throw new UnsupportedCarrierProfileException(profile, issue);
        }
        int expectedBytes = (width * (colorType == 0 ? 1 : 3) + 1) * height;
        int rasterLength = PNG.length;
        CRC32 crc = new CRC32();
        byte[] scratch = new byte[8192];
        boolean hasData = false;
        boolean afterData = false;
        try (Inflater inflater = new Inflater()) {
            int offset = PNG.length;
            while (encodedLength - offset >= CHUNK_OVERHEAD) {
                int length = fields.getInt(offset);
                if (length < 0 || length > encodedLength - offset - CHUNK_OVERHEAD) {
                    throw new IOException("Invalid PNG chunk length");
                }
                int type = fields.getInt(offset + 4);
                int next = offset + length + CHUNK_OVERHEAD;
                checkChunkName(png, offset + 4);
                crc.reset();
                crc.update(png, offset + 4, length + Integer.BYTES);
                if (crc.getValue() != Integer.toUnsignedLong(fields.getInt(next - Integer.BYTES))) {
                    throw new IOException("Invalid PNG chunk CRC");
                }
                if (type == IHDR && offset == PNG.length) {
                    rasterLength += next - offset;
                } else if (type == IDAT) {
                    if (afterData) {
                        throw new IOException("PNG IDAT chunks must be contiguous");
                    }
                    hasData = true;
                    if (length != 0) {
                        inflater.setInput(png, offset + 8, length);
                        expectedBytes = inflatePng(inflater, scratch, expectedBytes);
                    }
                    rasterLength += next - offset;
                } else if (type == IEND) {
                    if (length != 0 || next != encodedLength || !hasData || expectedBytes != 0 || !inflater.finished()) {
                        throw new IOException("Incomplete or inconsistent PNG raster");
                    }
                    rasterLength += next - offset;
                    return new EncodedImage(rasterLength == encodedLength ? png
                            : compactPngRaster(png, encodedLength, fields, rasterLength, owned), rasterLength);
                } else {
                    checkAncillary(type);
                    afterData = hasData;
                }
                offset = next;
            }
            throw new IOException("Missing complete PNG end chunk");
        } catch (DataFormatException failure) {
            throw new IOException("Invalid PNG zlib stream", failure);
        }
    }

    private static byte[] compactPngRaster(byte[] png, int encodedLength, ByteBuffer fields,
            int rasterLength, boolean owned) {
        byte[] raster = owned ? png : new byte[rasterLength];
        if (!owned) {
            System.arraycopy(png, 0, raster, 0, PNG.length);
        }
        int target = PNG.length;
        int offset = PNG.length;
        while (offset < encodedLength) {
            int chunkBytes = fields.getInt(offset) + CHUNK_OVERHEAD;
            int type = fields.getInt(offset + 4);
            if (type == IHDR || type == IDAT || type == IEND) {
                System.arraycopy(png, offset, raster, target, chunkBytes);
                target += chunkBytes;
            }
            offset += chunkBytes;
        }
        return raster;
    }

    private static int inflatePng(Inflater inflater, byte[] scratch, int expectedBytes)
            throws DataFormatException, IOException {
        int remaining = expectedBytes;
        while (!inflater.finished()) {
            int count = inflater.inflate(scratch, 0, Math.min(remaining + 1, scratch.length));
            if (count > remaining) {
                throw new IOException("PNG exceeds the declared raster size");
            }
            remaining -= count;
            if (count == 0) {
                if (inflater.finished() || inflater.needsInput()) {
                    break;
                }
                throw new IOException("PNG zlib stream did not make progress");
            }
        }
        if (inflater.getRemaining() != 0) {
            throw new IOException("Trailing PNG compressed raster data");
        }
        return remaining;
    }

    private static void checkChunkName(byte[] png, int offset) throws IOException {
        for (int i = offset; i < offset + Integer.BYTES; i++) {
            int c = Byte.toUnsignedInt(png[i]);
            if ((c < 'A' || c > 'Z') && (c < 'a' || c > 'z')) {
                throw new IOException("Invalid PNG chunk name");
            }
        }
    }

    private static void checkAncillary(int type) throws IOException {
        String issue = switch (type) {
            case 0x74524E53 -> "The PNG contains a tRNS transparency chunk.";
            case 0x69434350 -> "The PNG contains an explicit ICC color profile (iCCP).";
            case 0x6163544C, 0x6663544C, 0x66644154 -> "The PNG contains APNG animation chunks.";
            case 0x504C5445 -> "The PNG contains an optional PLTE palette. W3 does not support optional palettes.";
            default -> (type & 0x20000000) == 0 ? "The PNG contains an unsupported critical chunk." : null;
        };
        if (issue != null) {
            throw new UnsupportedCarrierProfileException(
                    "Unsupported PNG critical chunk, ICC profile, transparency or animation", issue);
        }
    }

    private static void checkJpeg(byte[] jpeg, int encodedLength) throws IOException { // NOPMD - Image framing and profile validation enforce format-dependent bounds and reject damaged input.
        ByteBuffer fields = ByteBuffer.wrap(jpeg, 0, encodedLength);
        if (Short.toUnsignedInt(fields.getShort(0)) != 0xFFD8
                || Short.toUnsignedInt(fields.getShort(encodedLength - 2)) != 0xFFD9) {
            throw new IOException("Invalid JPEG image boundaries");
        }
        boolean hasFrame = false;
        boolean hasScan = false;
        int offset = 2;
        while (offset < encodedLength && jpeg[offset++] == (byte) 0xFF) {
            while (offset < encodedLength && jpeg[offset] == (byte) 0xFF) {
                offset++;
            }
            if (offset >= encodedLength) {
                break;
            }
            int marker = Byte.toUnsignedInt(jpeg[offset++]);
            if (marker == 0xD9 && hasScan && offset == encodedLength) {
                return;
            }
            if (marker == 0 || (marker >= 0xD0 && marker <= 0xD9)) {
                throw new IOException("Unexpected JPEG marker");
            }
            if (encodedLength - offset < MIN_JPEG_SEGMENT_REMAINDER) {
                break;
            }
            int length = Short.toUnsignedInt(fields.getShort(offset));
            if (length < 2 || length > encodedLength - offset - 2) {
                throw new IOException("Invalid JPEG segment length");
            }
            if (marker == 0xC0 || marker == 0xC2) {
                if (hasFrame || length < 8 || jpeg[offset + 2] != Byte.SIZE) {
                    throw new IOException("Invalid or unsupported JPEG frame");
                }
                int components = jpeg[offset + 7];
                if (components != 1 && components != 3) {
                    throw new UnsupportedCarrierProfileException(
                            "DWT-DCT-SVD requires grayscale or three-channel JPEG",
                            "The JPEG declares " + components + " components. W3 requires 1 or 3 components.");
                }
                if (length != 8 + components * 3) {
                    throw new UnsupportedCarrierProfileException(
                            "DWT-DCT-SVD requires grayscale or three-channel JPEG",
                            "The JPEG frame length does not match its declared component count.");
                }
                checkDimensions(Short.toUnsignedInt(fields.getShort(offset + 5)),
                        Short.toUnsignedInt(fields.getShort(offset + 3)));
                hasFrame = true;
            } else if (marker == 0xE2 && length >= 2 + JPEG_ICC.length
                    && Arrays.equals(jpeg, offset + 2, offset + 2 + JPEG_ICC.length,
                            JPEG_ICC, 0, JPEG_ICC.length)) {
                throw new UnsupportedCarrierProfileException("Explicit JPEG ICC profiles are unsupported",
                        "The JPEG contains an explicit ICC color profile (APP2).");
            }
            offset += length;
            if (marker == JPEG_START_SCAN) {
                if (!hasFrame) {
                    throw new IOException("JPEG scan precedes its frame");
                }
                hasScan = true;
                offset = jpegScanEnd(jpeg, offset, encodedLength);
            }
        }
        throw new IOException("Missing supported JPEG frame, scan or end marker");
    }

    private static int jpegScanEnd(byte[] jpeg, int start, int encodedLength) throws IOException {
        int offset = start;
        // Walk only marker framing. ImageIO decodes the entropy-coded samples.
        while (offset < encodedLength - 1) {
            if (jpeg[offset++] != (byte) 0xFF) {
                continue;
            }
            int markerOffset = offset - 1;
            while (offset < encodedLength && jpeg[offset] == (byte) 0xFF) {
                offset++;
            }
            if (offset < encodedLength) {
                int marker = Byte.toUnsignedInt(jpeg[offset++]);
                if (marker != 0 && (marker < 0xD0 || marker > 0xD7)) {
                    return markerOffset;
                }
            }
        }
        throw new IOException("Unterminated JPEG scan");
    }

    private static byte[] luminance(BufferedImage source) {
        int width = source.getWidth();
        int height = source.getHeight();
        byte[] samples = new byte[width * height];
        if (source.getType() == BufferedImage.TYPE_BYTE_GRAY) {
            return (byte[]) source.getRaster().getDataElements(0, 0, width, height, samples);
        }
        RgbScanline row = new RgbScanline(source);
        for (int y = 0; y < height; y++) {
            row.read(y);
            int start = y * width;
            for (int x = 0; x < width; x++) {
                int index = start + x;
                int rgb = row.rgb(x);
                samples[index] = (byte) round(luma((rgb >>> 16) & 255, (rgb >>> 8) & 255, rgb & 255));
            }
        }
        return samples;
    }

    private static BufferedImage restoreColors(BufferedImage source, byte[] markedLuma) {
        int width = source.getWidth();
        int height = source.getHeight();
        if (source.getType() == BufferedImage.TYPE_BYTE_GRAY) {
            source.getRaster().setDataElements(0, 0, width, height, markedLuma);
            return source;
        }
        RgbScanline original = new RgbScanline(source);
        BufferedImage marked = original.direct ? source : new BufferedImage(width, height, BufferedImage.TYPE_INT_RGB);
        int[] output = original.direct ? null : new int[width];
        for (int y = 0; y < height; y++) {
            original.read(y);
            int start = y * width;
            for (int x = 0; x < width; x++) {
                int index = start + x;
                int rgb = original.rgb(x);
                int r = (rgb >>> 16) & 255;
                int g = (rgb >>> 8) & 255;
                int b = rgb & 255;
                double signal = luma(r, g, b);
                int u = round(0.492 * (b - signal) + 128) - 128;
                int v = round(0.877 * (r - signal) + 128) - 128;
                int ySample = Byte.toUnsignedInt(markedLuma[index]);
                int markedR = round(ySample + 1.139_83 * v);
                int markedG = round(ySample - 0.394_65 * u - 0.5806 * v);
                int markedB = round(ySample + 2.032_11 * u);
                if (original.direct) {
                    original.pixels[3 * x] = markedR;
                    original.pixels[3 * x + 1] = markedG;
                    original.pixels[3 * x + 2] = markedB;
                } else {
                    output[x] = (markedR << 16) | (markedG << 8) | markedB;
                }
            }
            // Read the original colors for the complete row before changing its samples.
            if (original.direct) {
                marked.getRaster().setPixels(0, y, width, 1, original.pixels);
            } else {
                marked.setRGB(0, y, width, 1, output, 0, width);
            }
        }
        return marked;
    }

    private static double luma(int r, int g, int b) {
        return 0.299 * r + 0.587 * g + 0.114 * b;
    }

    private static void checkSamples(BufferedImage image) throws IOException {
        if (image.getType() != BufferedImage.TYPE_BYTE_GRAY) {
            String profile = "DWT-DCT-SVD requires 8-bit grayscale or opaque sRGB";
            if (image.getColorModel().hasAlpha()) {
                throw new UnsupportedCarrierProfileException(profile, "The decoded image has an alpha channel.");
            }
            if (!image.getColorModel().getColorSpace().isCS_sRGB() || image.getRaster().getNumBands() != 3) {
                throw new UnsupportedCarrierProfileException(profile,
                        "The decoded image is neither 8-bit grayscale nor three-channel sRGB.");
            }
        }
        for (int size : image.getSampleModel().getSampleSize()) {
            if (size != Byte.SIZE) {
                throw new UnsupportedCarrierProfileException("DWT-DCT-SVD requires 8-bit samples",
                        "The decoded image has " + size + "-bit samples. W3 requires 8-bit samples.");
            }
        }
    }

    private static void checkDimensions(int width, int height) throws IOException {
        if (width < MIN || width > MAX || height < MIN || height > MAX
                || (long) width * height > MAX_PIXELS) {
            throw new UnsupportedCarrierProfileException("Unsupported DWT-DCT-SVD image dimensions",
                    "The image is " + width + " × " + height + " pixels. W3 requires " + MIN + "–" + MAX
                            + " pixels on each axis and at most " + MAX_PIXELS + " pixels in total.");
        }
    }

    private static int round(double value) {
        return Math.clamp((int) Math.round(value), 0, 255);
    }

    /**
     * An encoded image in a buffer that may have unused capacity after the last byte.
     *
     * @param bytes operation-owned storage
     * @param length number of valid encoded bytes starting at index zero
     */
    /* package */ record EncodedImage(byte[] bytes, int length) {
        /**
         * Opens a zero-copy view restricted to the valid encoded bytes.
         *
         * @return stream positioned at the first encoded byte, backed by this buffer
         */
        /* package */ InputStream openStream() {
            return new ByteArrayInputStream(bytes, 0, length);
        }
    }

    /** Accumulates encoded bytes without growing beyond the carrier limit. */
    private static final class ImageBuffer extends OutputStream {
        private byte[] bytes;
        private int size;

        /* package */ ImageBuffer() {
            this(new byte[8192]);
        }

        /* package */ ImageBuffer(byte[] available) {
            super();
            bytes = available;
        }

        @Override
        public void write(int value) throws IOException {
            reserve(1);
            bytes[size++] = (byte) value;
        }

        @Override
        public void write(byte[] source, int offset, int length) throws IOException {
            Objects.checkFromIndexSize(offset, length, source.length);
            reserve(length);
            System.arraycopy(source, offset, bytes, size, length);
            size += length;
        }

        private void reserve(int length) throws IOException {
            if (length > MAX_FILE - size) {
                throw new IOException("DWT-DCT-SVD carrier exceeds its encoded size limit");
            }
            int required = size + length;
            if (required > bytes.length) {
                int capacity = Math.min(MAX_FILE, Math.max(required, bytes.length * 2));
                bytes = Arrays.copyOf(bytes, capacity);
            }
        }

        /* package */ EncodedImage image() {
            return new EncodedImage(bytes, size);
        }
    }

    /** Supplies the bounded encoded bytes to ImageIO without a second input cache. */
    private static final class ArrayImageInput extends ImageInputStreamImpl {
        private EncodedImage input;

        /* package */ ArrayImageInput(EncodedImage input) {
            super();
            this.input = input;
        }

        @Override
        public int read() throws IOException {
            checkClosed();
            bitOffset = 0;
            return streamPos >= input.length() ? -1 : Byte.toUnsignedInt(input.bytes()[(int) streamPos++]);
        }

        @Override
        public int read(byte[] destination, int offset, int length) throws IOException {
            checkClosed();
            Objects.checkFromIndexSize(offset, length, destination.length);
            bitOffset = 0;
            if (length == 0) {
                return 0;
            }
            if (streamPos >= input.length()) {
                return -1;
            }
            int copied = Math.min(length, input.length() - (int) streamPos);
            System.arraycopy(input.bytes(), (int) streamPos, destination, offset, copied);
            streamPos += copied;
            return copied;
        }

        @Override
        public long length() {
            return input == null ? -1 : input.length();
        }

        @Override
        public void close() throws IOException {
            super.close();
            input = null;
        }
    }

    /** Exposes one RGB scanline without allocating a full-size color conversion buffer. */
    private static final class RgbScanline {
        private final BufferedImage source;
        private final Raster raster;
        private final int width;
        private final boolean direct;
        private final int[] pixels;

        /* package */ RgbScanline(BufferedImage source) {
            this.source = source;
            raster = source.getRaster();
            width = source.getWidth();
            int type = source.getType();
            direct = type == BufferedImage.TYPE_3BYTE_BGR || type == BufferedImage.TYPE_INT_RGB;
            pixels = new int[direct ? width * 3 : width];
        }

        /* package */ void read(int row) {
            if (direct) {
                raster.getPixels(0, row, width, 1, pixels);
            } else {
                source.getRGB(0, row, width, 1, pixels, 0, width);
            }
        }

        /* package */ int rgb(int x) {
            return direct ? (pixels[3 * x] << 16) | (pixels[3 * x + 1] << 8) | pixels[3 * x + 2] : pixels[x];
        }
    }
}
