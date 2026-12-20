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
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.Iterator;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import javax.imageio.ImageIO;
import javax.imageio.ImageReader;
import javax.imageio.stream.MemoryCacheImageInputStream;
import javax.imageio.stream.MemoryCacheImageOutputStream;

/**
 * Validates and serializes bounded 8-bit grayscale PNGs for reversible data hiding.
 * The sample plane is read directly from the raster and ancillary metadata is discarded.
 */
final class Sel32Png { // NOPMD CyclomaticComplexity - Encoded PNG validation and bounded raster IO form one codec.

    /* package */ static final int MIN_DIMENSION = 2;
    /* package */ static final int MAX_DIMENSION = 1024;
    /* package */ static final int MAX_ENCODED_BYTES = 8 * 1024 * 1024;

    private static final byte[] SIGNATURE = {(byte) 0x89, 'P', 'N', 'G', 13, 10, 26, 10};
    private static final int IHDR = 0x49484452;
    private static final int IDAT = 0x49444154;
    private static final int IEND = 0x49454E44;
    private static final int TRNS = 0x74524E53;
    private static final int ANIMATION_CONTROL = 0x6163544C;
    private static final int FRAME_CONTROL = 0x6663544C;
    private static final int FRAME_DATA = 0x66644154;
    private static final int ANCILLARY_BIT = 0x20000000;
    private static final int CHUNK_OVERHEAD = 12;
    private static final int IHDR_BYTES = 13;
    private static final int[][] ADAM7_PASSES = {
        {0, 0, 8, 8}, {4, 0, 8, 8}, {0, 4, 4, 8}, {2, 0, 4, 4},
        {0, 2, 2, 4}, {1, 0, 2, 2}, {0, 1, 1, 2}
    };

    /** Unsigned samples represented by their bytes in row-major order. */
    /* package */ record Image(int width, int height, byte[] pixels) {}

    private Sel32Png() {}

    /* package */ static boolean dimensionsSupported(int width, int height) {
        return width >= MIN_DIMENSION && width <= MAX_DIMENSION
                && height >= MIN_DIMENSION && height <= MAX_DIMENSION;
    }

    /* package */ static Image read(byte[] png) throws IOException {
        byte[] rasterPng = preflight(png);
        validateImageData(rasterPng);
        Iterator<ImageReader> readers = ImageIO.getImageReadersByFormatName("png");
        if (!readers.hasNext()) {
            throw new IOException("No PNG reader is available");
        }
        ImageReader reader = readers.next();
        try (MemoryCacheImageInputStream input =
                     new MemoryCacheImageInputStream(new ByteArrayInputStream(rasterPng))) {
            reader.setInput(input, true, true);
            int width = reader.getWidth(0);
            int height = reader.getHeight(0);
            Raster raster = reader.read(0).getRaster();
            if (raster.getNumBands() != 1 || raster.getSampleModel().getSampleSize(0) != Byte.SIZE) {
                throw new IOException("PNG reader did not return 8-bit grayscale samples");
            }
            return new Image(width, height, (byte[]) raster.getDataElements(0, 0, width, height, null));
        } finally {
            reader.dispose();
        }
    }

    /* package */ static byte[] write(Image image) throws IOException {
        int width = image.width();
        int height = image.height();
        if (!dimensionsSupported(width, height) || image.pixels().length != width * height) {
            throw new IOException("Invalid grayscale PNG sample dimensions");
        }
        BufferedImage grayscale = new BufferedImage(width, height, BufferedImage.TYPE_BYTE_GRAY);
        grayscale.getRaster().setDataElements(0, 0, width, height, image.pixels());
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(encoded)) {
            if (!ImageIO.write(grayscale, "png", output)) {
                throw new IOException("No PNG writer is available");
            }
        }
        if (encoded.size() > MAX_ENCODED_BYTES) {
            throw new IOException("Encoded PNG exceeds its size limit");
        }
        return encoded.toByteArray();
    }

    private static byte[] preflight(byte[] png) throws IOException { // NOPMD CyclomaticComplexity - PNG chunk ordering, CRC and bounds are validated in a single pass.
        if (png.length < SIGNATURE.length + CHUNK_OVERHEAD + IHDR_BYTES || png.length > MAX_ENCODED_BYTES
                || !Arrays.equals(png, 0, SIGNATURE.length, SIGNATURE, 0, SIGNATURE.length)) {
            throw new IOException("Invalid PNG signature or encoded length");
        }
        ByteBuffer bytes = ByteBuffer.wrap(png);
        int first = SIGNATURE.length;
        if (bytes.getInt(first) != IHDR_BYTES || bytes.getInt(first + 4) != IHDR) {
            throw new IOException("PNG must start with a 13-byte IHDR");
        }
        validateHeader(bytes, first + 8);

        // Keep only critical raster chunks so ImageIO does not parse compressed ancillary metadata.
        ByteArrayOutputStream validated = new ByteArrayOutputStream();
        validated.writeBytes(SIGNATURE);
        CRC32 crc = new CRC32();
        boolean hasImageData = false;
        boolean pastImageData = false;
        int offset = first;
        while (png.length - offset >= CHUNK_OVERHEAD) {
            long length = Integer.toUnsignedLong(bytes.getInt(offset));
            long end = offset + CHUNK_OVERHEAD + length;
            if (end > png.length) {
                throw new IOException("PNG chunk exceeds encoded length");
            }
            int type = bytes.getInt(offset + 4);
            validateChunkType(type);
            int next = (int) end;
            crc.reset();
            crc.update(png, offset + 4, (int) length + 4);
            if (crc.getValue() != Integer.toUnsignedLong(bytes.getInt(next - 4))) {
                throw new IOException("Invalid PNG chunk CRC");
            }
            if (type == IHDR && offset == first) {
                validated.write(png, offset, next - offset);
            } else if (type == IDAT) {
                if (pastImageData) {
                    throw new IOException("PNG IDAT chunks must be contiguous");
                }
                validated.write(png, offset, next - offset);
                hasImageData = true;
            } else if (type == IEND) {
                if (!hasImageData || length != 0 || next != png.length) {
                    throw new IOException("Invalid PNG end of image");
                }
                validated.write(png, offset, next - offset);
                return validated.toByteArray();
            } else if ((type & ANCILLARY_BIT) == 0 || type == TRNS || type == ANIMATION_CONTROL
                    || type == FRAME_CONTROL || type == FRAME_DATA) {
                String issue = switch (type) {
                    case TRNS -> "The PNG contains a tRNS transparency chunk.";
                    case ANIMATION_CONTROL, FRAME_CONTROL, FRAME_DATA -> "The PNG contains APNG animation chunks.";
                    default -> "The PNG contains an unsupported critical chunk.";
                };
                throw new UnsupportedCarrierProfileException(
                        "Unsupported PNG transparency, animation or critical chunk", issue);
            } else if (hasImageData) {
                pastImageData = true;
            }
            offset = next;
        }
        throw new IOException("PNG is missing a complete IEND chunk");
    }

    private static void validateChunkType(int type) throws IOException {
        for (int i = 0; i < Integer.BYTES; i++) {
            int letter = (type >>> (i * Byte.SIZE)) & 0xFF;
            if ((letter < 'A' || letter > 'Z') && (letter < 'a' || letter > 'z')) {
                throw new IOException("Invalid PNG chunk type");
            }
        }
    }

    private static void validateImageData(byte[] png) throws IOException {
        ByteBuffer bytes = ByteBuffer.wrap(png);
        int header = SIGNATURE.length + 8;
        int remaining = scanlineBytes(bytes.getInt(header), bytes.getInt(header + 4), bytes.get(header + 12));
        byte[] scratch = new byte[8192];
        boolean unusedBytes = false;
        try (Inflater inflater = new Inflater()) {
            int offset = SIGNATURE.length + CHUNK_OVERHEAD + IHDR_BYTES;
            while (bytes.getInt(offset + 4) == IDAT) {
                int length = bytes.getInt(offset);
                if (length > 0) {
                    if (unusedBytes) {
                        throw new IOException("Unused PNG data precedes the final IDAT chunk");
                    }
                    inflater.setInput(png, offset + 8, length);
                    remaining = countImageData(inflater, scratch, remaining);
                    // PNG permits unused compressed bytes at the end of the last data chunk.
                    unusedBytes = inflater.getRemaining() > 0;
                }
                offset += CHUNK_OVERHEAD + length;
            }
            if (!inflater.finished() || remaining != 0) {
                throw new IOException("Incomplete PNG raster or zlib datastream");
            }
        } catch (DataFormatException exception) {
            throw new IOException("Invalid PNG zlib datastream", exception);
        }
    }

    private static int countImageData(Inflater inflater, byte[] scratch, int remaining)
            throws DataFormatException, IOException {
        // ImageIO can stop after the expected rows without consuming the zlib footer.
        int bytesRemaining = remaining;
        while (!inflater.finished()) {
            int count = inflater.inflate(scratch, 0, Math.min(scratch.length, bytesRemaining + 1));
            if (count > bytesRemaining) {
                throw new IOException("PNG zlib datastream exceeds the declared raster");
            }
            if (count == 0) {
                if (inflater.finished() || inflater.needsInput()) {
                    break;
                }
                throw new IOException("PNG zlib datastream did not make progress");
            }
            bytesRemaining -= count;
        }
        return bytesRemaining;
    }

    private static int scanlineBytes(int width, int height, int interlace) {
        if (interlace == 0) {
            return (width + 1) * height;
        }
        int bytes = 0;
        for (int[] pass : ADAM7_PASSES) {
            int columns = Math.ceilDiv(Math.max(0, width - pass[0]), pass[2]);
            int rows = Math.ceilDiv(Math.max(0, height - pass[1]), pass[3]);
            if (columns > 0) {
                bytes += (columns + 1) * rows;
            }
        }
        return bytes;
    }

    private static void validateHeader(ByteBuffer bytes, int data) throws IOException {
        int width = bytes.getInt(data);
        int height = bytes.getInt(data + 4);
        int depth = Byte.toUnsignedInt(bytes.get(data + 8));
        int color = Byte.toUnsignedInt(bytes.get(data + 9));
        if (!dimensionsSupported(width, height)) {
            throw unsupportedProfile("The PNG is " + width + " × " + height + " pixels. Expected "
                    + MIN_DIMENSION + "–" + MAX_DIMENSION + " pixels on each axis.");
        }
        if (color != 0) {
            throw unsupportedProfile("The PNG uses " + PngCarrierInspection.colorDescription(color)
                    + ". An 8-bit grayscale PNG is required.");
        }
        if (depth != Byte.SIZE) {
            throw unsupportedProfile("The PNG has " + depth + "-bit grayscale samples. 8-bit samples are required.");
        }
        if (bytes.get(data + 10) != 0 || bytes.get(data + 11) != 0
                || Byte.toUnsignedInt(bytes.get(data + 12)) > 1) {
            throw unsupportedProfile("The PNG header declares an unsupported compression, filter or interlace method.");
        }
    }

    private static UnsupportedCarrierProfileException unsupportedProfile(String diagnostic) {
        return new UnsupportedCarrierProfileException(
                "Unsupported PNG profile. Expected bounded 8-bit grayscale samples.", diagnostic);
    }
}
