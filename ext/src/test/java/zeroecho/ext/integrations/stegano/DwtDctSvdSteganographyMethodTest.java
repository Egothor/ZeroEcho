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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.zip.CRC32;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import org.junit.jupiter.api.Test;

class DwtDctSvdSteganographyMethodTest {
    private final DwtDctSvdSteganographyMethod method = new DwtDctSvdSteganographyMethod();

    @Test
    void embedsBothTiersAndRecoversAfterJpegRecompression() throws IOException {
        for (int length : new int[]{16, 32}) {
            byte[] expected = new byte[length];
            for (int i = 0; i < length; i++) {
                expected[i] = (byte) (i * 181);
            }
            BufferedImage cover = fixture(length == 16 ? BufferedImage.TYPE_BYTE_GRAY : BufferedImage.TYPE_INT_RGB);
            TrackingInput coverInput = new TrackingInput(write(cover, "png", 1));
            TrackingInput payload = new TrackingInput(expected);
            byte[] marked;
            try (InputStream output = method.embed(coverInput, ImageFormat.PNG, payload)) {
                marked = output.readAllBytes();
            }
            assertFalse(coverInput.closed);
            assertFalse(payload.closed);
            assertArrayEquals(expected, extract(marked));
            BufferedImage decoded = ImageIO.read(new ByteArrayInputStream(marked));
            assertEquals(cover.getWidth(), decoded.getWidth());
            assertEquals(cover.getHeight(), decoded.getHeight());
            assertArrayEquals(expected, extract(write(decoded, "png", 1)));
            assertArrayEquals(expected, extract(write(decoded, "jpeg", 0.75f)));
        }
    }

    @Test
    void rejectsMalformedCarriersAndPreservesInputOwnership() throws IOException {
        BufferedImage cover = fixture(BufferedImage.TYPE_INT_RGB);
        byte[] jpeg = write(cover, "jpeg", 0.85f);
        byte[] truncated = Arrays.copyOf(jpeg, jpeg.length - 2);
        byte[] extra = Arrays.copyOf(jpeg, jpeg.length + 3);
        extra[extra.length - 2] = (byte) 0xFF;
        extra[extra.length - 1] = (byte) 0xD9;
        byte[] png = write(cover, "png", 1);
        ByteBuffer fields = ByteBuffer.wrap(png);
        for (int offset = 8; offset < png.length - 12;) {
            int length = fields.getInt(offset);
            if (fields.getInt(offset + 4) == 0x49444154) {
                png[offset + 8 + length] ^= 1;
                break;
            }
            offset += 12 + length;
        }
        for (byte[] malformed : new byte[][]{truncated, extra, png, new byte[0]}) {
            TrackingInput input = new TrackingInput(malformed);
            assertThrows(IOException.class, () -> method.extract(input));
            assertFalse(input.closed);
        }
    }

    @Test
    void preservesMarkedBytesWhenRemovingPngChunksBeforeAndAfterIdat() throws IOException {
        byte[] source = write(fixture(BufferedImage.TYPE_INT_RGB), "png", 1);
        byte[] message = HexFormat.of().parseHex("000102030405060708090a0b0c0d0e0f");
        byte[] withHeaderText = insertPngText(source, 33);
        byte[] withText = insertPngText(withHeaderText, withHeaderText.length - 12);
        byte[] expected = mark(source, message);

        assertArrayEquals(expected, mark(withText, message));
        assertArrayEquals(message, extract(insertPngText(expected, expected.length - 12)));
    }

    @Test
    void rejectsAnOversizedDeclarationBeforeDecodingTheRaster() throws IOException {
        byte[] png = write(fixture(BufferedImage.TYPE_INT_RGB), "png", 1);
        for (int[] dimensions : new int[][]{{2561, 259}, {257, 2561}, {2560, 1441}}) {
            declareDimensions(png, dimensions[0], dimensions[1]);
            IOException rejected = assertThrows(IOException.class, () -> extract(png));
            assertEquals("Unsupported DWT-DCT-SVD image dimensions", rejected.getMessage());
        }
    }

    @Test
    void rejectsAnOversizedEncodedStreamAfterAtMostOneExcessByte() {
        int encodedLimit = 16 * 1024 * 1024;
        ByteArrayInputStream oversized = new ByteArrayInputStream(new byte[encodedLimit + 2]) {
            @Override
            public synchronized int read(byte[] destination, int offset, int length) {
                return super.read(destination, offset, Math.min(1500, length));
            }
        };
        IOException rejected = assertThrows(IOException.class, () -> method.extract(oversized));
        assertEquals("DWT-DCT-SVD carrier exceeds its encoded size limit", rejected.getMessage());
        assertEquals(1, oversized.available());
    }

    @Test
    void recoversFromAnOddHighResolutionCover() throws IOException {
        BufferedImage cover = fixture(BufferedImage.TYPE_INT_RGB, 1025, 769);
        byte[] expected = HexFormat.of().parseHex("00112233445566778899aabbccddeeffffeeddccbbaa99887766554433221100");
        byte[] marked = mark(write(cover, "png", 1), expected);
        BufferedImage decoded = ImageIO.read(new ByteArrayInputStream(marked));
        assertEquals(1025, decoded.getWidth());
        assertEquals(769, decoded.getHeight());
        assertArrayEquals(expected, extract(marked));
        assertArrayEquals(expected, extract(write(decoded, "jpeg", 0.75f)));
    }

    private static void declareDimensions(byte[] png, int width, int height) {
        ByteBuffer fields = ByteBuffer.wrap(png);
        fields.putInt(16, width);
        fields.putInt(20, height);
        CRC32 crc = new CRC32();
        crc.update(png, 12, 17);
        fields.putInt(29, (int) crc.getValue());
    }

    private byte[] mark(byte[] cover, byte[] payload) throws IOException {
        try (InputStream output = method.embed(new ByteArrayInputStream(cover), ImageFormat.PNG,
                new ByteArrayInputStream(payload))) {
            return output.readAllBytes();
        }
    }

    private static byte[] insertPngText(byte[] png, int index) {
        byte[] chunk = pngTextChunk();
        return ByteBuffer.allocate(png.length + chunk.length).put(png, 0, index).put(chunk)
                .put(png, index, png.length - index).array();
    }

    private static byte[] pngTextChunk() {
        byte[] body = "tEXtComment\0Unrelated text".getBytes(StandardCharsets.US_ASCII);
        CRC32 crc = new CRC32();
        crc.update(body);
        return ByteBuffer.allocate(body.length + 8).putInt(body.length - 4).put(body)
                .putInt((int) crc.getValue()).array();
    }

    @Test
    void rejectsUnmarkedCoversUnsupportedFormatsAndUnrecoverableEmbeds() throws IOException {
        byte[] blank = write(new BufferedImage(256, 256, BufferedImage.TYPE_BYTE_GRAY), "png", 1);
        byte[] cover = write(fixture(BufferedImage.TYPE_INT_RGB), "png", 1);
        byte[] payload = new byte[16];
        assertThrows(IOException.class, () -> method.extract(new ByteArrayInputStream(cover)));
        assertThrows(IOException.class, () -> method.embed(
                new ByteArrayInputStream(blank), ImageFormat.PNG, new ByteArrayInputStream(payload)));
        assertThrows(IOException.class, () -> method.embed(
                new ByteArrayInputStream(cover), ImageFormat.PNG, new ByteArrayInputStream(new byte[15])));
        assertThrows(IllegalArgumentException.class, () -> method.embed(
                new ByteArrayInputStream(cover), ImageFormat.JPEG, new ByteArrayInputStream(payload)));
        assertThrows(IOException.class, () -> method.extract(new ByteArrayInputStream(
                write(new BufferedImage(256, 256, BufferedImage.TYPE_INT_ARGB), "png", 1))));
    }

    @Test
    void matchesIndependentlyComputedCodewordAndCorrectsSixSymbols() throws IOException {
        // CRC32 followed by independent GF(256) polynomial long division.
        HexFormat hex = HexFormat.of();
        byte[] expected = hex.parseHex("000102030405060708090a0b0c0d0e0f");
        byte[] encoded = hex.parseHex("000102030405060708090a0b0c0d0e0f5ddd1d64fbeb00e9e21fac4ce6d3daf2");
        boolean[] bits = new boolean[encoded.length * Byte.SIZE];
        for (int i = 0; i < bits.length; i++) {
            bits[i] = (encoded[i / Byte.SIZE] & (0x80 >>> (i % Byte.SIZE))) != 0;
        }
        assertArrayEquals(bits, DwtDctSvdFrame.encode(expected));
        for (int i = 0; i < 6; i++) {
            bits[i * Byte.SIZE] = !bits[i * Byte.SIZE];
        }
        boolean[] decisions = new boolean[1024];
        for (int i = 0; i < decisions.length; i++) {
            decisions[i] = bits[i % bits.length];
        }
        assertArrayEquals(expected, DwtDctSvdFrame.extract(decisions));
    }

    private byte[] extract(byte[] carrier) throws IOException {
        TrackingInput input = new TrackingInput(carrier);
        try (InputStream restored = method.extract(input)) {
            assertFalse(input.closed);
            return restored.readAllBytes();
        }
    }

    private static BufferedImage fixture(int type) {
        return fixture(type, 257, 259);
    }

    private static BufferedImage fixture(int type, int width, int height) {
        BufferedImage image = new BufferedImage(width, height, type);
        for (int y = 0; y < image.getHeight(); y++) {
            for (int x = 0; x < image.getWidth(); x++) {
                int value = 45 + (x * 3 + y * 5) % 161;
                if (type == BufferedImage.TYPE_BYTE_GRAY) {
                    image.getRaster().setSample(x, y, 0, value);
                } else {
                    image.setRGB(x, y, ((value + 20) << 16) | (value << 8) | (value - 10));
                }
            }
        }
        return image;
    }

    private static byte[] write(BufferedImage image, String format, float quality) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        if ("png".equals(format)) {
            assertTrue(ImageIO.write(image, format, bytes));
            return bytes.toByteArray();
        }
        ImageWriter writer = ImageIO.getImageWritersByFormatName(format).next();
        try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(bytes)) {
            writer.setOutput(output);
            ImageWriteParam parameters = writer.getDefaultWriteParam();
            parameters.setCompressionMode(ImageWriteParam.MODE_EXPLICIT);
            parameters.setCompressionQuality(quality);
            writer.write(null, new IIOImage(image, null, null), parameters);
        } finally {
            writer.dispose();
        }
        return bytes.toByteArray();
    }

    private static final class TrackingInput extends ByteArrayInputStream {
        private boolean closed;

        TrackingInput(byte[] input) {
            super(input);
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
