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
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.util.Arrays;
import java.util.zip.CRC32;
import java.util.zip.DeflaterOutputStream;
import javax.imageio.IIOImage;
import javax.imageio.ImageIO;
import javax.imageio.ImageWriteParam;
import javax.imageio.ImageWriter;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import org.junit.jupiter.api.Test;

class Sel32PngValidationTest {
    private static final int WIDTH = 9;
    private static final int HEIGHT = 7;

    @Test
    void rejectsBytesAfterTheDeclaredInflatedRaster() throws IOException {
        byte[] raster = samplesWithFilterBytes(samples());
        byte[] png = pngWithImageData(deflate(Arrays.copyOf(raster, raster.length + 1)));

        assertThrows(IOException.class, () -> Sel32Png.read(png));
        System.out.println("rejectsBytesAfterTheDeclaredInflatedRaster ...one surplus sample byte ...ok");
    }

    @Test
    void rejectsAnIncompleteZlibFooterEvenWithAllSamplesPresent() throws IOException {
        byte[] data = deflate(samplesWithFilterBytes(samples()));
        byte[] png = pngWithImageData(Arrays.copyOf(data, data.length - 1));

        assertThrows(IOException.class, () -> Sel32Png.read(png));
        System.out.println("rejectsAnIncompleteZlibFooterEvenWithAllSamplesPresent ...truncated zlib footer ...ok");
    }

    @Test
    void rejectsAnInvalidZlibChecksumInsideAValidPngChunk() throws IOException {
        byte[] data = deflate(samplesWithFilterBytes(samples()));
        data[data.length - 1] ^= 1;
        byte[] png = pngWithImageData(data);

        assertThrows(IOException.class, () -> Sel32Png.read(png));
        System.out.println("rejectsAnInvalidZlibChecksumInsideAValidPngChunk ...wrong Adler checksum ...ok");
    }

    @Test
    void acceptsAnUnknownAncillaryChunkAndRejectsAnInvalidTypeName() throws IOException {
        byte[] original = samples();
        byte[] data = deflate(samplesWithFilterBytes(original));

        assertArrayEquals(original, Sel32Png.read(pngWithAncillary(0x76704167, data)).pixels());
        assertThrows(IOException.class, () -> Sel32Png.read(pngWithAncillary(0x76704121, data)));
        System.out.println("acceptsAnUnknownAncillaryChunkAndRejectsAnInvalidTypeName ...valid and invalid chunk ...ok");
    }

    @Test
    void readsSplitIdatAndToleratesUnusedBytesInItsFinalChunk() throws IOException {
        byte[] original = samples();
        byte[] data = deflate(samplesWithFilterBytes(original));
        byte[] first = Arrays.copyOf(data, 3);
        byte[] last = Arrays.copyOfRange(data, 3, data.length + 5);

        assertArrayEquals(original, Sel32Png.read(pngWithImageData(first, last)).pixels());
        System.out.println("readsSplitIdatAndToleratesUnusedBytesInItsFinalChunk ...9 by 7 samples ...ok");
    }

    @Test
    void recoversSamplesFromAnOddSizedAdam7Raster() throws IOException {
        byte[] original = samples();
        BufferedImage image = new BufferedImage(WIDTH, HEIGHT, BufferedImage.TYPE_BYTE_GRAY);
        image.getRaster().setDataElements(0, 0, WIDTH, HEIGHT, original);
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        ImageWriter writer = ImageIO.getImageWritersByFormatName("png").next();
        try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(encoded)) {
            writer.setOutput(output);
            ImageWriteParam parameters = writer.getDefaultWriteParam();
            parameters.setProgressiveMode(ImageWriteParam.MODE_DEFAULT);
            writer.write(null, new IIOImage(image, null, null), parameters);
        } finally {
            writer.dispose();
        }
        byte[] png = encoded.toByteArray();

        assertTrue(png[28] == 1, "The fixture must use Adam7");
        assertArrayEquals(original, Sel32Png.read(png).pixels());
        System.out.println("recoversSamplesFromAnOddSizedAdam7Raster ...9 by 7 interlaced samples ...ok");
    }

    private static byte[] samples() {
        byte[] samples = new byte[WIDTH * HEIGHT];
        for (int i = 0; i < samples.length; i++) {
            samples[i] = (byte) (i * 13);
        }
        return samples;
    }

    private static byte[] samplesWithFilterBytes(byte[] samples) {
        byte[] scanlines = new byte[(WIDTH + 1) * HEIGHT];
        for (int row = 0; row < HEIGHT; row++) {
            System.arraycopy(samples, row * WIDTH, scanlines, row * (WIDTH + 1) + 1, WIDTH);
        }
        return scanlines;
    }

    private static byte[] deflate(byte[] data) throws IOException {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        try (DeflaterOutputStream compressed = new DeflaterOutputStream(output)) {
            compressed.write(data);
        }
        return output.toByteArray();
    }

    private static byte[] pngWithImageData(byte[]... idatChunks) {
        return pngWithAncillary(0, idatChunks);
    }

    private static byte[] pngWithAncillary(int ancillaryType, byte[]... idatChunks) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        output.writeBytes(new byte[]{(byte) 0x89, 'P', 'N', 'G', 13, 10, 26, 10});
        byte[] header = ByteBuffer.allocate(13).putInt(WIDTH).putInt(HEIGHT).put((byte) 8).array();
        writeChunk(output, 0x49484452, header);
        if (ancillaryType != 0) {
            writeChunk(output, ancillaryType, new byte[0]);
        }
        for (byte[] chunk : idatChunks) {
            writeChunk(output, 0x49444154, chunk);
        }
        writeChunk(output, 0x49454E44, new byte[0]);
        return output.toByteArray();
    }

    private static void writeChunk(ByteArrayOutputStream output, int type, byte[] data) {
        byte[] body = ByteBuffer.allocate(4 + data.length).putInt(type).put(data).array();
        CRC32 crc = new CRC32();
        crc.update(body);
        output.writeBytes(ByteBuffer.allocate(body.length + 8)
                .putInt(data.length).put(body).putInt((int) crc.getValue()).array());
    }
}
