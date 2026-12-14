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
import java.awt.image.Raster;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.Random;
import java.util.Locale;
import java.util.stream.IntStream;
import javax.imageio.ImageIO;
import javax.imageio.ImageTypeSpecifier;
import javax.imageio.ImageWriter;
import javax.imageio.spi.IIORegistry;
import javax.imageio.spi.ImageWriterSpi;
import javax.imageio.stream.ImageOutputStream;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import org.junit.jupiter.api.Test;

class SpatialStcSteganographyMethodTest {
    private final SpatialStcSteganographyMethod method = new SpatialStcSteganographyMethod();

    @Test
    void capacityValidatesCoverAndPreservesStreamOwnership() throws IOException {
        System.out.println("capacityValidatesCoverAndPreservesStreamOwnership");
        TrackingStream minimum = new TrackingStream(png(cover(256, 256)));
        assertEquals(1349, method.capacity(minimum));
        assertFalse(minimum.closed);
        assertEquals(5445, method.capacity(new ByteArrayInputStream(png(cover(512, 512)))));
        assertEquals(16384, method.capacity(new ByteArrayInputStream(png(cover(1024, 1024)))));
        assertThrows(IOException.class, () -> method.capacity(new ByteArrayInputStream(png(cover(255, 256)))));
        System.out.println("...ok");
    }

    @Test
    void ignoresCompetingPngWriter() throws IOException {
        System.out.println("ignoresCompetingPngWriter");
        byte[] source = png(cover(256, 256));
        IIORegistry registry = IIORegistry.getDefaultInstance();
        ArrayList<ImageWriterSpi> existing = new ArrayList<>();
        registry.getServiceProviders(ImageWriterSpi.class, true).forEachRemaining(existing::add);
        ImageWriterSpi competing = new ImageWriterSpi("ZeroEcho test", "1",
                new String[]{"PNG"}, new String[]{"png"}, new String[]{"image/png"},
                ImageWriter.class.getName(), new Class<?>[]{ImageOutputStream.class}, null,
                false, null, null, null, null, false, null, null, null, null) {
            @Override
            public boolean canEncodeImage(ImageTypeSpecifier type) {
                return true;
            }

            @Override
            public ImageWriter createWriterInstance(Object extension) {
                throw new AssertionError("Untrusted writer selected");
            }

            @Override
            public String getDescription(Locale locale) {
                return "Competing PNG writer";
            }
        };
        registry.registerServiceProvider(competing);
        try {
            for (ImageWriterSpi provider : existing) {
                registry.setOrdering(ImageWriterSpi.class, competing, provider);
            }
            byte[] binary = {0, (byte) 255, 3};
            byte[] result = method.embed(new ByteArrayInputStream(source), ImageFormat.PNG,
                    new ByteArrayInputStream(binary)).readAllBytes();
            assertArrayEquals(binary, extract(result));
        } finally {
            registry.deregisterServiceProvider(competing);
        }
        System.out.println("...ok");
    }

    @Test
    void matchesPublishedTrellisAndIndependentCost() {
        System.out.println("matchesPublishedTrellisAndIndependentCost");
        int[] columns = {3, 2};
        int[] order = IntStream.range(0, 8).toArray();
        byte[] green = new byte[8];
        byte[] message = {0x60};
        SpatialStcEngine.optimize(green, 8, order, new double[]{4, 8, 2, 1, 4, 8, 4, 8}, message, 4, columns, 2);
        assertArrayEquals(new byte[]{0, 0, 1, 0, 0, 0, 0, 0}, green);
        assertArrayEquals(message, SpatialStcEngine.syndrome(green, order, 4, columns));
        byte[] clipped = new byte[2];
        SpatialStcEngine.optimize(clipped, 2, new int[]{0, 1}, new double[]{4, 1},
                new byte[]{(byte) 0x80}, 1, columns, 2);
        assertArrayEquals(new byte[]{1, 0}, clipped);

        int width = 27;
        byte[] source = new byte[width * 25];
        for (int p = 0; p < source.length; p++) {
            int x = p % width;
            int y = p / width;
            source[p] = (byte) (17 * x + 11 * y + 3 * x * y + 13);
        }
        double[] cost = SpatialUniwardCost.compute(source, width, 25);
        assertEquals(5.142694595765475, cost[0], 1e-10);
        assertEquals(0.6313599596730441, cost[12 * width + 13], 1e-10);
        assertEquals(0.641251453902242, cost[24 * width + 26], 1e-10);
        System.out.println("...ok");
    }

    @Test
    void preservesColorAndReadsAReserializedCarrier() throws IOException {
        System.out.println("preservesColorAndReadsAReserializedCarrier");
        BufferedImage reference = cover(257, 263);
        TrackingStream input = new TrackingStream(png(reference));
        byte[] payload = new byte[1024];
        new Random(77220L).nextBytes(payload);
        TrackingStream message = new TrackingStream(payload);
        byte[] marked;
        try (InputStream stream = method.embed(input, ImageFormat.PNG, message)) {
            marked = stream.readAllBytes();
        }
        assertFalse(input.closed);
        assertFalse(message.closed);
        assertEquals("SPATIAL-STC", method.getMetadata().name());
        BufferedImage altered = ImageIO.read(new ByteArrayInputStream(marked));
        assertEquals(257, altered.getWidth());
        assertEquals(263, altered.getHeight());
        Raster original = reference.getRaster();
        Raster encoded = altered.getRaster();
        for (int channel : new int[]{0, 2}) {
            assertArrayEquals(original.getSamples(0, 0, 257, 263, channel, (int[]) null),
                    encoded.getSamples(0, 0, 257, 263, channel, (int[]) null));
        }
        int[] first = original.getSamples(0, 0, 257, 263, 1, (int[]) null);
        int[] second = encoded.getSamples(0, 0, 257, 263, 1, (int[]) null);
        assertTrue(IntStream.range(0, first.length).allMatch(i -> Math.abs(first[i] - second[i]) <= 1));
        assertArrayEquals(payload, extract(marked));
        assertArrayEquals(payload, extract(png(altered)));
        System.out.println("...ok");
    }

    @Test
    void fitsExactCapacityAndRejectsOversizeAndInvalidCarriers() throws IOException {
        System.out.println("fitsExactCapacityAndRejectsOversizeAndInvalidCarriers");
        byte[] image = png(cover(256, 256));
        byte[] payload = new byte[1349];
        Arrays.fill(payload, (byte) 0xff);
        byte[] marked = method.embed(new ByteArrayInputStream(image), ImageFormat.PNG,
                new ByteArrayInputStream(payload)).readAllBytes();
        assertArrayEquals(payload, extract(marked));
        IOException tooLarge = assertThrows(IOException.class, () -> method.embed(new ByteArrayInputStream(image),
                ImageFormat.PNG, new ByteArrayInputStream(new byte[1350])));
        assertEquals("Insufficient spatial STC capacity", tooLarge.getMessage());
        assertThrows(IllegalArgumentException.class, () -> method.embed(new ByteArrayInputStream(image),
                ImageFormat.JPEG, new ByteArrayInputStream(payload)));
        assertThrows(IOException.class, () -> extract(image));
        assertThrows(IOException.class, () -> extract(Arrays.copyOf(marked, marked.length - 1)));
        assertThrows(IOException.class, () -> extract(Arrays.copyOf(marked, marked.length + 1)));
        assertThrows(IOException.class, () -> extract(png(new BufferedImage(256, 256, BufferedImage.TYPE_INT_ARGB))));
        assertThrows(IOException.class, () -> extract(png(cover(255, 256))));
        System.out.println("...ok");
    }

    @Test
    void usesKnownFrameAndRejectsAForgedLengthOrPayload() throws IOException {
        System.out.println("usesKnownFrameAndRejectsAForgedLengthOrPayload");
        byte[] payload = {1, 2, 3};
        byte[] frame = HexFormat.of().parseHex("5a535443010000000000000355bc801d010203");
        assertArrayEquals(frame, SpatialStcFrame.encode(payload));
        byte[] green = new byte[256 * 256];
        int[] order = SpatialStcEngine.order(green.length);
        double[] costs = new double[green.length];
        Arrays.fill(costs, 1);
        SpatialStcEngine.embed(green, 256, order, costs, frame);
        assertArrayEquals(payload, SpatialStcFrame.extract(green, order));
        green[order[16 * 8 * 6]] ^= 1;
        assertThrows(IOException.class, () -> SpatialStcFrame.extract(green, order));
        frame[8] = (byte) 128;
        SpatialStcEngine.embed(green, 256, order, costs, frame);
        IOException length = assertThrows(IOException.class, () -> SpatialStcFrame.extract(green, order));
        assertEquals("Invalid spatial STC payload length", length.getMessage());
        System.out.println("...ok");
    }

    private byte[] extract(byte[] marked) throws IOException {
        TrackingStream input = new TrackingStream(marked);
        try (InputStream payload = method.extract(input)) {
            assertFalse(input.closed);
            return payload.readAllBytes();
        }
    }

    private static BufferedImage cover(int width, int height) {
        BufferedImage image = new BufferedImage(width, height, BufferedImage.TYPE_3BYTE_BGR);
        int[] row = new int[width * 3];
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                row[x * 3] = (13 * x + y) & 255;
                row[x * 3 + 1] = (17 * x + 11 * y + 3 * x * y) & 255;
                row[x * 3 + 2] = (x + 7 * y) & 255;
            }
            image.getRaster().setPixels(0, y, width, 1, row);
        }
        return image;
    }

    private static byte[] png(BufferedImage image) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(bytes)) {
            assertTrue(ImageIO.write(image, "PNG", output));
        }
        return bytes.toByteArray();
    }

    private static final class TrackingStream extends ByteArrayInputStream {
        private boolean closed;

        TrackingStream(byte[] image) {
            super(image);
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
