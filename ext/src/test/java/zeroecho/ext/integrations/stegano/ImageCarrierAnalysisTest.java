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
import java.util.EnumSet;
import java.util.List;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.DeflaterOutputStream;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Channel;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ChannelStatistics;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Code;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Comparison;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Element;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ElementKind;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Statistic;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Structure;

class ImageCarrierAnalysisTest {
    private static final byte[] PNG = {(byte) 137, 80, 78, 71, 13, 10, 26, 10};
    private static final byte[] END = chunk("IEND", new byte[0]);

    @Test
    void reportsPngMetadataUnknownAncillaryAndTrailingBytes() throws IOException {
        System.out.println("reportsPngMetadataUnknownAncillaryAndTrailingBytes");
        byte[] source = concat(PNG, header(1, 1, 8, 0), chunk("tEXt", new byte[]{'A', 0, 'B'}),
                chunk("vpAg", new byte[]{3, 5}), imageData(0, 7), END);
        TrackingStream tracked = new TrackingStream(concat(source, new byte[]{7, 9}));
        Structure report = ImageCarrierAnalysis.inspect(tracked);
        assertFalse(tracked.closed);
        assertTrue(report.structurallyValid());
        assertFalse(report.sampleAnalysisSupported());
        assertEquals(2, report.trailingBytes());
        assertEquals(List.of("IHDR", "tEXt", "vpAg", "IDAT", "IEND"),
                report.elements().stream().map(Element::identifier).toList());
        assertEquals(new Element("tEXt", 33, 3, ElementKind.ANCILLARY), report.elements().get(1));
        assertEquals(List.of(new ImageCarrierAnalysis.Finding(Code.UNKNOWN_ANCILLARY, 48),
                new ImageCarrierAnalysis.Finding(Code.TRAILING_DATA, source.length)), report.findings());
        assertThrows(UnsupportedOperationException.class, () -> report.elements().clear());
        assertEquals(7, statistic(source, Statistic.MOMENTS).moments().orElseThrow().mean());
        System.out.println("...ok");
    }

    @Test
    void distinguishesInvalidPngOrderingIntegrityAndBounds() throws IOException {
        System.out.println("distinguishesInvalidPngOrderingIntegrityAndBounds");
        byte[] head = header(1, 1, 8, 0);
        byte[] badCrc = imageData(0, 7);
        badCrc[badCrc.length - 1] ^= 1;
        invalid(Code.INVALID_CRC, concat(PNG, head, badCrc, END));
        invalid(Code.INVALID_LENGTH, concat(PNG, head, new byte[]{(byte) 128, 0, 0, 0}, END));
        invalid(Code.INVALID_ORDER, concat(PNG, head, head, imageData(0, 7), END));
        invalid(Code.INVALID_ORDER, concat(PNG, header(1, 1, 1, 3), imageData(0, 0), END));
        invalid(Code.INVALID_IMAGE_DATA, concat(PNG, head, imageData(5, 7), END));
        invalid(Code.INVALID_IMAGE_DATA, concat(PNG, head, imageData(0, 7, 9), END));
        invalid(Code.RESERVED_PROPERTY, concat(PNG, head, chunk("vpaG", new byte[0]), imageData(0, 7), END));
        Structure huge = inspect(concat(PNG, header(2560, 1441, 8, 2), imageData(0, 7), END));
        assertTrue(huge.structurallyValid());
        assertFalse(huge.sampleAnalysisSupported());
        assertTrue(has(huge, Code.RESOURCE_LIMIT));
        Structure unknown = inspect(concat(PNG, head, chunk("VpAG", new byte[0]), imageData(0, 7), END));
        assertTrue(unknown.structurallyValid());
        assertFalse(unknown.sampleAnalysisSupported());
        assertTrue(has(unknown, Code.UNKNOWN_CRITICAL));
        System.out.println("...ok");
    }

    @Test
    void reportsUnusedPngImageDataSeparatelyFromTrailingBytes() throws IOException {
        System.out.println("reportsUnusedPngImageDataSeparatelyFromTrailingBytes");
        byte[] compressed = compressed(0, 61);
        byte[] source = concat(PNG, header(1, 1, 8, 0),
                chunk("IDAT", concat(compressed, new byte[]{20, 42})), END);
        Structure report = inspect(source);
        assertTrue(report.structurallyValid());
        assertEquals(0, report.trailingBytes());
        assertTrue(has(report, Code.UNUSED_IDAT_BYTES));
        System.out.println("...ok");
    }

    @Test
    void inventoriesJpegSegmentsAndChecksMarkerFraming() throws IOException {
        System.out.println("inventoriesJpegSegmentsAndChecksMarkerFraming");
        BufferedImage image = new BufferedImage(12, 8, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        assertTrue(ImageIO.write(image, "JPEG", output));
        byte[] jpeg = output.toByteArray();
        byte[] withApp = concat(Arrays.copyOf(jpeg, 2), new byte[]{(byte) 255, (byte) 239, 0, 4, 9, 8},
                Arrays.copyOfRange(jpeg, 2, jpeg.length));
        Structure report = inspect(withApp);
        assertTrue(report.structurallyValid());
        assertTrue(report.sampleAnalysisSupported());
        assertEquals(new Element("APP15", 2, 2, ElementKind.METADATA), report.elements().get(1));
        assertEquals(12, report.width());
        assertEquals(8, report.height());
        assertTrue(report.elements().stream().anyMatch(element -> "SOF0".equals(element.identifier())));
        assertEquals(3, ImageCarrierAnalysis.statistics(new ByteArrayInputStream(withApp),
                Set.of(Statistic.HISTOGRAM)).size());
        invalid(Code.INVALID_LENGTH, new byte[]{(byte) 255, (byte) 216, (byte) 255, (byte) 224, 0, 1});
        invalid(Code.INVALID_ORDER, Arrays.copyOf(jpeg, jpeg.length - 2));
        invalid(Code.INVALID_IDENTIFIER, new byte[]{(byte) 255, (byte) 216, (byte) 255, 0});
        assertEquals(1, inspect(concat(jpeg, new byte[]{9})).trailingBytes());
        byte[] lines = {(byte) 255, (byte) 220, 0, 4, 0, 8, (byte) 255, (byte) 217};
        Structure withLines = inspect(concat(Arrays.copyOf(jpeg, jpeg.length - 2), lines));
        assertTrue(withLines.structurallyValid());
        assertFalse(withLines.sampleAnalysisSupported());
        assertEquals(8, withLines.height());
        byte[] filledMarker = concat(Arrays.copyOf(jpeg, 2), new byte[]{(byte) 255},
                Arrays.copyOfRange(jpeg, 2, jpeg.length));
        assertEquals(3, inspect(filledMarker).elements().get(1).offset());
        byte[] stuffed = {(byte) 255, (byte) 255, 0, (byte) 255, (byte) 217};
        invalid(Code.INVALID_IDENTIFIER, concat(Arrays.copyOf(jpeg, jpeg.length - 2), stuffed));
        System.out.println("...ok");
    }

    @Test
    void computesIndependentDescriptiveKnownAnswers() throws IOException {
        System.out.println("computesIndependentDescriptiveKnownAnswers");
        byte[] source = gray(4, 1, 0, 0, 0, 1, 3);
        ChannelStatistics stats = statistic(source, Statistic.values());
        assertEquals(Channel.GRAY, stats.channel());
        assertEquals(4, stats.sampleCount());
        assertEquals(256, stats.histogram().size());
        assertEquals(List.of(2L, 1L, 0L, 1L), stats.histogram().subList(0, 4));
        assertEquals(1, stats.moments().orElseThrow().mean());
        assertEquals(1.5, stats.moments().orElseThrow().variance());
        assertEquals(1.5, stats.entropy().orElseThrow(), 1e-12);
        assertEquals(5 / StrictMath.sqrt(28), stats.horizontalCorrelation().orElseThrow(), 1e-12);
        assertEquals(4.0 / 3, stats.lsbPairs().orElseThrow().chiSquare(), 1e-12);
        assertEquals(2, stats.lsbPairs().orElseThrow().occupiedPairs());
        assertEquals(0, stats.lsbPairs().orElseThrow().pairsWithExpectedAtLeastFive());
        assertEquals(-1, statistic(gray(2, 2, 0, 0, 1, 0, 1, 0), Statistic.HORIZONTAL_CORRELATION)
                .horizontalCorrelation().orElseThrow());
        ChannelStatistics constant = statistic(gray(2, 1, 0, 255, 255), Statistic.HORIZONTAL_CORRELATION);
        assertTrue(constant.horizontalCorrelation().isEmpty());
        assertTrue(constant.histogram().isEmpty());
        assertTrue(constant.entropy().isEmpty());
        assertThrows(IllegalArgumentException.class,
                () -> ImageCarrierAnalysis.statistics(new ByteArrayInputStream(source), Set.of()));
        System.out.println("...ok");
    }

    @Test
    void comparesSampleWeightedRgbAndHandlesIdenticalAndIncompatibleImages() throws IOException {
        System.out.println("comparesSampleWeightedRgbAndHandlesIdenticalAndIncompatibleImages");
        byte[] left = concat(PNG, header(1, 1, 8, 2), imageData(0, 4, 9, 0), END);
        byte[] right = concat(PNG, header(1, 1, 8, 2), imageData(0, 7, 4, 255), END);
        Comparison compared = compare(left, right);
        assertEquals(1, compared.width());
        assertEquals(1, compared.height());
        assertEquals(List.of(Channel.RED, Channel.GREEN, Channel.BLUE),
                compared.channels().stream().map(ImageCarrierAnalysis.ChannelDistortion::channel).toList());
        assertEquals(25, compared.channels().get(1).distortion().meanSquaredError());
        assertEquals(3, compared.aggregate().sampleCount());
        assertEquals(65059.0 / 3, compared.aggregate().meanSquaredError());
        assertEquals(263.0 / 3, compared.aggregate().meanAbsoluteError());
        assertEquals(255, compared.aggregate().maxAbsoluteDeviation());
        assertEquals(1, compared.aggregate().changedSampleProportion());
        assertEquals(10 * StrictMath.log10(65025.0 * 3 / 65059), compared.aggregate().peakSignalToNoiseRatio(), 1e-12);
        assertEquals(Double.POSITIVE_INFINITY, compare(left, left).aggregate().peakSignalToNoiseRatio());
        assertEquals(0, compare(left, left).aggregate().changedSampleProportion());
        assertThrows(IOException.class, () -> compare(left, gray(1, 1, 0, 0)));
        assertThrows(IOException.class, () -> compare(gray(1, 1, 0, 0), gray(2, 1, 0, 0, 0)));
        System.out.println("...ok");
    }

    @Test
    void boundsCarrierIntakeAndKeepsCallerStreamsOpen() throws IOException {
        System.out.println("boundsCarrierIntakeAndKeepsCallerStreamsOpen");
        TrackingStream first = new TrackingStream(gray(1, 1, 0, 123));
        TrackingStream second = new TrackingStream(gray(1, 1, 0, 124));
        assertEquals(1, ImageCarrierAnalysis.compare(first, second).aggregate().meanSquaredError());
        assertFalse(first.closed);
        assertFalse(second.closed);
        assertThrows(IOException.class, () -> ImageCarrierAnalysis.inspect(new ByteArrayInputStream(new byte[0])));
        try (InputStream endless = new InputStream() {
            @Override
            public int read() {
                return 1;
            }

            @Override
            public int read(byte[] destination, int offset, int length) {
                Arrays.fill(destination, offset, offset + length, (byte) 1);
                return length;
            }
        }) {
            IOException oversized = assertThrows(IOException.class, () -> ImageCarrierAnalysis.inspect(endless));
            assertEquals("Carrier exceeds the 16 MiB encoded limit", oversized.getMessage());
        }
        System.out.println("...ok");
    }

    private static Structure inspect(byte[] data) throws IOException {
        return ImageCarrierAnalysis.inspect(new ByteArrayInputStream(data));
    }

    private static boolean has(Structure structure, Code code) {
        return structure.findings().stream().anyMatch(finding -> finding.code() == code);
    }

    private static void invalid(Code expected, byte[] input) throws IOException {
        Structure report = inspect(input);
        assertFalse(report.structurallyValid(), report::toString);
        assertFalse(report.sampleAnalysisSupported());
        assertTrue(has(report, expected), report::toString);
    }

    private static ChannelStatistics statistic(byte[] source, Statistic... selected) throws IOException {
        return ImageCarrierAnalysis.statistics(new ByteArrayInputStream(source),
                EnumSet.copyOf(Arrays.asList(selected))).getFirst();
    }

    private static Comparison compare(byte[] left, byte[] right) throws IOException {
        return ImageCarrierAnalysis.compare(new ByteArrayInputStream(left), new ByteArrayInputStream(right));
    }

    private static byte[] gray(int width, int height, int... rows) throws IOException {
        return concat(PNG, header(width, height, 8, 0), imageData(rows), END);
    }

    private static byte[] header(int width, int height, int depth, int color) {
        return chunk("IHDR", ByteBuffer.allocate(13).putInt(width).putInt(height)
                .put((byte) depth).put((byte) color).array());
    }

    private static byte[] imageData(int... data) throws IOException {
        return chunk("IDAT", compressed(data));
    }

    private static byte[] compressed(int... data) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DeflaterOutputStream zlib = new DeflaterOutputStream(bytes)) {
            for (int sample : data) {
                zlib.write(sample);
            }
        }
        return bytes.toByteArray();
    }

    private static byte[] chunk(String name, byte[] data) {
        byte[] type = name.getBytes(StandardCharsets.US_ASCII);
        CRC32 crc = new CRC32();
        crc.update(type);
        crc.update(data);
        return ByteBuffer.allocate(data.length + 12).putInt(data.length).put(type).put(data)
                .putInt((int) crc.getValue()).array();
    }

    private static byte[] concat(byte[]... parts) {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        for (byte[] part : parts) {
            bytes.writeBytes(part);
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
