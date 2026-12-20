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
import java.io.IOException;
import java.io.InputStream;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Iterator;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.Set;
import javax.imageio.ImageReader;
import javax.imageio.spi.IIORegistry;
import javax.imageio.spi.ImageReaderSpi;
import javax.imageio.stream.ImageInputStreamImpl;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Channel;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ChannelDistortion;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ChannelStatistics;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Comparison;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Distortion;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Element;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.LsbPairs;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Moments;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Statistic;

/** Computes descriptive and comparative statistics on bounded decoded scanlines. */
final class CarrierSamples {
    private static final int MIN_PAIR_COUNT = 10;
    private static final Channel[] RGB = {Channel.RED, Channel.GREEN, Channel.BLUE};
    private static final double LOG_2 = StrictMath.log(2.0);

    private CarrierSamples() {}

    /* package */ static List<ChannelStatistics> statistics(CarrierStructure carrier, Set<Statistic> selection) throws IOException { // NOPMD - Independent optional statistics share one bounded raster traversal.
        Raster image = decode(carrier);
        int width = image.getWidth();
        int height = image.getHeight();
        int channels = image.getNumBands();
        int[] row = new int[width * channels];
        boolean distribution = selection.contains(Statistic.HISTOGRAM) || selection.contains(Statistic.MOMENTS)
                || selection.contains(Statistic.ENTROPY) || selection.contains(Statistic.LSB_PAIRS);
        boolean correlation = selection.contains(Statistic.HORIZONTAL_CORRELATION);
        long[][] histograms = new long[channels][256];
        Pairs[] pairs = new Pairs[channels];
        Arrays.setAll(pairs, index -> new Pairs());
        for (int y = 0; y < height; y++) {
            image.getPixels(0, y, width, 1, row);
            for (int band = 0; band < channels; band++) {
                if (distribution) {
                    countLevels(row, band, channels, histograms[band]);
                }
                if (correlation) {
                    pairs[band].accept(row, band, channels);
                }
            }
        }
        List<ChannelStatistics> output = new ArrayList<>(channels);
        long samples = (long) width * height;
        for (int band = 0; band < channels; band++) {
            long[] histogram = histograms[band];
            output.add(new ChannelStatistics(channel(channels, band), samples,
                    selection.contains(Statistic.HISTOGRAM) ? Arrays.stream(histogram).boxed().toList() : List.of(),
                    selection.contains(Statistic.MOMENTS) ? Optional.of(moments(histogram, samples)) : Optional.empty(),
                    selection.contains(Statistic.ENTROPY) ? OptionalDouble.of(entropy(histogram, samples)) : OptionalDouble.empty(),
                    correlation ? pairs[band].correlation() : OptionalDouble.empty(),
                    selection.contains(Statistic.LSB_PAIRS) ? Optional.of(lsbPairs(histogram)) : Optional.empty()));
        }
        return List.copyOf(output);
    }

    private static void countLevels(int[] row, int band, int stride, long... histogram) {
        for (int index = band; index < row.length; index += stride) {
            histogram[row[index]]++;
        }
    }

    private static Moments moments(long[] histogram, long samples) {
        long sum = 0;
        long squares = 0;
        for (int level = 0; level < histogram.length; level++) {
            sum += histogram[level] * level;
            squares += histogram[level] * level * level;
        }
        // The declared sample cap bounds samples*squares and sum*sum below 10^18.
        return new Moments((double) sum / samples, (samples * squares - sum * sum) / ((double) samples * samples));
    }

    private static double entropy(long[] histogram, long samples) {
        double entropy = 0;
        for (long count : histogram) {
            if (count != 0) {
                double probability = (double) count / samples;
                entropy -= probability * StrictMath.log(probability) / LOG_2;
            }
        }
        return entropy;
    }

    private static LsbPairs lsbPairs(long... histogram) {
        int occupied = 0;
        int expectedAtLeastFive = 0;
        double score = 0;
        for (int level = 0; level < histogram.length; level += 2) {
            long even = histogram[level];
            long odd = histogram[level + 1];
            long count = even + odd;
            if (count != 0) {
                long difference = even - odd;
                score += (double) (difference * difference) / count;
                occupied++;
                if (count >= MIN_PAIR_COUNT) {
                    expectedAtLeastFive++;
                }
            }
        }
        return new LsbPairs(score, occupied, expectedAtLeastFive);
    }

    /* package */ static Comparison compare(CarrierStructure first, InputStream secondStream) throws IOException {
        Raster reference = decode(first);
        Raster modified = decode(CarrierStructure.read(secondStream));
        int width = reference.getWidth();
        int height = reference.getHeight();
        int channels = reference.getNumBands();
        if (modified.getWidth() != width || modified.getHeight() != height || modified.getNumBands() != channels) {
            throw new IOException("Image comparison requires equal dimensions and sample representations");
        }
        int[] left = new int[width * channels];
        int[] right = new int[left.length];
        Errors[] errors = new Errors[channels];
        Arrays.setAll(errors, index -> new Errors());
        for (int y = 0; y < height; y++) {
            reference.getPixels(0, y, width, 1, left);
            modified.getPixels(0, y, width, 1, right);
            for (int band = 0; band < channels; band++) {
                errors[band].accept(left, right, band, channels);
            }
        }
        long samples = (long) width * height;
        List<ChannelDistortion> perChannel = new ArrayList<>(channels);
        Errors aggregate = new Errors();
        for (int band = 0; band < channels; band++) {
            perChannel.add(new ChannelDistortion(channel(channels, band), errors[band].summarize(samples)));
            aggregate.merge(errors[band]);
        }
        return new Comparison(width, height, perChannel, aggregate.summarize(samples * channels));
    }

    private static Channel channel(int channels, int band) {
        return channels == 1 ? Channel.GRAY : RGB[band];
    }

    /* package */ static Raster decode(CarrierStructure carrier) throws IOException {
        if (!carrier.canDecode()) {
            if (!carrier.structure().structurallyValid() || carrier.end != carrier.bytes.length) {
                throw new IOException("Malformed image carrier");
            }
            throw new IOException("Unsupported raster analysis profile");
        }
        boolean png = carrier.format == ImageFormat.PNG;
        byte[] encoded = png ? corePng(carrier) : carrier.bytes;
        String format = png ? "PNG" : "JPEG";
        ImageReader reader = builtinReader(format);
        boolean[] warned = {false};
        reader.addIIOReadWarningListener((source, message) -> warned[0] = true);
        try (EncodedInput input = new EncodedInput(encoded)) {
            reader.setInput(input, true, true);
            BufferedImage image = reader.read(0);
            Raster raster = image.getRaster();
            int channels = raster.getNumBands();
            if (warned[0] || raster.getWidth() != carrier.width || raster.getHeight() != carrier.height
                    || channels != carrier.components || image.getColorModel().hasAlpha()
                    || (channels == 3 && !image.getColorModel().getColorSpace().isCS_sRGB())
                    || !Arrays.stream(raster.getSampleModel().getSampleSize()).allMatch(bits -> bits == 8)) {
                throw new IOException("Unsupported or damaged decoded carrier samples");
            }
            return raster;
        } finally {
            reader.dispose();
        }
    }

    private static ImageReader builtinReader(String format) throws IOException {
        Iterator<ImageReaderSpi> providers = IIORegistry.getDefaultInstance()
                .getServiceProviders(ImageReaderSpi.class, true);
        while (providers.hasNext()) {
            ImageReaderSpi provider = providers.next();
            if (provider.getClass().getModule().equals(ImageReader.class.getModule())
                    && Arrays.asList(provider.getFormatNames()).contains(format)) {
                return provider.createReaderInstance();
            }
        }
        throw new IOException("No built-in carrier image reader is available");
    }

    private static byte[] corePng(CarrierStructure carrier) {
        int length = 8;
        for (Element element : carrier.elements) {
            if (isPngRasterChunk(element.identifier())) {
                length += element.dataBytes() + 12;
            }
        }
        if (length == carrier.bytes.length) {
            return carrier.bytes;
        }
        // Ancillary metadata can change decoding or expand substantially when decompressed.
        byte[] raster = Arrays.copyOf(carrier.bytes, length);
        int target = 8;
        for (Element element : carrier.elements) {
            if (isPngRasterChunk(element.identifier())) {
                int bytes = element.dataBytes() + 12;
                System.arraycopy(carrier.bytes, element.offset(), raster, target, bytes);
                target += bytes;
            }
        }
        return raster;
    }

    private static boolean isPngRasterChunk(String type) {
        return "IHDR".equals(type) || "IDAT".equals(type) || "IEND".equals(type);
    }

    /** Provides seekable access to already buffered, privately owned encoded bytes. */
    private static final class EncodedInput extends ImageInputStreamImpl {
        private byte[] bytes;

        /* package */ EncodedInput(byte[] bytes) {
            super();
            this.bytes = bytes;
        }

        @Override
        public int read() throws IOException {
            checkClosed();
            bitOffset = 0;
            return streamPos >= bytes.length ? -1 : Byte.toUnsignedInt(bytes[(int) streamPos++]);
        }

        @Override
        public int read(byte[] destination, int offset, int length) throws IOException {
            checkClosed();
            Objects.checkFromIndexSize(offset, length, destination.length);
            bitOffset = 0;
            if (length == 0) {
                return 0;
            }
            if (streamPos >= bytes.length) {
                return -1;
            }
            int copied = Math.min(length, bytes.length - (int) streamPos);
            System.arraycopy(bytes, (int) streamPos, destination, offset, copied);
            streamPos += copied;
            return copied;
        }

        @Override
        public long length() {
            return bytes == null ? -1 : bytes.length;
        }

        @Override
        public void close() throws IOException {
            super.close();
            bytes = null;
        }
    }

    /** Accumulates adjacent sample pairs for horizontal correlation. */
    private static final class Pairs {
        private long count;
        private long left;
        private long right;
        private long leftSquare;
        private long rightSquare;
        private long product;

        /* package */ void accept(int[] row, int band, int stride) {
            for (int index = band + stride; index < row.length; index += stride) {
                int x = row[index - stride];
                int y = row[index];
                count++;
                left += x;
                right += y;
                leftSquare += x * x;
                rightSquare += y * y;
                product += x * y;
            }
        }

        /* package */ OptionalDouble correlation() {
            long leftVariance = count * leftSquare - left * left;
            long rightVariance = count * rightSquare - right * right;
            if (leftVariance == 0 || rightVariance == 0) {
                return OptionalDouble.empty();
            }
            double denominator = StrictMath.sqrt((double) leftVariance * rightVariance);
            double result = (count * product - left * right) / denominator;
            return OptionalDouble.of(Math.clamp(result, -1.0, 1.0));
        }
    }

    /** Accumulates channel distortion without storing individual sample differences. */
    private static final class Errors {
        private long absolute;
        private long squared;
        private long changed;
        private int max;

        /* package */ void accept(int[] left, int[] right, int band, int stride) {
            for (int index = band; index < left.length; index += stride) {
                int difference = Math.abs(left[index] - right[index]);
                absolute += difference;
                squared += difference * difference;
                max = Math.max(max, difference);
                if (difference != 0) {
                    changed++;
                }
            }
        }

        /* package */ void merge(Errors other) {
            absolute += other.absolute;
            squared += other.squared;
            changed += other.changed;
            max = Math.max(max, other.max);
        }

        /* package */ Distortion summarize(long count) {
            double mse = (double) squared / count;
            double psnr = squared == 0 ? Double.POSITIVE_INFINITY : 10 * StrictMath.log10(65_025.0 / mse);
            return new Distortion(count, mse, (double) absolute / count, psnr, max, (double) changed / count);
        }
    }
}
