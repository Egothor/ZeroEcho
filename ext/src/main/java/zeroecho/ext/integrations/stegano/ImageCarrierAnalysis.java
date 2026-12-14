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

import java.io.IOException;
import java.io.InputStream;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.OptionalDouble;
import java.util.Set;

/**
 * Examines PNG and JPEG containers and measures their decoded image samples.
 *
 * <p>Each operation reads a caller-owned stream from its current position and
 * leaves it open. Calls with distinct input streams can run concurrently.
 * The encoded bound is 16 MiB per input, plus one byte read to detect overflow.
 * The structural inventory is limited to 16,384 elements and 256 scans per JPEG.
 *
 * <p>Numerical operations accept up to 2560 pixels per axis and 3,686,400
 * pixels in total. PNG must be noninterlaced, opaque, 8-bit grayscale or
 * truecolor, with neither ICC nor cICP. Measurements use stored gray or RGB
 * levels without PNG gamma or chromaticity adjustment. JPEG must use one
 * 8-bit baseline or progressive frame decoded as grayscale or sRGB without
 * an explicit ICC profile. The JPEG numerical work bound is 96 million
 * declared pixels times scans. Inputs with trailing bytes are outside the
 * numerical profile.
 *
 * <p>Structural and statistical reports describe observations. A report
 * alone cannot establish the presence or absence of an embedded payload.
 */
public final class ImageCarrierAnalysis {
    private ImageCarrierAnalysis() {}

    /**
     * Inventories the physical container and reports recognized framing violations.
     * PNG validation can inflate scanlines within bounds to verify image-data
     * framing. This operation does not construct an image raster.
     *
     * @param input caller-owned stream positioned at a PNG or JPEG signature
     * @return immutable structural report with a partial or complete physical inventory
     * @throws IOException if the input cannot be read, the signature is unsupported or an inventory bound is exceeded
     * @throws NullPointerException if input is null
     */
    public static Structure inspect(InputStream input) throws IOException {
        return CarrierStructure.read(Objects.requireNonNull(input)).structure();
    }

    /**
     * Computes selected observations for native grayscale or RGB channels.
     * Horizontal correlation is absent if there are no horizontal pairs or the
     * left or right samples of all pairs have zero variance.
     *
     * @param input caller-owned stream containing a supported PNG or JPEG
     * @param selected nonempty selection of observations
     * @return immutable list containing one gray result or three results in red, green, blue order
     * @throws IOException if reading or decoding fails, or the image is malformed, unsupported or oversized
     * @throws IllegalArgumentException if the selection is empty
     * @throws NullPointerException if an argument or selected feature is null
     */
    public static List<ChannelStatistics> statistics(InputStream input, Set<Statistic> selected) throws IOException {
        Objects.requireNonNull(input);
        Set<Statistic> selection = Set.copyOf(selected);
        if (selection.isEmpty()) {
            throw new IllegalArgumentException("Select at least one carrier statistic");
        }
        return CarrierSamples.statistics(CarrierStructure.read(input), selection);
    }

    /**
     * Measures aligned decoded samples. Both images must have equal dimensions and
     * the same gray or RGB representation. No orientation or registration is applied.
     *
     * @param reference caller-owned reference image stream
     * @param modified caller-owned second image stream
     * @return per-channel and sample-weighted aggregate errors
     * @throws IOException if an image cannot be read, decoded or compared within the supported profile
     * @throws NullPointerException if either argument is null
     */
    public static Comparison compare(InputStream reference, InputStream modified) throws IOException {
        Objects.requireNonNull(reference);
        Objects.requireNonNull(modified);
        return CarrierSamples.compare(CarrierStructure.read(reference), modified);
    }

    /** Format-declared physical element class. */
    public enum ElementKind {
        /** PNG critical chunk. */
        CRITICAL,
        /** PNG ancillary chunk, including private ancillary types. */
        ANCILLARY,
        /** JPEG marker or marker segment. */
        MARKER,
        /** JPEG APP or COM segment. */
        METADATA
    }

    /** A supported check's result or a documented inspection boundary. */
    public enum Code {
        /** Declared data length or physical framing is invalid. */
        INVALID_LENGTH,
        /** PNG chunk CRC is inconsistent with its type and data. */
        INVALID_CRC,
        /** Required container element is absent, repeated or out of sequence. */
        INVALID_ORDER,
        /** PNG chunk type or JPEG marker code is invalid. */
        INVALID_IDENTIFIER,
        /** Header fields are inconsistent or outside the format's range. */
        INVALID_HEADER,
        /** PNG bounded compressed image data or filter framing is invalid. */
        INVALID_IMAGE_DATA,
        /** Bytes follow the first validly framed end marker or chunk. */
        TRAILING_DATA,
        /** Bytes remain after the PNG zlib stream within IDAT. */
        UNUSED_IDAT_BYTES,
        /** PNG ancillary chunk type is outside the recognized type list. */
        UNKNOWN_ANCILLARY,
        /** PNG critical chunk meaning is outside the supported specification. */
        UNKNOWN_CRITICAL,
        /** PNG chunk uses a currently reserved property bit. */
        RESERVED_PROPERTY,
        /** The format is recognized but this raster feature is outside the analytical profile. */
        UNSUPPORTED_PROFILE,
        /** Declared image exceeds an applicable analysis resource limit. */
        RESOURCE_LIMIT
    }

    /**
     * Physical PNG chunk or JPEG marker.
     *
     * @param identifier chunk type, marker name or hexadecimal JPEG marker identifier
     * @param offset zero-based byte offset of the chunk length field or marker prefix
     * @param dataBytes number of declared data bytes, excluding length and checksum fields,
     *                  or zero for a marker without an associated segment
     * @param kind format-declared element class
     */
    public record Element(String identifier, int offset, int dataBytes, ElementKind kind) {}

    /**
     * A check associated with an encoded input position.
     *
     * @param code finding category
     * @param offset zero-based encoded byte offset, possibly at end of input
     */
    public record Finding(Code code, int offset) {}

    /**
     * Immutable bounded container inspection. Validation covers checked framing,
     * core header constraints and bounded PNG image-data framing. JPEG entropy,
     * metadata contents and unknown extensions are outside these validation checks.
     *
     * @param format recognized image format
     * @param width declared width in pixels, or zero when unavailable
     * @param height declared height in pixels, or zero when unavailable
     * @param sampleBits declared sample precision, or zero when unavailable
     * @param components encoded components, or zero when unavailable
     * @param sampleAnalysisSupported whether format, checked structure and declared limits permit attempting raster analysis
     * @param structurallyValid whether all checks performed found no format violation
     * @param trailingBytes bytes after the first container end, or zero when no end was reached
     * @param elements partial or complete physical inventory
     * @param findings observed checks and limits
     */
    public record Structure(ImageFormat format, int width, int height, int sampleBits, int components,
            boolean sampleAnalysisSupported, boolean structurallyValid, int trailingBytes,
            List<Element> elements, List<Finding> findings) {
        /**
         * Creates an immutable structural report.
         *
         * @param format recognized format
         * @param width declared width
         * @param height declared height
         * @param sampleBits declared sample precision
         * @param components declared component count
         * @param sampleAnalysisSupported eligibility for numerical operations
         * @param structurallyValid result of performed structural checks
         * @param trailingBytes bytes following the end
         * @param elements physical inventory
         * @param findings associated findings
         * @throws NullPointerException if a list or its entries are null
         */
        public Structure {
            elements = List.copyOf(elements);
            findings = List.copyOf(findings);
        }
    }

    /** Decoded numerical sample channel. */
    public enum Channel {
        /** Native grayscale sample. */
        GRAY,
        /** Red sample. */
        RED,
        /** Green sample. */
        GREEN,
        /** Blue sample. */
        BLUE
    }

    /** Selectable numerical observations. */
    public enum Statistic {
        /** Exact per-value histogram. */
        HISTOGRAM,
        /** Arithmetic mean and population variance. */
        MOMENTS,
        /** Empirical Shannon entropy in bits per channel sample. */
        ENTROPY,
        /** Pearson correlation of horizontal neighbors within each row. */
        HORIZONTAL_CORRELATION,
        /** Descriptive even/odd paired-bin chi-square statistic. */
        LSB_PAIRS
    }

    /**
     * First-order moments of an 8-bit channel.
     *
     * @param mean arithmetic mean in sample units
     * @param variance population variance in squared sample units
     */
    public record Moments(double mean, double variance) {}

    /**
     * Paired-bin statistic for even and next-odd levels. Each occupied pair
     * contributes squared count difference divided by the combined count.
     * The score describes balance and has no calibrated detection decision.
     *
     * @param chiSquare sum of contributions over occupied pairs
     * @param occupiedPairs number of pairs with nonzero total count
     * @param pairsWithExpectedAtLeastFive number of pairs whose total count is at least ten
     */
    public record LsbPairs(double chiSquare, int occupiedPairs, int pairsWithExpectedAtLeastFive) {}

    /**
     * Selected measurements for one decoded channel.
     *
     * @param channel sample channel
     * @param sampleCount number of decoded samples in the channel
     * @param histogram 256 immutable counts in sample order, or empty when unselected
     * @param moments first-order moments, or empty when unselected
     * @param entropy empirical Shannon entropy in bits per sample, or empty when unselected
     * @param horizontalCorrelation Pearson coefficient over within-row neighbors in [-1,1],
     *                              or empty when unselected or undefined
     * @param lsbPairs even/odd pair balance, or empty when unselected
     */
    public record ChannelStatistics(Channel channel, long sampleCount, List<Long> histogram, Optional<Moments> moments,
            OptionalDouble entropy, OptionalDouble horizontalCorrelation, Optional<LsbPairs> lsbPairs) {
        /**
         * Creates immutable measurements for a channel.
         *
         * @param channel sample channel
         * @param sampleCount number of channel samples
         * @param histogram selected histogram or empty list
         * @param moments first-order moments, or an empty optional
         * @param entropy entropy in bits per sample, or an empty optional
         * @param horizontalCorrelation horizontal correlation, or an empty optional
         * @param lsbPairs paired-bin measurement, or an empty optional
         * @throws NullPointerException if the histogram or its entries are null
         */
        public ChannelStatistics {
            histogram = List.copyOf(histogram);
        }
    }

    /**
     * Comparative errors over corresponding decoded 8-bit samples.
     *
     * @param sampleCount number of compared samples
     * @param meanSquaredError mean squared deviation in squared sample units
     * @param meanAbsoluteError mean absolute deviation in sample units
     * @param peakSignalToNoiseRatio PSNR in decibels, computed as 10 × log10(255² / MSE),
     *                               or positive infinity for identical samples
     * @param maxAbsoluteDeviation greatest absolute deviation in sample units
     * @param changedSampleProportion fraction of nonidentical samples in [0,1]
     */
    public record Distortion(long sampleCount, double meanSquaredError, double meanAbsoluteError,
            double peakSignalToNoiseRatio, int maxAbsoluteDeviation, double changedSampleProportion) {}

    /**
     * Comparative errors for a single channel.
     *
     * @param channel compared channel
     * @param distortion measured errors
     */
    public record ChannelDistortion(Channel channel, Distortion distortion) {}

    /**
     * Comparative results for equal-sized images.
     *
     * @param width image width in pixels
     * @param height image height in pixels
     * @param channels per-channel measurements in gray or RGB order
     * @param aggregate measurements over all individual channel samples
     */
    public record Comparison(int width, int height, List<ChannelDistortion> channels, Distortion aggregate) {
        /**
         * Creates an immutable comparative report.
         *
         * @param width image width
         * @param height image height
         * @param channels per-channel measurements
         * @param aggregate pooled measurements
         * @throws NullPointerException if the channel list or its entries are null
         */
        public Comparison {
            channels = List.copyOf(channels);
        }
    }
}
