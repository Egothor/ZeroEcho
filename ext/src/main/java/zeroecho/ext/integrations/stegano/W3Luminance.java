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

/**
 * Maps W3 v1 frame bits to one leading singular value per complete 8×8 tile.
 *
 * <p>A 2×2 Haar low-pass reduction followed by a 4×4 orthonormal DCT defines
 * the frequency tile. Embedding changes only its leading singular component.
 * The inverse update retains the other components and the three Haar detail
 * bands before sample rounding and clipping.
 */
final class W3Luminance {
    private static final int BAND = 4;
    private static final int TILE = 2 * BAND;
    private static final int MATRIX_SIZE = BAND * BAND;
    /** Orthonormal DCT coefficients indexed by frequency and spatial position. */
    private static final double[] BASIS = cosineBasis();

    private W3Luminance() {}

    /**
     * Embeds one cyclic frame bit per complete tile in raster order.
     * Incomplete edges and zero-magnitude tiles retain their input samples.
     *
     * @param samples writable plane holding unsigned 8-bit luminance, in row-major order
     * @param width plane width in samples, at least eight
     * @param height plane height in samples, at least eight
     * @param bits nonempty frame bit sequence, at most the number of complete tiles
     * @param step positive quantization interval in singular-value units
     * @throws IllegalArgumentException if the geometry, frame length or interval is invalid
     */
    /* package */ static void embed(byte[] samples, int width, int height, boolean[] bits, int step) {
        int tiles = tileCount(samples, width, height, step);
        if (bits.length == 0 || bits.length > tiles) {
            throw new IllegalArgumentException("Invalid W3 bit count");
        }
        TileWorkspace workspace = new TileWorkspace();
        int columns = width / TILE;
        for (int tile = 0; tile < tiles; tile++) {
            int offset = tile / columns * TILE * width + tile % columns * TILE;
            double magnitude = workspace.measure(samples, offset, width);
            if (magnitude > 0) {
                double offsetInBin = bits[tile % bits.length] ? 0.75 : 0.25;
                double target = (Math.floor(magnitude / step) + offsetInBin) * step;
                workspace.adjust(samples, offset, width, (target - magnitude) / magnitude);
            }
        }
    }

    /**
     * Computes raw tile decisions before repetition voting.
     *
     * @param samples unsigned 8-bit luminance plane in row-major order
     * @param width plane width in samples, at least eight
     * @param height plane height in samples, at least eight
     * @param step positive quantization interval in singular-value units
     * @return one raw decision per complete tile, in raster order
     * @throws IllegalArgumentException if the geometry or interval is invalid
     */
    /* package */ static boolean[] read(byte[] samples, int width, int height, int step) {
        boolean[] observations = new boolean[tileCount(samples, width, height, step)];
        TileWorkspace workspace = new TileWorkspace();
        int columns = width / TILE;
        for (int tile = 0; tile < observations.length; tile++) {
            int offset = tile / columns * TILE * width + tile % columns * TILE;
            observations[tile] = workspace.measure(samples, offset, width) % step > step * 0.5;
        }
        return observations;
    }

    /**
     * Pools tiles assigned to each frame position using the strict W3 v1 threshold.
     * A fraction of ones greater than 127/255 yields one. This includes exact ties.
     *
     * @param observations raw tile decisions in raster order
     * @param length positive frame length in bits, at most the observation count
     * @return recovered frame bits in transmission order
     * @throws IllegalArgumentException if the frame length is invalid
     */
    /* package */ static boolean[] pool(boolean[] observations, int length) {
        if (length <= 0 || length > observations.length) {
            throw new IllegalArgumentException("Invalid W3 bit count");
        }
        boolean[] bits = new boolean[length];
        for (int i = 0; i < length; i++) {
            int positive = 0;
            int total = 0;
            for (int j = i; j < observations.length; j += length) {
                positive += observations[j] ? 1 : 0;
                total++;
            }
            bits[i] = 255L * positive > 127L * total;
        }
        return bits;
    }

    private static int tileCount(byte[] samples, int width, int height, int step) {
        if (width < TILE || height < TILE || (long) width * height != samples.length || step <= 0) {
            throw new IllegalArgumentException("Invalid W3 luminance plane or step");
        }
        int columns = width / TILE;
        return columns * (height / TILE);
    }

    private static double[] cosineBasis() {
        double[] basis = new double[MATRIX_SIZE];
        for (int k = 0; k < BAND; k++) {
            double scale = Math.sqrt((k == 0 ? 1.0 : 2.0) / BAND);
            for (int x = 0; x < BAND; x++) {
                basis[k * BAND + x] = scale * Math.cos(Math.PI * k * (x + 0.5) / BAND);
            }
        }
        return basis;
    }

    /** Mutable workspace owned by one plane operation and reused across its tiles. */
    private static final class TileWorkspace {
        /** Bounds the work of the 4×4 symmetric eigenproblem per tile. */
        private static final int MAX_ROTATIONS = 64;
        private final double[] bands = new double[MATRIX_SIZE];
        private final double[] rowFrequencies = new double[MATRIX_SIZE];
        private final double[] frequencies = new double[MATRIX_SIZE];
        private final double[] gram = new double[MATRIX_SIZE];
        private final double[] vectors = new double[MATRIX_SIZE];
        private final double[] projection = new double[BAND];
        private final double[] vertical = new double[BAND];
        private final double[] horizontal = new double[BAND];
        private int leading;

        private double measure(byte[] samples, int offset, int stride) {
            transformFrequency(samples, offset, stride);
            buildGramMatrix();
            findLeadingVector();

            double squared = 0;
            for (int row = 0; row < BAND; row++) {
                double value = 0;
                for (int col = 0; col < BAND; col++) {
                    value += frequencies[row * BAND + col] * vectors[col * BAND + leading];
                }
                projection[row] = value;
                squared += value * value;
            }
            return Math.sqrt(squared);
        }

        private void transformFrequency(byte[] samples, int offset, int stride) {
            for (int y = 0; y < BAND; y++) {
                for (int x = 0; x < BAND; x++) {
                    int top = offset + 2 * y * stride + 2 * x;
                    int sum = Byte.toUnsignedInt(samples[top]) + Byte.toUnsignedInt(samples[top + 1])
                            + Byte.toUnsignedInt(samples[top + stride]) + Byte.toUnsignedInt(samples[top + stride + 1]);
                    bands[y * BAND + x] = sum * 0.5;
                }
            }

            // The orthonormal 2-D DCT is separable, so each pass uses the same basis.
            for (int row = 0; row < BAND; row++) {
                for (int k = 0; k < BAND; k++) {
                    double value = 0;
                    for (int x = 0; x < BAND; x++) {
                        value += bands[row * BAND + x] * BASIS[k * BAND + x];
                    }
                    rowFrequencies[row * BAND + k] = value;
                }
            }
            for (int col = 0; col < BAND; col++) {
                for (int k = 0; k < BAND; k++) {
                    double value = 0;
                    for (int y = 0; y < BAND; y++) {
                        value += BASIS[k * BAND + y] * rowFrequencies[y * BAND + col];
                    }
                    frequencies[k * BAND + col] = value;
                }
            }
        }

        private void buildGramMatrix() {
            for (int i = 0; i < BAND; i++) {
                for (int j = 0; j < BAND; j++) {
                    double value = 0;
                    for (int k = 0; k < BAND; k++) {
                        value += frequencies[k * BAND + i] * frequencies[k * BAND + j];
                    }
                    gram[i * BAND + j] = value;
                    vectors[i * BAND + j] = i == j ? 1.0 : 0.0;
                }
            }
        }

        private void findLeadingVector() {
            // Diagonalize F^T F with symmetric Jacobi rotations. Its leading
            // eigenvector is the leading right singular vector of F.
            for (int iteration = 0; iteration < MAX_ROTATIONS; iteration++) {
                int first = 0;
                int second = 1;
                double peak = 0;
                double scale = 0;
                for (int i = 0; i < BAND; i++) {
                    scale = Math.max(scale, gram[i * BAND + i]);
                    for (int j = i + 1; j < BAND; j++) {
                        double coupling = Math.abs(gram[i * BAND + j]);
                        if (coupling > peak) {
                            peak = coupling;
                            first = i;
                            second = j;
                        }
                    }
                }
                if (peak <= 8 * Math.ulp(scale)) {
                    break;
                }
                annihilate(first, second);
            }
            leading = 0;
            for (int i = 1; i < BAND; i++) {
                if (gram[i * BAND + i] > gram[leading * BAND + leading]) {
                    leading = i;
                }
            }
        }

        private void annihilate(int p, int q) {
            int pp = p * BAND + p;
            int qq = q * BAND + q;
            double coupling = gram[p * BAND + q];
            double difference = gram[qq] - gram[pp];
            double tangent = 2 * coupling / (difference + Math.copySign(Math.hypot(difference, 2 * coupling),
                    difference));
            double cosine = 1.0 / Math.sqrt(1 + tangent * tangent);
            double sine = cosine * tangent;
            gram[pp] -= tangent * coupling;
            gram[qq] += tangent * coupling;
            gram[p * BAND + q] = 0;
            gram[q * BAND + p] = 0;
            for (int i = 0; i < BAND; i++) {
                int left = i * BAND + p;
                int right = i * BAND + q;
                if (i != p && i != q) {
                    double first = gram[left] * cosine - gram[right] * sine;
                    double second = gram[left] * sine + gram[right] * cosine;
                    gram[left] = first;
                    gram[p * BAND + i] = first;
                    gram[right] = second;
                    gram[q * BAND + i] = second;
                }

                double first = vectors[left];
                double second = vectors[right];
                vectors[left] = first * cosine - second * sine;
                vectors[right] = first * sine + second * cosine;
            }
        }

        private void adjust(byte[] samples, int offset, int stride, double fraction) {
            // Transform the two vectors of the rank-one change back to the
            // low-pass band. Its inverse Haar coefficient is equal at all four samples.
            double scaledFraction = 0.5 * fraction;
            for (int i = 0; i < BAND; i++) {
                double left = 0;
                double right = 0;
                for (int k = 0; k < BAND; k++) {
                    left += BASIS[k * BAND + i] * projection[k];
                    right += BASIS[k * BAND + i] * vectors[k * BAND + leading];
                }
                vertical[i] = left * scaledFraction;
                horizontal[i] = right;
            }
            for (int y = 0; y < BAND; y++) {
                for (int x = 0; x < BAND; x++) {
                    double delta = vertical[y] * horizontal[x];
                    int top = offset + 2 * y * stride + 2 * x;
                    add(samples, top, delta);
                    add(samples, top + 1, delta);
                    add(samples, top + stride, delta);
                    add(samples, top + stride + 1, delta);
                }
            }
        }

        private static void add(byte[] samples, int index, double delta) {
            samples[index] = (byte) Math.clamp(Math.round(Byte.toUnsignedInt(samples[index]) + delta), 0, 255);
        }
    }
}
