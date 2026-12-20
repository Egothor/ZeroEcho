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

/** Spatial UNIWARD additive unit-change costs, implemented by separable convolution. */
final class SpatialUniwardCost {
    private static final int TAPS = 16;
    private static final int HALO = TAPS - 1;
    private static final double[] HIGH = {
        -0.054_415_842_2, 0.312_871_590_9, -0.675_630_736_3, 0.585_354_683_7,
        0.015_829_105_3, -0.284_015_543_0, -0.000_472_484_6, 0.128_747_426_6,
        0.017_369_301_0, -0.044_088_253_9, -0.013_981_027_9, 0.008_746_094_0,
        0.004_870_353_0, -0.000_391_740_4, -0.000_675_449_4, -0.000_117_476_8
    };
    private static final double[] LOW = lowPass();

    private SpatialUniwardCost() {}

    /* package */ static double[] compute(byte[] pixels, int width, int height) {
        int stride = width + HALO;
        double[] lineFilter = new double[(height + 2 * HALO) * stride];
        double[] inverseResidual = new double[(height + HALO) * stride];
        double[] costs = new double[width * height];
        int[] horizontalMirror = mirror(width);
        int[] verticalMirror = mirror(height);
        addBand(pixels, width, height, LOW, HIGH, horizontalMirror, verticalMirror, lineFilter, inverseResidual, costs);
        addBand(pixels, width, height, HIGH, LOW, horizontalMirror, verticalMirror, lineFilter, inverseResidual, costs);
        addBand(pixels, width, height, HIGH, HIGH, horizontalMirror, verticalMirror, lineFilter, inverseResidual, costs);
        return costs;
    }

    // Share per-image scratch buffers among all three bands to bound memory usage.
    @SuppressWarnings("PMD.ExcessiveParameterList")
    private static void addBand(byte[] pixels, int width, int height, double[] vertical, double[] horizontal,
            int[] mirrorX, int[] mirrorY, double[] line, double[] inverse, double... costs) {
        int stride = width + HALO;
        for (int y = 0; y < height + 2 * HALO; y++) {
            int source = mirrorY[y] * width;
            for (int x = 0; x < stride; x++) {
                double sum = 0;
                for (int tap = 0; tap < TAPS; tap++) {
                    sum += horizontal[tap] * Byte.toUnsignedInt(pixels[source + mirrorX[x + HALO - tap]]);
                }
                line[y * stride + x] = sum;
            }
        }
        for (int y = 0; y < height + HALO; y++) {
            for (int x = 0; x < stride; x++) {
                double residual = 0;
                for (int tap = 0; tap < TAPS; tap++) {
                    residual += vertical[tap] * line[(y + HALO - tap) * stride + x];
                }
                inverse[y * stride + x] = 1.0 / (1.0 + Math.abs(residual));
            }
        }
        // Every inverse residual now exists, so the first workspace can hold the adjoint's rows.
        for (int y = 0; y < height + HALO; y++) {
            for (int x = 0; x < width; x++) {
                double sum = 0;
                for (int tap = 0; tap < TAPS; tap++) {
                    sum += Math.abs(horizontal[tap]) * inverse[y * stride + x + tap];
                }
                line[y * width + x] = sum;
            }
        }
        for (int y = 0; y < height; y++) {
            for (int x = 0; x < width; x++) {
                double sum = 0;
                for (int tap = 0; tap < TAPS; tap++) {
                    sum += Math.abs(vertical[tap]) * line[(y + tap) * width + x];
                }
                costs[y * width + x] += sum;
            }
        }
    }

    private static int[] mirror(int length) {
        int[] indices = new int[length + 2 * HALO];
        for (int i = 0; i < indices.length; i++) {
            int reflected = Math.floorMod(i - HALO, 2 * length);
            indices[i] = reflected < length ? reflected : 2 * length - 1 - reflected;
        }
        return indices;
    }

    private static double[] lowPass() {
        double[] taps = new double[TAPS];
        for (int i = 0; i < TAPS; i++) {
            taps[i] = (i % 2 == 0 ? 1 : -1) * HIGH[TAPS - 1 - i];
        }
        return taps;
    }
}
