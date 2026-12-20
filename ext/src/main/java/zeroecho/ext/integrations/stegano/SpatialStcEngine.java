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

import java.util.Arrays;
import java.util.Random;

/** Binary payload-limited syndrome-trellis coding over sample parities. */
final class SpatialStcEngine {
    /* package */ static final int COLUMNS = 6;
    private static final int[] MASKS = {33, 35, 39, 45, 51, 63};
    private static final int HEIGHT = 6;
    private static final int MAX_SAMPLE = 255;
    private static final long LAYOUT_SEED = 0x5A53544301L;

    private SpatialStcEngine() {}

    /* package */ static int[] order(int pixels) {
        int[] order = new int[pixels];
        for (int i = 0; i < pixels; i++) {
            order[i] = i;
        }
        Random random = new Random(LAYOUT_SEED);
        for (int i = pixels - 1; i > 0; i--) {
            int other = random.nextInt(i + 1);
            int sample = order[i];
            order[i] = order[other];
            order[other] = sample;
        }
        return order;
    }

    /* package */ static void embed(byte[] green, int width, int[] order, double[] costs, byte[] frame) {
        optimize(green, width, order, costs, frame, frame.length * Byte.SIZE, MASKS, HEIGHT);
    }

    /* package */ static byte[] read(byte[] green, int[] order, int bytes) {
        return syndrome(green, order, bytes * Byte.SIZE, MASKS);
    }

    /* package */ static void optimize(byte[] green, int width, int[] order, double[] costs, byte[] message, int bits,
            int[] columns, int height) {
        int states = 1 << height;
        double[] previous = new double[states];
        double[] next = new double[states];
        Arrays.fill(previous, Double.POSITIVE_INFINITY);
        previous[0] = 0.0;
        long[] decisions = new long[bits * columns.length];
        int offset = 0;
        for (int row = 0; row < bits; row++) {
            int activeRows = (1 << Math.min(height, bits - row)) - 1;
            for (int column : columns) {
                int sample = order[offset];
                int mask = column & activeRows;
                int parity = green[sample] & 1;
                double change = costs[sample];
                double penaltyZero = parity == 0 ? 0.0 : change;
                double penaltyOne = parity == 0 ? change : 0.0;
                long ones = 0;
                for (int state = 0; state < states; state++) {
                    double zero = previous[state] + penaltyZero;
                    double one = previous[state ^ mask] + penaltyOne;
                    if (one < zero) {
                        next[state] = one;
                        ones |= 1L << state;
                    } else {
                        next[state] = zero;
                    }
                }
                decisions[offset++] = ones;
                double[] swap = previous;
                previous = next;
                next = swap;
            }
            int bit = bit(message, row);
            for (int state = 0; state < states / 2; state++) {
                previous[state] = previous[2 * state + bit];
            }
            Arrays.fill(previous, states / 2, states, Double.POSITIVE_INFINITY);
        }
        int state = 0;
        for (int row = bits - 1; row >= 0; row--) {
            int activeRows = (1 << Math.min(height, bits - row)) - 1;
            state = (state << 1) | bit(message, row);
            for (int column = columns.length - 1; column >= 0; column--) {
                int sample = order[--offset];
                int chosen = (int) (decisions[offset] >>> state) & 1;
                if (chosen != (green[sample] & 1)) {
                    green[sample] = alternate(green[sample], width, sample);
                }
                if (chosen != 0) {
                    state ^= columns[column] & activeRows;
                }
            }
        }
    }

    /* package */ static byte[] syndrome(byte[] green, int[] order, int bits, int... columns) {
        byte[] packed = new byte[(bits + 7) / Byte.SIZE];
        int state = 0;
        int offset = 0;
        for (int row = 0; row < bits; row++) {
            for (int column : columns) {
                if ((green[order[offset++]] & 1) != 0) {
                    state ^= column;
                }
            }
            packed[row / Byte.SIZE] |= (byte) ((state & 1) << (7 - row % Byte.SIZE));
            state >>>= 1;
        }
        return packed;
    }

    private static int bit(byte[] message, int row) {
        return (message[row / Byte.SIZE] >>> (7 - row % Byte.SIZE)) & 1;
    }

    private static byte alternate(byte sample, int width, int index) {
        int value = Byte.toUnsignedInt(sample);
        if (value == 0) {
            return 1;
        }
        if (value == MAX_SAMPLE) {
            return (byte) (MAX_SAMPLE - 1);
        }
        return (byte) (value + (((index / width + index % width) & 1) == 0 ? 1 : -1));
    }
}
