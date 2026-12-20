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
 * Systematic W3 v1 Reed–Solomon code over GF(256), with primitive polynomial
 * x^8 + x^4 + x^3 + x^2 + 1 and twelve consecutive roots starting at 1.
 * The decoder uses Berlekamp–Massey and solves for error magnitudes from the
 * first syndromes once the distinct error locations are known.
 */
final class W3Parity {
    /** Number of parity bytes appended after the payload and CRC in either W3 v1 frame. */
    /* package */ static final int TRAILER_BYTES = 12;
    private static final int LIMIT = TRAILER_BYTES / 2;
    private static final int FIELD_ORDER = 255;
    private static final int REDUCTION = 0x11d;
    /** Duplicates the exponent cycle so field multiplication can index the sum of logarithms. */
    private static final int[] POWERS = new int[FIELD_ORDER * 2];
    private static final int[] LOGS = new int[FIELD_ORDER + 1];
    private static final int[] GENERATOR = initializeField();

    private W3Parity() {}

    /**
     * Produces a systematic codeword in W3 v1 transmission order.
     *
     * @param information 20 or 36 bytes containing the payload followed by its CRC
     * @return a fresh array containing the unchanged information bytes followed by twelve parity bytes
     */
    /* package */ static byte[] encode(byte[] information) {
        byte[] word = new byte[information.length + TRAILER_BYTES];
        int[] remainder = new int[TRAILER_BYTES];
        for (byte value : information) {
            int feedback = Byte.toUnsignedInt(value) ^ remainder[0];
            for (int i = 0; i < TRAILER_BYTES - 1; i++) {
                remainder[i] = remainder[i + 1] ^ multiply(feedback, GENERATOR[i + 1]);
            }
            remainder[TRAILER_BYTES - 1] = multiply(feedback, GENERATOR[TRAILER_BYTES]);
        }
        System.arraycopy(information, 0, word, 0, information.length);
        for (int i = 0; i < TRAILER_BYTES; i++) {
            word[information.length + i] = (byte) remainder[i];
        }
        return word;
    }

    /**
     * Repairs a W3 codeword with up to six unknown byte errors.
     * The caller separately verifies the corrected payload CRC.
     *
     * @param word writable 32- or 48-byte codeword, with parity at the end
     * @return {@code true} for an undamaged or corrected codeword. On {@code false}, the input is unchanged.
     */
    /* package */ static boolean repair(byte[] word) {
        int[] syndromes = syndromes(word);
        if (allZero(syndromes)) {
            return true;
        }

        int[] locator = new int[TRAILER_BYTES + 1];
        int errors = findLocator(syndromes, locator);
        if (errors == 0 || errors > LIMIT) {
            return false;
        }
        int[] positions = new int[errors];
        if (!findPositions(word.length, locator, positions)) {
            return false;
        }
        int[] magnitudes = recoverMagnitudes(word.length, positions, syndromes);
        byte[] repaired = word.clone();
        for (int i = 0; i < errors; i++) {
            repaired[positions[i]] ^= (byte) magnitudes[i];
        }
        if (!allZero(syndromes(repaired))) {
            return false;
        }
        System.arraycopy(repaired, 0, word, 0, word.length);
        return true;
    }

    private static int[] syndromes(byte[] word) {
        int[] result = new int[TRAILER_BYTES];
        for (int i = 0; i < result.length; i++) {
            int root = POWERS[i];
            int value = 0;
            for (byte symbol : word) {
                value = multiply(value, root) ^ Byte.toUnsignedInt(symbol);
            }
            result[i] = value;
        }
        return result;
    }

    private static boolean allZero(int... values) {
        for (int value : values) {
            if (value != 0) {
                return false;
            }
        }
        return true;
    }

    private static int findLocator(int[] syndromes, int... locator) {
        locator[0] = 1;
        int[] previous = locator.clone();
        int degree = 0;
        int previousDiscrepancy = 1;
        int shift = 1;
        for (int sequence = 0; sequence < syndromes.length; sequence++, shift++) {
            int discrepancy = syndromes[sequence];
            for (int i = 1; i <= degree; i++) {
                discrepancy ^= multiply(locator[i], syndromes[sequence - i]);
            }
            if (discrepancy == 0) {
                continue;
            }

            boolean grows = 2 * degree <= sequence;
            int[] original = grows ? locator.clone() : null;
            int scale = multiply(discrepancy, reciprocal(previousDiscrepancy));
            for (int i = shift; i < locator.length; i++) {
                locator[i] ^= multiply(scale, previous[i - shift]);
            }
            if (grows) {
                degree = sequence + 1 - degree;
                previous = original;
                previousDiscrepancy = discrepancy;
                shift = 0;
            }
        }
        return degree;
    }

    private static boolean findPositions(int length, int[] locator, int... positions) {
        int found = 0;
        for (int position = 0; position < length; position++) {
            int inverseLocation = POWERS[FIELD_ORDER - (length - 1 - position)];
            int value = locator[positions.length];
            for (int i = positions.length - 1; i >= 0; i--) {
                value = multiply(value, inverseLocation) ^ locator[i];
            }
            if (value == 0) {
                positions[found++] = position;
                if (found == positions.length) {
                    return true;
                }
            }
        }
        return false;
    }

    private static int[] recoverMagnitudes(int length, int[] positions, int... syndromes) {
        int errors = positions.length;
        int[][] system = new int[errors][errors + 1];
        for (int row = 0; row < errors; row++) {
            for (int col = 0; col < errors; col++) {
                system[row][col] = POWERS[row * (length - 1 - positions[col]) % FIELD_ORDER];
            }
            system[row][errors] = syndromes[row];
        }
        // Every leading square of this Vandermonde matrix is nonsingular.
        // The root scan provides distinct codeword positions, so no pivoting is needed.
        for (int pivot = 0; pivot < errors; pivot++) {
            int[] basis = system[pivot];
            int inverse = reciprocal(basis[pivot]);
            for (int col = pivot; col <= errors; col++) {
                basis[col] = multiply(basis[col], inverse);
            }
            for (int row = 0; row < errors; row++) {
                if (row != pivot) {
                    int[] target = system[row];
                    int factor = target[pivot];
                    for (int col = pivot; col <= errors; col++) {
                        target[col] ^= multiply(basis[col], factor);
                    }
                }
            }
        }
        int[] magnitudes = new int[errors];
        for (int i = 0; i < errors; i++) {
            magnitudes[i] = system[i][errors];
        }
        return magnitudes;
    }

    private static int multiply(int left, int right) {
        return left == 0 || right == 0 ? 0 : POWERS[LOGS[left] + LOGS[right]];
    }

    private static int reciprocal(int value) {
        return POWERS[FIELD_ORDER - LOGS[value]];
    }

    private static int[] initializeField() {
        int value = 1;
        for (int i = 0; i < FIELD_ORDER; i++) {
            LOGS[value] = i;
            POWERS[i] = value;
            POWERS[i + FIELD_ORDER] = value;
            value <<= 1;
            if (value > FIELD_ORDER) {
                value ^= REDUCTION;
            }
        }
        int[] generator = new int[TRAILER_BYTES + 1];
        generator[0] = 1;
        for (int root = 0; root < TRAILER_BYTES; root++) {
            for (int term = root + 1; term > 0; term--) {
                generator[term] ^= multiply(generator[term - 1], POWERS[root]);
            }
        }
        return generator;
    }
}
