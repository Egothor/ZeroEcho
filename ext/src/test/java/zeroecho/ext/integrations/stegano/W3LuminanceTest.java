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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.Arrays;
import org.junit.jupiter.api.Test;

class W3LuminanceTest {
    @Test
    void quantizesTheLeadingComponentOfAnIndependentlyDerivedRankTwoBlock() {
        System.out.println("quantizesTheLeadingComponentOfAnIndependentlyDerivedRankTwoBlock");
        // DCT rows and columns 0 and 2 have equal-magnitude entries. The
        // spatial pattern below yields the frequency submatrix [[552,384],[384,328]].
        // Its singular values are 840 and 40 with leading unit vector (4,3)/5.
        byte[] source = rankTwoSamples(206, 28, 14);

        // At interval 64, one changes 840 to 880 and keeps the singular value
        // 40. The resulting inverse sample deltas are 9.8, 1.4 and 0.2.
        byte[] marked = mark(source, 8, 8, new boolean[]{true}, 64);
        assertArrayEquals(rankTwoSamples(216, 29, 14), marked);
        assertTrue(W3Luminance.read(marked, 8, 8, 64)[0]);

        // Zero changes 840 to 848. The inverse sample deltas round to 2, 0, 0.
        byte[] zero = mark(source, 8, 8, new boolean[]{false}, 64);
        assertArrayEquals(rankTwoSamples(208, 28, 14), zero);
        assertFalse(W3Luminance.read(zero, 8, 8, 64)[0]);
        System.out.println("...ok");
    }

    @Test
    void preservesHaarDetailsAndIncompleteEdges() {
        System.out.println("preservesHaarDetailsAndIncompleteEdges");
        int width = 9;
        byte[] source = new byte[width * width];
        int[] tile = {10, 14, 21, 27};
        for (int row = 0; row < width; row++) {
            for (int col = 0; col < width; col++) {
                source[row * width + col] = (byte) tile[(row % 2) * 2 + col % 2];
            }
        }

        // All LL values are 36. Increasing their DC coefficient from
        // 144 to 176 adds four equally to each of the four original samples.
        byte[] expected = source.clone();
        for (int row = 0; row < 8; row++) {
            for (int col = 0; col < 8; col++) {
                expected[row * width + col] += 4;
            }
        }

        assertArrayEquals(expected, mark(source, width, width, new boolean[]{true}, 64));
        assertEquals(1, W3Luminance.read(expected, width, width, 64).length);
        System.out.println("...ok");
    }

    @Test
    void leavesAZeroSingularBlockUnchangedAndUsesTheReferenceVote() {
        System.out.println("leavesAZeroSingularBlockUnchangedAndUsesTheReferenceVote");
        byte[] black = new byte[64];
        assertArrayEquals(black, mark(black, 8, 8, new boolean[]{true}, 64));
        assertArrayEquals(new boolean[]{false}, W3Luminance.read(black, 8, 8, 64));

        boolean[] marginal = new boolean[257];
        Arrays.fill(marginal, 0, 128, true);
        assertArrayEquals(new boolean[]{true}, W3Luminance.pool(marginal, 1));
        assertArrayEquals(new boolean[]{true, false},
                W3Luminance.pool(new boolean[]{true, false, false}, 2));
    }

    private static byte[] mark(byte[] samples, int width, int height, boolean[] bits, int step) {
        byte[] marked = samples.clone();
        W3Luminance.embed(marked, width, height, bits, step);
        return marked;
    }

    private static byte[] rankTwoSamples(int bothPositive, int mixed, int bothNegative) {
        byte[] samples = new byte[64];
        for (int row = 0; row < 8; row++) {
            boolean rowPositive = row < 2 || row >= 6;
            for (int col = 0; col < 8; col++) {
                boolean colPositive = col < 2 || col >= 6;
                int value = rowPositive != colPositive ? mixed : (rowPositive ? bothPositive : bothNegative);
                samples[row * 8 + col] = (byte) value;
            }
        }
        return samples;
    }
}
