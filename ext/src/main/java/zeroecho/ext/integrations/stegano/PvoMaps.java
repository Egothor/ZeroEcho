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
import java.util.BitSet;

/** Losslessly represents the two logical maps shared by dPVO and I-DPVO. */
final class PvoMaps {
    private static final int AMBIGUOUS_GAP = 1;
    /* package */ record Membership(BitSet ambiguous, BitSet certain) {}

    private PvoMaps() {}

    /* package */ static Membership membership(byte[] plane, int width, int activeRows) {
        BitSet ambiguous = new BitSet();
        BitSet certain = new BitSet();
        int slot = 0;
        for (int row = 0; row < activeRows; row++) {
            for (int column = 0; column + 2 < width; column += 3) {
                int i = row * width + column;
                int a = plane[i] & 255;
                int b = plane[i + 1] & 255;
                int c = plane[i + 2] & 255;
                int low = Math.min(a, Math.min(b, c));
                int high = Math.max(a, Math.max(b, c));
                int middle = a + b + c - low - high;
                classifyGap(middle - low, slot++, ambiguous, certain);
                classifyGap(high - middle, slot++, ambiguous, certain);
            }
        }
        return new Membership(ambiguous, certain);
    }

    private static void classifyGap(int gap, int slot, BitSet ambiguous, BitSet certain) {
        if (gap == AMBIGUOUS_GAP) {
            ambiguous.set(slot);
        } else if (gap > AMBIGUOUS_GAP) {
            certain.set(slot);
        }
    }

    /* package */ static BitSet boundaryCandidates(byte[] plane, int width, int activeRows) {
        BitSet candidates = new BitSet();
        int activeWidth = width - width % 3;
        for (int row = 0; row < activeRows; row++) {
            for (int i = row * width; i < row * width + activeWidth; i++) {
                int sample = plane[i] & 255;
                if (sample <= 1 || sample >= 254) {
                    candidates.set(i);
                }
            }
        }
        return candidates;
    }

    /* package */ static void packFlags(BitSet positions, BitSet values, BitSet packed, int start) {
        int i = start;
        for (int position = positions.nextSetBit(0); position >= 0; position = positions.nextSetBit(position + 1)) {
            packed.set(i++, values.get(position));
        }
    }

    /* package */ static void unpackFlags(BitSet positions, BitSet packed, BitSet values, int start) {
        int i = start;
        for (int position = positions.nextSetBit(0); position >= 0; position = positions.nextSetBit(position + 1)) {
            values.set(position, packed.get(i++));
        }
    }

    /* package */ static byte[] compress(byte[] raw) throws IOException {
        return RdhIo.deflate(raw);
    }

    /* package */ static byte[] inflate(byte[] compressed, int length) throws IOException {
        return RdhIo.inflateExact(compressed, length);
    }
}
