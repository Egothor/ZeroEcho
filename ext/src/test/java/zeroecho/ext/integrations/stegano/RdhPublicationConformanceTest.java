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
import static org.junit.jupiter.api.Assertions.assertNotNull;

import java.io.IOException;
import java.util.Arrays;
import java.util.BitSet;
import org.junit.jupiter.api.Test;

/** Checks published stage values and independently calculated boundary cases. */
class RdhPublicationConformanceTest {
    @Test
    void matchesTheForwardAndBackwardStagesInBothPvoPapers() throws IOException {
        // dPVO Figures 2 and 4, pp. 12–13. Each group bit is indexed by triple, min first.
        assertPaperStages(
                samples(161, 160, 162, 159, 161, 160, 201, 205, 242, 242, 243, 199),
                samples(161, 159, 163, 158, 161, 160, 200, 205, 243, 242, 244, 198),
                samples(161, 160, 162, 158, 161, 160, 201, 205, 243, 242, 244, 198));
        // I-DPVO Figures 4 and 5, printed pp. 585–586. The example uses a single cycle.
        assertPaperStages(
                samples(166, 165, 167, 164, 166, 165, 206, 210, 247, 247, 248, 204),
                samples(166, 164, 168, 163, 166, 165, 205, 210, 248, 247, 249, 203),
                samples(166, 165, 167, 163, 166, 165, 206, 210, 248, 247, 249, 203));
    }

    @Test
    void checksDpvoTieMembershipAndBoundaryFlagsIndependentlyOfIteration() throws IOException {
        // dPVO Eq. (6) makes both endpoint ties before sorting. The equal minimum
        // pair [0,0] carries no bit. The maximum pair [14,15] consumes the second 1.
        byte[] source = samples(0, 1, 1, 13, 10, 10, 14, 11, 11, 254, 255, 1, 0, 2, 2, 255);
        byte[] expected = samples(1, 1, 1, 13, 10, 10, 15, 11, 11, 254, 254, 0, 0, 2, 2, 255);
        byte[] normalized = samples(1, 1, 1, 13, 10, 10, 14, 11, 11, 254, 254, 1, 1, 2, 2, 255);
        BitSet members = flags(3, 5, 6, 8);
        BitSet boundaries = flags(0, 10, 12);
        byte[] stream = samples(0xC0);

        DpvoEngine.Encoded cycle = DpvoEngine.encode(source, 16, 1, stream, 2);
        assertNotNull(cycle);
        assertArrayEquals(expected, cycle.marked());
        assertEquals(members, cycle.members());
        assertEquals(boundaries, cycle.boundaries());
        assertEquals(1, cycle.forwardSlots());
        assertEquals(1, cycle.backwardSlots());

        DpvoEngine.Decoded inverse = DpvoEngine.decode(expected, 16, 1, members, 2);
        assertArrayEquals(normalized, inverse.normalized());
        assertArrayEquals(stream, inverse.stream());
        DpvoEngine.restoreBoundaries(inverse.normalized(), boundaries);
        assertArrayEquals(source, inverse.normalized());
    }

    @Test
    void matchesTheHorizontalAndVerticalStatesWhenACycleIntroducesZeroes() throws IOException {
        // I-DPVO Fig. 1 repeats preprocessing on the marked predecessor, before
        // the next orientation from Fig. 2. A5 splits as 101001 then 01.
        byte[] source = samples(1, 2, 2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 2, 3, 3, 2, 3, 3);
        byte[] horizontal = samples(0, 2, 2, 1, 2, 2, 0, 2, 2, 1, 2, 2, 2, 3, 3, 1, 3, 3);
        byte[] verticalInput = samples(0, 0, 2, 2, 2, 3, 2, 2, 3, 1, 1, 1, 2, 2, 3, 2, 2, 3);
        byte[] verticalNormalized = samples(1, 1, 2, 2, 2, 3, 2, 2, 3, 1, 1, 1, 2, 2, 3, 2, 2, 3);
        byte[] vertical = samples(1, 1, 2, 2, 2, 4, 2, 2, 3, 1, 1, 1, 2, 2, 3, 2, 2, 3);
        byte[] marked = samples(1, 2, 2, 1, 2, 2, 1, 2, 2, 1, 2, 2, 2, 4, 3, 1, 3, 3);

        DpvoEngine.Encoded first = DpvoEngine.encode(source, 6, 3, samples(0xA4), 6);
        assertNotNull(first);
        assertArrayEquals(horizontal, first.marked());
        assertEquals(flags(0, 4, 10), first.members());
        assertEquals(6, first.forwardSlots());
        assertEquals(0, first.backwardSlots());

        DpvoEngine.Encoded second = DpvoEngine.encode(verticalInput, 3, 6, samples(0x40), 2);
        assertNotNull(second);
        assertArrayEquals(vertical, second.marked());
        assertEquals(flags(3), second.members());
        assertEquals(flags(0, 1), second.boundaries());
        assertEquals(5, second.forwardSlots());
        assertEquals(0, second.backwardSlots());
        DpvoEngine.Decoded inverse = DpvoEngine.decode(vertical, 3, 6, flags(3), 2);
        assertArrayEquals(samples(0x40), inverse.stream());
        assertArrayEquals(verticalNormalized, inverse.normalized());
        DpvoEngine.restoreBoundaries(inverse.normalized(), flags(0, 1));
        assertArrayEquals(verticalInput, inverse.normalized());

        IdpvoCodec.Marked result = IdpvoCodec.embed(IdpvoVerification.png(source, 6, 3), samples(0xA5));
        assertEquals(2, result.cycles());
        assertArrayEquals(marked, IdpvoVerification.samples(result.png(), 6, 3));
        IdpvoCodec.Recovered recovered = IdpvoCodec.recover(result.png());
        assertArrayEquals(samples(0xA5), recovered.payload());
        assertArrayEquals(source, IdpvoVerification.samples(recovered.image(), 6, 3));
    }

    @Test
    void checksSel32LaterTileSubstitutionAndZeroDistortionStop() throws IOException {
        // SEL-32 §3.1 and §3.7. (row 0, col 32) lies in a later tile than
        // (row 1, col 31), so NE is replaced with N before the mean prediction.
        int width = 34;
        int height = 5;
        byte[] source = new byte[width * height];
        Arrays.fill(source, (byte) 100);
        source[32] = (byte) 200;
        source[4 * width + 22] = 101;
        byte[] marked = source.clone();
        for (int column : new int[]{1, 3, 6, 8, 31}) {
            marked[width + column] = 101;
        }

        byte[] payload = samples(0xA5);
        assertEquals(100, Sel32Engine.predict(source, width, 1, 31, 9));
        Sel32Engine.Attempt encoded = Sel32Engine.attempt(source, width, height, 1,
                Sel32Engine.FIXED, 9, 0, 0, payload);
        assertNotNull(encoded);
        assertArrayEquals(marked, encoded.marked());
        assertEquals(5, encoded.activeDistortion());
        assertEquals(1, encoded.tiles());
        assertArrayEquals(new byte[128], encoded.map());
        Sel32Engine.Recovery restored = Sel32Engine.recover(marked, width, height, 1,
                Sel32Engine.FIXED, 9, 0, 0, 1, new byte[128], 1);
        assertArrayEquals(source, restored.cover());
        assertArrayEquals(payload, restored.payload());

        // The northeast sample of the first row of the next tile band is causal.
        byte[] nextTileBand = new byte[width * 33];
        Arrays.fill(nextTileBand, (byte) 100);
        nextTileBand[31 * width + 32] = (byte) 200;
        assertEquals(150, Sel32Engine.predict(nextTileBand, width, 32, 31, 9));
    }

    @Test
    void checksSel32SignedFloorAndTheDocumentedQuantileConvention() {
        byte[] context = samples(0, 10, 40, 20, 30, 50, 80, 90, 100);
        // Eligible complexities are 30, 70, 90, 110. This is the v1
        // nearest-rank convention for the publication's ten percentiles.
        assertArrayEquals(new int[]{30, 30, 70, 70, 70, 90, 90, 110, 110, 110},
                Sel32Engine.cutoffs(context, 3, 3));
        // W = N = 70 and NW = 73. Both signed halves floor −3/2 to −2.
        assertEquals(68, Sel32Engine.predict(samples(73, 70, 70, 70), 2, 1, 1, 7));
        assertEquals(68, Sel32Engine.predict(samples(73, 70, 70, 70), 2, 1, 1, 8));
    }

    @Test
    void leavesAnOverflowingSel32ExpansionUnchangedAndRetriesTheBit() throws IOException {
        int width = 34;
        int height = 5;
        byte[] source = new byte[width * height];
        Arrays.fill(source, (byte) 100);
        source[1] = 1;
        source[width + 1] = 0;
        byte[] payload = samples(0x40);
        // §3.1. With N and T=1, the first residual −1 expanded with bit zero
        // would produce −1. The next eligible position consumes that same bit.
        byte[] marked = source.clone();
        marked[width + 3] = 101;
        marked[2 * width + 1] = 102;
        byte[] map = new byte[128];
        map[4] = 0x40;

        Sel32Engine.Attempt encoded = Sel32Engine.attempt(source, width, height, 1,
                Sel32Engine.FIXED, 4, 1, 0, payload);
        assertNotNull(encoded);
        assertArrayEquals(marked, encoded.marked());
        assertArrayEquals(map, encoded.map());
        assertEquals(5, encoded.activeDistortion());
        Sel32Engine.Recovery restored = Sel32Engine.recover(marked, width, height, 1,
                Sel32Engine.FIXED, 4, 1, 0, 1, map, 1);
        assertArrayEquals(source, restored.cover());
        assertArrayEquals(payload, restored.payload());
    }

    @Test
    void includesAnUnchangedFinalTileInSel32MapCoverage() throws IOException {
        int width = 34;
        int height = 5;
        byte[] source = new byte[width * height];
        Arrays.fill(source, (byte) 100);
        byte[] payload = samples(0x80, 0, 0, 0, 0, 0, 0, 0);
        byte[] marked = source.clone();
        marked[width + 1] = 101;
        // §3.7. Tile zero carries 93 of the 98 bits. The five zeroes in tile
        // one change no samples, but that tile still belongs to the map.
        byte[] map = new byte[256];
        Sel32Engine.Attempt encoded = Sel32Engine.attempt(source, width, height, 1,
                Sel32Engine.FIXED, 3, 0, 0, payload);
        assertNotNull(encoded);
        assertArrayEquals(marked, encoded.marked());
        assertArrayEquals(map, encoded.map());
        assertEquals(2, encoded.tiles());
        assertEquals(1, encoded.activeDistortion());
        Sel32Engine.Recovery restored = Sel32Engine.recover(marked, width, height, 1,
                Sel32Engine.FIXED, 3, 0, 0, payload.length, map, 2);
        assertArrayEquals(source, restored.cover());
        assertArrayEquals(payload, restored.payload());
    }

    private static void assertPaperStages(byte[] original, byte[] forward, byte[] marked) throws IOException {
        int[] counts = {2, 2, 0, 1};
        int[] bits = {0xC0, 0x80, 0, 0x80};
        // An isolated triple has at most one member in each group and therefore
        // no pair to change its forward output. Check each published intermediate.
        for (int triple = 0; triple < counts.length; triple++) {
            int from = 3 * triple;
            DpvoEngine.Encoded stage = DpvoEngine.encode(Arrays.copyOfRange(original, from, from + 3),
                    3, 1, samples(bits[triple]), counts[triple]);
            assertNotNull(stage);
            assertArrayEquals(Arrays.copyOfRange(forward, from, from + 3), stage.marked());
            assertEquals(counts[triple], stage.forwardSlots());
            assertEquals(0, stage.backwardSlots());
        }

        byte[] bitsInPhaseOrder = samples(0xEC);
        BitSet membership = flags(0, 1, 2, 4, 5, 6, 7);
        DpvoEngine.Encoded complete = DpvoEngine.encode(original, 3, 4, bitsInPhaseOrder, 6);
        assertNotNull(complete);
        assertArrayEquals(marked, complete.marked());
        assertEquals(membership, complete.members());
        assertEquals(5, complete.forwardSlots());
        assertEquals(1, complete.backwardSlots());
        DpvoEngine.Decoded inverse = DpvoEngine.decode(marked, 3, 4, membership, 6);
        assertArrayEquals(original, inverse.normalized());
        assertArrayEquals(bitsInPhaseOrder, inverse.stream());
    }

    private static BitSet flags(int... indexes) {
        BitSet flags = new BitSet();
        for (int index : indexes) {
            flags.set(index);
        }
        return flags;
    }

    private static byte[] samples(int... unsigned) {
        byte[] bytes = new byte[unsigned.length];
        for (int i = 0; i < unsigned.length; i++) {
            bytes[i] = (byte) unsigned[i];
        }
        return bytes;
    }
}
