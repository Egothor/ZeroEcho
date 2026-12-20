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

/**
 * Applies the two dPVO phases from Wahed and Nyeem (2022), DOI
 * 10.1371/journal.pone.0271507, separately from the carrier framing.
 * Complete triples are swept in row order. Incomplete triples and inactive
 * rows remain unchanged. Arrays returned by the transforms belong to the caller.
 */
final class DpvoEngine { // NOPMD - The ordered reversible dPVO phases and boundary checks share the same raster geometry.
    private static final int SET_BIT = 1;
    private static final int MAX_EMBEDDED_GAP = 2;
    private static final int MEMBERSHIP_GAP = 1;
    private static final int TRIPLE_SIZE = 3;
    private static final int MINIMUM_GROUP = 0;
    private static final int MAXIMUM_GROUP = 1;

    /** The marked raster, logical maps and capacities of the two embedding phases. */
    /* package */ record Encoded(byte[] marked, BitSet members, BitSet boundaries, int forwardSlots, int backwardSlots) {}

    /** The recovered raster before boundary restoration, the packed bits and both phase capacities. */
    /* package */ record Decoded(byte[] normalized, byte[] stream, int forwardSlots, int backwardSlots) {}

    private DpvoEngine() {}

    /**
     * Computes a safe upper bound on the total slots for every active row count.
     * A nonzero normalized median gap can yield at most one group member.
     */
    /* package */ static int[] capacityUpperBounds(byte[] cover, int width, int height) {
        Layout layout = new Layout(width, height);
        if (!layout.fits(cover)) {
            throw new IllegalArgumentException("Invalid dPVO raster geometry");
        }
        int[] bounds = new int[height + 1];
        int forward = 0;
        int minimumMembers = 0;
        int maximumMembers = 0;
        int triplesPerRow = layout.triplesPerRow();
        for (int row = 0; row < height; row++) {
            int start = row * width;
            int end = start + triplesPerRow * TRIPLE_SIZE;
            for (int offset = start; offset < end; offset += TRIPLE_SIZE) {
                int first = boundarySafe(sample(cover, offset));
                int second = boundarySafe(sample(cover, offset + 1));
                int third = boundarySafe(sample(cover, offset + 2));
                int minimum = Math.min(first, Math.min(second, third));
                int maximum = Math.max(first, Math.max(second, third));
                int middle = first + second + third - minimum - maximum;
                int lowerGap = middle - minimum;
                int upperGap = maximum - middle;
                if (lowerGap != 0) {
                    minimumMembers++;
                }
                if (upperGap != 0) {
                    maximumMembers++;
                }
                forward += (lowerGap == 1 ? 1 : 0) + (upperGap == 1 ? 1 : 0);
            }
            bounds[row + 1] = forward + minimumMembers / 2 + maximumMembers / 2;
        }
        return bounds;
    }

    /**
     * Applies the forward and backward sweeps, supplying zero to slots after the logical stream.
     * Returns null if both phases together cannot fit the logical bits.
     */
    /* package */ static Encoded encode(byte[] cover, int width, int activeRows, byte[] stream, int logicalBits) {
        Encoded encoded = encodePrefix(cover, width, activeRows, stream, logicalBits);
        return encoded.forwardSlots() + encoded.backwardSlots() < logicalBits ? null : encoded;
    }

    /**
     * Completes one cycle even when only a prefix of the supplied bits fits.
     * I-DPVO continues from this raster with the next orientation.
     */
    /* package */ static Encoded encodePrefix(byte[] cover, int width, int activeRows, byte[] stream, int logicalBits) {
        Layout layout = new Layout(width, activeRows);
        if (!layout.fits(cover) || logicalBits < 0 || stream == null
                || stream.length < Math.ceilDiv(logicalBits, Byte.SIZE)) {
            throw new IllegalArgumentException("Invalid dPVO raster geometry or logical stream");
        }
        int triples = layout.triples();
        byte[] marked = cover.clone();
        BitSet boundaries = new BitSet();
        BitSet members = new BitSet(2 * triples);
        SlotReader bits = new SlotReader(stream, logicalBits);
        int ordinal = 0;
        for (int row = 0; row < activeRows; row++) {
            int start = row * width;
            int end = start + layout.triplesPerRow() * TRIPLE_SIZE;
            for (int offset = start; offset < end; offset += TRIPLE_SIZE) {
                normalizeTriple(marked, offset, boundaries);
                int ranks = ranks(marked, offset);
                int minimum = offset + minimumRank(ranks);
                int maximum = offset + maximumRank(ranks);
                int middle = middleIndex(offset, ranks);
                embedSample(marked, minimum, middle, -1, bits);
                embedSample(marked, maximum, middle, 1, bits);
                int median = sample(marked, middle);
                if (median - sample(marked, minimum) > MEMBERSHIP_GAP) {
                    members.set(2 * ordinal + MINIMUM_GROUP);
                }
                if (sample(marked, maximum) - median > MEMBERSHIP_GAP) {
                    members.set(2 * ordinal + MAXIMUM_GROUP);
                }
                ordinal++;
            }
        }

        int forward = bits.used;
        applyPairs(marked, layout, members, MINIMUM_GROUP,
                (chosen, predictor) -> embedSample(marked, chosen, predictor, 1, bits));
        applyPairs(marked, layout, members, MAXIMUM_GROUP,
                (chosen, predictor) -> embedSample(marked, chosen, predictor, -1, bits));
        return new Encoded(marked, members, boundaries, forward, bits.used - forward);
    }

    /**
     * Inverts both sweeps and requires all slots beyond the logical stream to contain zero.
     * The caller supplies the complete membership map, after decoding the format's gap flags.
     */
    /* package */ static Decoded decode(byte[] marked, int width, int activeRows, BitSet members, int logicalBits)
            throws IOException {
        Layout layout = new Layout(width, activeRows);
        if (!layout.fits(marked) || members == null || members.length() > 2 * layout.triples()
                || logicalBits < 0 || logicalBits > TRIPLE_SIZE * layout.triples()) {
            throw new IOException("Invalid dPVO raster geometry or membership map");
        }
        checkFinalMembership(marked, layout, members);

        byte[] recovered = marked.clone();
        SlotWriter backward = new SlotWriter(layout.triples());
        applyPairs(recovered, layout, members, MINIMUM_GROUP,
                (chosen, predictor) -> restoreSample(recovered, chosen, predictor, 1, backward));
        applyPairs(recovered, layout, members, MAXIMUM_GROUP,
                (chosen, predictor) -> restoreSample(recovered, chosen, predictor, -1, backward));

        SlotWriter forward = new SlotWriter(2 * layout.triples());
        int ordinal = 0;
        for (int row = 0; row < activeRows; row++) {
            int start = row * width;
            int end = start + layout.triplesPerRow() * TRIPLE_SIZE;
            for (int offset = start; offset < end; offset += TRIPLE_SIZE) {
                int ranks = ranks(recovered, offset);
                int minimum = offset + minimumRank(ranks);
                int maximum = offset + maximumRank(ranks);
                int middle = middleIndex(offset, ranks);
                int median = sample(recovered, middle);
                if ((median - sample(recovered, minimum) > 1) != members.get(2 * ordinal + MINIMUM_GROUP)
                        || (sample(recovered, maximum) - median > 1) != members.get(2 * ordinal + MAXIMUM_GROUP)) {
                    throw new IOException("Inconsistent dPVO backward membership");
                }
                restoreSample(recovered, minimum, middle, -1, forward);
                restoreSample(recovered, maximum, middle, 1, forward);
                if (sample(recovered, minimum) == 0 || sample(recovered, maximum) == 255) {
                    throw new IOException("Invalid dPVO normalized sample");
                }
                ordinal++;
            }
        }

        if (forward.used + backward.used < logicalBits) {
            throw new IOException("Incomplete dPVO logical stream");
        }
        byte[] stream = new byte[Math.ceilDiv(logicalBits, Byte.SIZE)];
        forward.copyLogicalBits(stream, 0, logicalBits);
        backward.copyLogicalBits(stream, forward.used, logicalBits);
        return new Decoded(recovered, stream, forward.used, backward.used);
    }

    /** Restores the original boundary samples flagged by their whole-raster indices. */
    /* package */ static void restoreBoundaries(byte[] normalized, BitSet full) throws IOException {
        if (normalized == null || full == null || full.length() > normalized.length) {
            throw new IOException("Invalid dPVO boundary map");
        }
        for (int index = full.nextSetBit(0); index >= 0; index = full.nextSetBit(index + 1)) {
            int value = sample(normalized, index);
            if (value != 1 && value != 254) {
                throw new IOException("dPVO boundary flag does not refer to a normalized boundary");
            }
        }
        for (int index = full.nextSetBit(0); index >= 0; index = full.nextSetBit(index + 1)) {
            normalized[index] = (byte) (normalized[index] == 1 ? 0 : 255);
        }
    }

    private static void normalizeTriple(byte[] samples, int offset, BitSet boundaries) {
        for (int coordinate = offset; coordinate < offset + TRIPLE_SIZE; coordinate++) {
            int value = sample(samples, coordinate);
            int normalized = boundarySafe(value);
            if (value != normalized) {
                boundaries.set(coordinate);
                samples[coordinate] = (byte) normalized;
            }
        }
    }

    private static int boundarySafe(int value) {
        if (value == 0) {
            return 1;
        }
        return value == 255 ? 254 : value;
    }

    private static void checkFinalMembership(byte[] marked, Layout layout, BitSet members) throws IOException {
        int ordinal = 0;
        for (int row = 0; row < layout.activeRows(); row++) {
            int start = row * layout.width();
            int end = start + layout.triplesPerRow() * TRIPLE_SIZE;
            for (int offset = start; offset < end; offset += TRIPLE_SIZE) {
                int ranks = ranks(marked, offset);
                int median = sample(marked, middleIndex(offset, ranks));
                int lowerGap = median - sample(marked, offset + minimumRank(ranks));
                int upperGap = sample(marked, offset + maximumRank(ranks)) - median;
                if (!validFinalGap(lowerGap, members.get(2 * ordinal + MINIMUM_GROUP))
                        || !validFinalGap(upperGap, members.get(2 * ordinal + MAXIMUM_GROUP))) {
                    throw new IOException("dPVO membership disagrees with a marked median gap");
                }
                ordinal++;
            }
        }
    }

    private static boolean validFinalGap(int gap, boolean member) {
        return member ? gap >= 1 : gap <= 1;
    }

    private static void applyPairs(byte[] samples, Layout layout, BitSet members, int group, PairTransform transform) {
        int previous = -1;
        for (int flag = members.nextSetBit(0); flag >= 0; flag = members.nextSetBit(flag + 1)) {
            if ((flag & 1) != group) {
                continue;
            }
            int offset = layout.offset(flag / 2);
            int ranks = ranks(samples, offset);
            int coordinate = offset + (group == MINIMUM_GROUP ? minimumRank(ranks) : maximumRank(ranks));
            if (previous < 0) {
                previous = coordinate;
            } else {
                boolean inOrder = sample(samples, previous) <= sample(samples, coordinate);
                int lower = inOrder ? previous : coordinate;
                int higher = inOrder ? coordinate : previous;
                if (group == MINIMUM_GROUP) {
                    transform.apply(higher, lower);
                } else {
                    transform.apply(lower, higher);
                }
                previous = -1;
            }
        }
    }

    private static void embedSample(byte[] samples, int chosen, int predictor, int direction, SlotReader bits) {
        int value = sample(samples, chosen);
        int gap = Math.abs(value - sample(samples, predictor));
        if (gap != 0) {
            int change = gap == 1 ? bits.take() : 1;
            samples[chosen] = (byte) (value + direction * change);
        }
    }

    private static void restoreSample(byte[] samples, int chosen, int predictor, int direction, SlotWriter bits) {
        int value = sample(samples, chosen);
        int gap = Math.abs(value - sample(samples, predictor));
        if (gap != 0) {
            int change = gap > 2 ? 1 : gap - 1;
            if (gap <= MAX_EMBEDDED_GAP) {
                bits.append(change);
            }
            samples[chosen] = (byte) (value - direction * change);
        }
    }

    private static int sample(byte[] samples, int offset) {
        return Byte.toUnsignedInt(samples[offset]);
    }

    private static int ranks(byte[] samples, int offset) {
        int minimum = 0;
        int maximum = 0;
        for (int rank = 1; rank < TRIPLE_SIZE; rank++) {
            int value = sample(samples, offset + rank);
            if (value < sample(samples, offset + minimum)) {
                minimum = rank;
            }
            if (value >= sample(samples, offset + maximum)) {
                maximum = rank;
            }
        }
        // Two bits per extremum preserve stable tie order without sorting or allocating a triple.
        return minimum | (maximum << 2);
    }

    private static int minimumRank(int ranks) {
        return ranks & 3;
    }

    private static int maximumRank(int ranks) {
        return ranks >>> 2;
    }

    private static int middleIndex(int offset, int ranks) {
        return offset + 3 - minimumRank(ranks) - maximumRank(ranks);
    }

    private static int bit(byte[] bytes, int index) {
        return (bytes[index / Byte.SIZE] >>> (7 - index % Byte.SIZE)) & 1;
    }

    private static void setBit(byte[] bytes, int index) {
        bytes[index / Byte.SIZE] |= (byte) (0x80 >>> (index % Byte.SIZE));
    }

    private record Layout(int width, int activeRows) {
        /* package */ boolean fits(byte[] raster) {
            return raster != null && width >= TRIPLE_SIZE && activeRows >= 1
                    && raster.length % width == 0 && activeRows <= raster.length / width;
        }

        /* package */ int triplesPerRow() {
            return width / TRIPLE_SIZE;
        }

        /* package */ int triples() {
            return activeRows * triplesPerRow();
        }

        /* package */ int offset(int ordinal) {
            int perRow = triplesPerRow();
            return ordinal / perRow * width + ordinal % perRow * TRIPLE_SIZE;
        }
    }

    /** Applies one reversible sample operation to a selected pair. */
    @FunctionalInterface
    private interface PairTransform {
        /**
         * Applies the selected transformation to a sample using its predictor.
         * @param chosen sample to change
         * @param predictor sample predicting its value
         */
        void apply(int chosen, int predictor);
    }

    /** Consumes logical bits and provides zero padding after their end. */
    private static final class SlotReader {
        private final byte[] stream;
        private final int logicalBits;
        private int used;

        /* package */ SlotReader(byte[] stream, int logicalBits) {
            this.stream = stream;
            this.logicalBits = logicalBits;
        }

        /* package */ int take() {
            int index = used++;
            return index < logicalBits ? bit(stream, index) : 0;
        }
    }

    /** Accumulates recovered slot values for validation and stream reconstruction. */
    private static final class SlotWriter {
        private final byte[] data;
        private int used;

        /* package */ SlotWriter(int capacity) {
            data = new byte[Math.ceilDiv(capacity, Byte.SIZE)];
        }

        /* package */ void append(int value) {
            if (value == SET_BIT) {
                setBit(data, used);
            }
            used++;
        }

        /* package */ void copyLogicalBits(byte[] result, int firstSlot, int logicalBits) throws IOException {
            for (int slot = 0; slot < used; slot++) {
                if (bit(data, slot) != 0) {
                    int index = firstSlot + slot;
                    if (index >= logicalBits) {
                        throw new IOException("Nonzero dPVO slot after the logical stream");
                    }
                    setBit(result, index);
                }
            }
        }
    }
}
