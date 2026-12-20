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
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.BitSet;
import java.util.List;
import java.util.zip.CRC32;

/** Executes alternating dPVO cycles and manages the separate ZeroEcho PNG transport. */
final class IdpvoCodec { // NOPMD - The reversible cycle format requires ordered inverse-state checks and exact replay.
    private static final int MAGIC = 0x5A494450;
    private static final int VERSION = 0x01000000;
    private static final int CHUNK_TYPE = 0x69645056;
    private static final int AFTER_IHDR = 33;
    private static final int CHUNK_OVERHEAD = 12;
    private static final int HEADER_BYTES = 16;
    private static final int CYCLE_HEADER_BYTES = 16;
    private static final int MAX_CYCLES = 3;
    private static final int MAX_MAP_BYTES = 262_144;
    private static final int MAX_STATE_BYTES = HEADER_BYTES + MAX_CYCLES * (CYCLE_HEADER_BYTES + MAX_MAP_BYTES);

    /* package */ record Marked(byte[] png, int cycles, int sideBytes, int forwardSlots, int backwardSlots) {}
    /* package */ record Recovered(byte[] image, byte[] payload) {}
    private record Recovery(Sel32Png.Image image, byte[] payload) {}
    private record Cycle(int bits, int ambiguousFlags, int boundaryFlags, byte[] map) {}
    private record State(int payloadBytes, List<Cycle> cycles) {}

    private IdpvoCodec() {}

    /* package */ static Marked embed(byte[] png, byte[] payload) throws IOException {
        Sel32Png.Image image = readImage(png);
        int width = image.width();
        int height = image.height();
        if ((long) payload.length * Byte.SIZE > capacityLimit(width, height)) {
            throw insufficient();
        }
        byte[] current = image.pixels();
        int total = payload.length * Byte.SIZE;
        int offset = 0;
        int forward = 0;
        int backward = 0;
        List<Cycle> cycles = new ArrayList<>(MAX_CYCLES);
        for (int pass = 0; pass < MAX_CYCLES; pass++) {
            boolean vertical = pass % 2 != 0;
            int orientedWidth = vertical ? height : width;
            int orientedHeight = vertical ? width : height;
            byte[] oriented = vertical ? transpose(current, width, height) : current;
            int remaining = total - offset;
            byte[] bits = new byte[Math.ceilDiv(remaining, Byte.SIZE)]; // NOPMD - Each independently encoded cycle owns its own buffer and state.
            copyBits(payload, offset, bits, 0, remaining);
            DpvoEngine.Encoded result = DpvoEngine.encodePrefix(oriented, orientedWidth, orientedHeight, bits, remaining);
            int consumed = Math.min(remaining, result.forwardSlots() + result.backwardSlots());
            cycles.add(cycleState(oriented, result, orientedWidth, orientedHeight, consumed));
            offset += consumed;
            forward += result.forwardSlots();
            backward += result.backwardSlots();
            current = vertical ? transpose(result.marked(), orientedWidth, orientedHeight) : result.marked();
            if (offset == total) {
                byte[] markedImage = Sel32Png.write(new Sel32Png.Image(width, height, current)); // NOPMD - Each independently encoded cycle owns its own buffer and state.
                byte[] side = encodeState(new State(payload.length, cycles)); // NOPMD - Each independently encoded cycle owns its own buffer and state.
                return new Marked(insertChunk(markedImage, side), cycles.size(), side.length + CHUNK_OVERHEAD,
                        forward, backward);
            }
        }
        throw insufficient();
    }

    /* package */ static byte[] extract(byte[] png) throws IOException {
        return decode(png).payload();
    }

    /* package */ static Recovered recover(byte[] png) throws IOException {
        Recovery recovered = decode(png);
        return new Recovered(Sel32Png.write(recovered.image()), recovered.payload());
    }

    private static Sel32Png.Image readImage(byte[] png) throws IOException {
        Sel32Png.Image image = Sel32Png.read(png);
        if (image.width() < 3 || image.height() < 3) {
            throw new UnsupportedCarrierProfileException(
                    "I-DPVO requires both dimensions to be at least three samples",
                    "The PNG is " + image.width() + " × " + image.height()
                            + " pixels. I-DPVO requires at least 3 pixels on each axis.");
        }
        return image;
    }

    private static int capacityLimit(int width, int height) {
        return 3 * (2 * (width / 3) * height + height / 3 * width);
    }

    private static Cycle cycleState(byte[] original, DpvoEngine.Encoded encoded, int width, int height, int consumed)
            throws IOException {
        PvoMaps.Membership membership = PvoMaps.membership(encoded.marked(), width, height);
        BitSet boundaryCandidates = PvoMaps.boundaryCandidates(original, width, height);
        int ambiguous = membership.ambiguous().cardinality();
        int boundaries = boundaryCandidates.cardinality();
        BitSet flags = new BitSet();
        PvoMaps.packFlags(membership.ambiguous(), encoded.members(), flags, 0);
        PvoMaps.packFlags(boundaryCandidates, encoded.boundaries(), flags, ambiguous);
        byte[] packed = Arrays.copyOf(flags.toByteArray(), Math.ceilDiv(ambiguous + boundaries, Byte.SIZE));
        return new Cycle(consumed, ambiguous, boundaries, PvoMaps.compress(packed));
    }

    private static Recovery decode(byte[] png) throws IOException { // NOPMD - The reversible cycle format requires ordered inverse-state checks and exact replay.
        Sel32Png.Image image = readImage(png);
        int width = image.width();
        int height = image.height();
        State state = readState(png, width, height);
        byte[] payload = new byte[state.payloadBytes()];
        int offset = payload.length * Byte.SIZE;
        byte[] current = image.pixels();
        for (int pass = state.cycles().size() - 1; pass >= 0; pass--) {
            boolean vertical = pass % 2 != 0;
            int orientedWidth = vertical ? height : width;
            int orientedHeight = vertical ? width : height;
            byte[] oriented = vertical ? transpose(current, width, height) : current;
            Cycle cycle = state.cycles().get(pass);
            int flags = cycle.ambiguousFlags() + cycle.boundaryFlags();
            BitSet packed = BitSet.valueOf(PvoMaps.inflate(cycle.map(), Math.ceilDiv(flags, Byte.SIZE)));
            if (packed.length() > flags) {
                throw new IOException("Nonzero I-DPVO auxiliary padding");
            }
            PvoMaps.Membership membership = PvoMaps.membership(oriented, orientedWidth, orientedHeight);
            if (membership.ambiguous().cardinality() != cycle.ambiguousFlags()) {
                throw new IOException("I-DPVO membership count does not match the cycle raster");
            }
            BitSet members = membership.certain();
            PvoMaps.unpackFlags(membership.ambiguous(), packed, members, 0);
            DpvoEngine.Decoded result = DpvoEngine.decode(oriented, orientedWidth, orientedHeight, members, cycle.bits());
            if (pass + 1 < state.cycles().size() && cycle.bits() != result.forwardSlots() + result.backwardSlots()) {
                throw new IOException("I-DPVO nonfinal cycle did not exhaust its slots");
            }
            byte[] restored = result.normalized();
            BitSet boundaryCandidates = PvoMaps.boundaryCandidates(restored, orientedWidth, orientedHeight);
            if (boundaryCandidates.cardinality() != cycle.boundaryFlags()) {
                throw new IOException("I-DPVO boundary count does not match the cycle raster");
            }
            BitSet boundaries = new BitSet(); // NOPMD - Each independently encoded cycle owns its own buffer and state.
            PvoMaps.unpackFlags(boundaryCandidates, packed, boundaries, cycle.ambiguousFlags());
            DpvoEngine.restoreBoundaries(restored, boundaries);
            DpvoEngine.Encoded replay = DpvoEngine.encode(restored, orientedWidth, orientedHeight,
                    result.stream(), cycle.bits());
            if (replay == null || !replay.members().equals(members) || !replay.boundaries().equals(boundaries)
                    || !Arrays.equals(oriented, replay.marked())) {
                throw new IOException("Inconsistent I-DPVO cycle or inverse state");
            }
            offset -= cycle.bits();
            copyBits(result.stream(), 0, payload, offset, cycle.bits());
            current = vertical ? transpose(restored, orientedWidth, orientedHeight) : restored;
        }
        return new Recovery(new Sel32Png.Image(width, height, current), payload);
    }

    private static byte[] encodeState(State state) {
        int length = HEADER_BYTES;
        for (Cycle cycle : state.cycles()) {
            length += CYCLE_HEADER_BYTES + cycle.map().length;
        }
        ByteBuffer bytes = ByteBuffer.allocate(length).putInt(MAGIC).putInt(VERSION)
                .putInt(state.payloadBytes()).putInt(state.cycles().size());
        for (Cycle cycle : state.cycles()) {
            bytes.putInt(cycle.bits()).putInt(cycle.ambiguousFlags()).putInt(cycle.boundaryFlags())
                    .putInt(cycle.map().length).put(cycle.map());
        }
        return bytes.array();
    }

    private static State readState(byte[] png, int width, int height) throws IOException { // NOPMD - The reversible cycle format requires ordered inverse-state checks and exact replay.
        ByteBuffer bytes = findChunk(png);
        if (bytes.remaining() < HEADER_BYTES || bytes.getInt() != MAGIC || bytes.getInt() != VERSION) {
            throw new IOException("Missing or unsupported I-DPVO version");
        }
        long payloadBytes = Integer.toUnsignedLong(bytes.getInt());
        int count = bytes.getInt();
        if (count < 1 || count > MAX_CYCLES || payloadBytes * Byte.SIZE > capacityLimit(width, height)
                || (payloadBytes == 0 && count != 1)) {
            throw new IOException("Invalid I-DPVO cycle count or payload length");
        }
        List<Cycle> cycles = new ArrayList<>(count);
        long totalBits = 0;
        for (int pass = 0; pass < count; pass++) {
            if (bytes.remaining() < CYCLE_HEADER_BYTES) {
                throw new IOException("Truncated I-DPVO cycle header");
            }
            int triples = pass % 2 == 0 ? width / 3 * height : height / 3 * width;
            long bits = Integer.toUnsignedLong(bytes.getInt());
            long ambiguous = Integer.toUnsignedLong(bytes.getInt());
            long boundaries = Integer.toUnsignedLong(bytes.getInt());
            long mapLength = Integer.toUnsignedLong(bytes.getInt());
            if (bits > 3 * triples || ambiguous > 2 * triples || boundaries > 3 * triples
                    || mapLength < 1 || mapLength > Math.min(bytes.remaining(), MAX_MAP_BYTES)) {
                throw new IOException("Invalid I-DPVO cycle lengths");
            }
            totalBits += bits;
            byte[] compressed = new byte[(int) mapLength]; // NOPMD - Each independently encoded cycle owns its own buffer and state.
            bytes.get(compressed);
            cycles.add(new Cycle((int) bits, (int) ambiguous, (int) boundaries, compressed));
        }
        if (totalBits != payloadBytes * Byte.SIZE || bytes.hasRemaining()
                || (payloadBytes != 0 && cycles.getLast().bits() == 0)) {
            throw new IOException("Inconsistent I-DPVO payload or ancillary length");
        }
        return new State((int) payloadBytes, cycles);
    }

    private static byte[] insertChunk(byte[] png, byte[] side) throws IOException {
        int length = png.length + side.length + CHUNK_OVERHEAD;
        if (side.length > MAX_STATE_BYTES || length > Sel32Png.MAX_ENCODED_BYTES) {
            throw new IOException("I-DPVO carrier exceeds the PNG or auxiliary bounds");
        }
        ByteBuffer result = ByteBuffer.allocate(length).put(png, 0, AFTER_IHDR)
                .putInt(side.length).putInt(CHUNK_TYPE).put(side);
        CRC32 crc = new CRC32();
        crc.update(result.array(), AFTER_IHDR + 4, side.length + 4);
        result.putInt((int) crc.getValue()).put(png, AFTER_IHDR, png.length - AFTER_IHDR);
        return result.array();
    }

    private static ByteBuffer findChunk(byte[] png) throws IOException {
        // The hardened PNG reader already checked all chunk boundaries and CRCs.
        ByteBuffer bytes = ByteBuffer.wrap(png);
        if (bytes.getInt(AFTER_IHDR + 4) != CHUNK_TYPE) {
            throw new IOException("Missing I-DPVO inverse-state chunk after IHDR");
        }
        int firstLength = bytes.getInt(AFTER_IHDR);
        if (firstLength > MAX_STATE_BYTES) {
            throw new IOException("I-DPVO inverse state exceeds its bound");
        }
        for (int offset = AFTER_IHDR + firstLength + CHUNK_OVERHEAD; offset < png.length;
                offset += bytes.getInt(offset) + CHUNK_OVERHEAD) {
            if (bytes.getInt(offset + 4) == CHUNK_TYPE) {
                throw new IOException("Duplicate I-DPVO inverse-state chunk");
            }
        }
        return bytes.slice(AFTER_IHDR + 8, firstLength);
    }

    private static byte[] transpose(byte[] source, int width, int height) {
        byte[] destination = new byte[source.length];
        for (int row = 0; row < height; row++) {
            for (int column = 0; column < width; column++) {
                destination[column * height + row] = source[row * width + column];
            }
        }
        return destination;
    }

    private static void copyBits(byte[] source, int sourceOffset, byte[] target, int targetOffset, int bits) {
        for (int i = 0; i < bits; i++) {
            int from = sourceOffset + i;
            int to = targetOffset + i;
            int bit = (source[from / Byte.SIZE] >>> (7 - from % Byte.SIZE)) & 1;
            target[to / Byte.SIZE] |= (byte) (bit << (7 - to % Byte.SIZE));
        }
    }

    private static IOException insufficient() {
        return new IOException("Insufficient capacity for I-DPVO payload in three cycles");
    }
}
