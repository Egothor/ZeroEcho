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

/**
 * Reads and writes version 1 of the ZeroEcho SEL-32 transport.
 * Its fixed bottom-left anchor identifies the header before the reserved row count is known.
 */
final class Sel32Transport {

    /* package */ static final int HEADER_BYTES = 28;
    /* package */ static final int HEADER_BITS = HEADER_BYTES * Byte.SIZE;

    private static final int MAGIC = 0x5A533332;
    private static final int VERSION = 1;

    /** Encoder parameters and the inflated overflow bit-plane. */
    /* package */ record Frame(int reservedRows, int mode, int predictor, int threshold, int tau,
                 int payloadLength, int tiles, byte[] map) {}

    /** A validated frame and the physical length of its compressed bit-plane. */
    /* package */ record Decoded(Frame frame, int compressedMapLength) {}

    private Sel32Transport() {}

    /* package */ static int reservedIndex(int bitIndex, int width, int height) {
        return (height - 1 - bitIndex / width) * width + bitIndex % width;
    }

    /* package */ static byte[] compress(byte[] raw) throws IOException {
        return RdhIo.deflate(raw);
    }

    /* package */ static byte[] encode(byte[] marked, int width, int height, Frame frame, byte[] compressedMap) {
        byte[] carrier = marked.clone();
        byte[] side = sideStream(frame, compressedMap);
        for (int bit = 0; bit < side.length * Byte.SIZE; bit++) {
            int position = reservedIndex(bit, width, height);
            carrier[position] = (byte) ((carrier[position] & 0xFE) | getBit(side, bit));
        }
        return carrier;
    }

    /* package */ static long sideSquaredError(byte[] cover, int width, int height, Frame frame, byte[] compressedMap) {
        byte[] side = sideStream(frame, compressedMap);
        long squaredError = 0;
        for (int bit = 0; bit < side.length * Byte.SIZE; bit++) {
            // Replacing an LSB changes the sample by one if the bit differs.
            squaredError += (cover[reservedIndex(bit, width, height)] & 1) ^ getBit(side, bit);
        }
        return squaredError;
    }

    /* package */ static Decoded decode(byte[] marked, int width, int height) throws IOException { // NOPMD CyclomaticComplexity - Frame fields and reservations must be validated before inflation.
        if (!Sel32Png.dimensionsSupported(width, height)
                || marked.length != width * height || marked.length < HEADER_BITS) {
            throw new IOException("Carrier geometry cannot hold the SEL-32 header");
        }
        ByteBuffer header = ByteBuffer.wrap(readSide(marked, width, height, 0, HEADER_BYTES));
        if (header.getInt() != MAGIC || Byte.toUnsignedInt(header.get()) != VERSION) {
            throw new IOException("Missing or unsupported SEL-32 carrier frame");
        }
        int mode = Byte.toUnsignedInt(header.get());
        int predictor = Byte.toUnsignedInt(header.get());
        int threshold = Byte.toUnsignedInt(header.get());
        int tau = Short.toUnsignedInt(header.getShort());
        int rows = Short.toUnsignedInt(header.getShort());
        long payloadLength = Integer.toUnsignedLong(header.getInt());
        long compressedLength = Integer.toUnsignedLong(header.getInt());
        long tiles = Integer.toUnsignedLong(header.getInt());
        if ((mode != Sel32Engine.SELECTED && mode != Sel32Engine.FIXED)
                || predictor >= 10 || threshold > 6 || tau > 1275
                || (mode == Sel32Engine.FIXED && tau != 0) || header.getInt() != 0) {
            throw new IOException("Invalid SEL-32 configuration fields");
        }
        int activeHeight = height - rows;
        long reservedBits = (long) rows * width;
        if (rows == 0 || activeHeight < Sel32Png.MIN_DIMENSION || compressedLength == 0
                || HEADER_BITS + compressedLength * Byte.SIZE > reservedBits) {
            throw new IOException("SEL-32 side stream does not fit its reservation");
        }
        long absoluteCapacity = (long) (width - 1) * (activeHeight - 1);
        if (payloadLength * Byte.SIZE + reservedBits > absoluteCapacity) {
            throw new IOException("SEL-32 payload exceeds absolute active capacity");
        }
        int activeTiles = Math.ceilDiv(width, Sel32Engine.TILE_SIZE)
                * Math.ceilDiv(activeHeight, Sel32Engine.TILE_SIZE);
        if (tiles == 0 || tiles > activeTiles) {
            throw new IOException("Invalid SEL-32 termination tile");
        }
        byte[] compressedMap = readSide(marked, width, height, HEADER_BITS, (int) compressedLength);
        byte[] map = RdhIo.inflateExact(compressedMap, (int) tiles * Sel32Engine.MAP_BYTES_PER_TILE);
        Frame frame = new Frame(rows, mode, predictor, threshold, tau, (int) payloadLength, (int) tiles, map);
        return new Decoded(frame, (int) compressedLength);
    }

    /* package */ static void validateUntouched(byte[] marked, byte[] restored, int width, int height,
                                  int rows, int compressedMapLength) throws IOException {
        int firstUnused = HEADER_BITS + compressedMapLength * Byte.SIZE;
        for (int bit = firstUnused; bit < rows * width; bit++) {
            int position = reservedIndex(bit, width, height);
            if (marked[position] != restored[position]) {
                throw new IOException("Nonmatching unused SEL-32 reserved LSB");
            }
        }
    }

    private static byte[] sideStream(Frame frame, byte[] compressedMap) {
        return ByteBuffer.allocate(HEADER_BYTES + compressedMap.length)
                .putInt(MAGIC)
                .put((byte) VERSION)
                .put((byte) frame.mode())
                .put((byte) frame.predictor())
                .put((byte) frame.threshold())
                .putShort((short) frame.tau())
                .putShort((short) frame.reservedRows())
                .putInt(frame.payloadLength())
                .putInt(compressedMap.length)
                .putInt(frame.tiles())
                .putInt(0)
                .put(compressedMap)
                .array();
    }

    private static byte[] readSide(byte[] marked, int width, int height, int offset, int byteCount) {
        byte[] side = new byte[byteCount];
        for (int bit = 0; bit < byteCount * Byte.SIZE; bit++) {
            int position = reservedIndex(offset + bit, width, height);
            side[bit / Byte.SIZE] |= (byte) ((marked[position] & 1) << (Byte.SIZE - 1 - bit % Byte.SIZE));
        }
        return side;
    }

    private static int getBit(byte[] bytes, int bit) {
        return (bytes[bit / Byte.SIZE] >>> (Byte.SIZE - 1 - bit % Byte.SIZE)) & 1;
    }
}
