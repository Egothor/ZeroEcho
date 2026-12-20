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
import java.util.Arrays;
import java.util.zip.CRC32;

/**
 * Encodes and validates the W3 v1 frame. A frame contains the payload, a
 * big-endian CRC32 and twelve systematic Reed–Solomon parity bytes.
 * The checksum covers the versioned domain, the payload length and the payload.
 */
final class DwtDctSvdFrame {
    private static final int CHECK_BYTES = Integer.BYTES;
    private static final byte[] DOMAIN = {'Z', 'E', 'W', '3', 1};
    private static final int[] TIERS = {16, 32};

    private DwtDctSvdFrame() {}

    /**
     * Encodes one complete W3 frame for repetition over the available tiles.
     *
     * @param payload 16 or 32 opaque bytes
     * @return complete frame as bits in most-significant-bit-first order within each byte
     * @throws IOException if the payload length is outside the two W3 tiers
     */
    /* package */ static boolean[] encode(byte[] payload) throws IOException {
        if (payload.length != TIERS[0] && payload.length != TIERS[1]) {
            throw new IOException("W3 payload must contain 16 or 32 bytes");
        }
        byte[] data = ByteBuffer.allocate(payload.length + CHECK_BYTES)
                .put(payload).putInt(check(payload)).array();
        byte[] symbols = W3Parity.encode(data);
        boolean[] bits = new boolean[symbols.length * Byte.SIZE];
        for (int i = 0; i < bits.length; i++) {
            bits[i] = (symbols[i / Byte.SIZE] & (0x80 >>> (i % Byte.SIZE))) != 0;
        }
        return bits;
    }

    /**
     * Tries both frame lengths and accepts a unique payload after correction and CRC validation.
     *
     * @param decisions raw tile decisions in raster order, at least 384 observations
     * @return recovered opaque payload bytes
     * @throws IOException if no frame passes validation or both frame lengths yield valid candidates
     * @throws IllegalArgumentException if the observations cannot cover both frame lengths
     */
    /* package */ static byte[] extract(boolean... decisions) throws IOException {
        byte[] verified = null;
        for (int tier : TIERS) {
            byte[] candidate = checked(W3Luminance.pool(decisions, bitCount(tier)), tier);
            if (candidate == null) {
                continue;
            }
            if (verified != null) {
                throw new IOException("Ambiguous W3 payload");
            }
            verified = candidate;
        }
        if (verified == null) {
            throw new IOException("No valid W3 payload");
        }
        return verified;
    }

    /**
     * Computes the full codeword length for a supported payload tier.
     *
     * @param payloadBytes 16 or 32 bytes, excluding CRC and parity
     * @return number of transmitted bits before repetition
     */
    /* package */ static int bitCount(int payloadBytes) {
        return (payloadBytes + CHECK_BYTES + W3Parity.TRAILER_BYTES) * Byte.SIZE;
    }

    private static byte[] checked(boolean[] bits, int payloadBytes) {
        byte[] symbols = new byte[bits.length / Byte.SIZE];
        for (int i = 0; i < bits.length; i++) {
            if (bits[i]) {
                symbols[i / Byte.SIZE] |= (byte) (0x80 >>> (i % Byte.SIZE));
            }
        }
        if (!W3Parity.repair(symbols)) {
            return null; // NOPMD - A null candidate represents failed parity validation, not an empty payload.
        }
        byte[] payload = Arrays.copyOf(symbols, payloadBytes);
        return ByteBuffer.wrap(symbols).getInt(payloadBytes) == check(payload) ? payload : null;
    }

    private static int check(byte[] payload) {
        CRC32 crc = new CRC32();
        crc.update(DOMAIN);
        crc.update(payload.length);
        crc.update(payload);
        return (int) crc.getValue();
    }
}
