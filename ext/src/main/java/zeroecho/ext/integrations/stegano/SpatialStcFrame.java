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

/** Framing for the ZeroEcho spatial STC sample-preserving channel. */
final class SpatialStcFrame {
    /* package */ static final int HEADER_BYTES = 16;
    /* package */ static final int MAX_PAYLOAD_BYTES = 16 * 1024;
    private static final int MAGIC = 0x5A535443;
    private static final int VERSION = 0x01000000;

    private SpatialStcFrame() {}

    /* package */ static int capacity(int pixels) {
        return Math.min(MAX_PAYLOAD_BYTES, pixels / SpatialStcEngine.COLUMNS / Byte.SIZE - HEADER_BYTES);
    }

    /* package */ static byte[] encode(byte[] payload) {
        return ByteBuffer.allocate(HEADER_BYTES + payload.length)
                .putInt(MAGIC).putInt(VERSION).putInt(payload.length)
                .putInt(checksum(payload, 0, payload.length)).put(payload).array();
    }

    /* package */ static byte[] extract(byte[] green, int... order) throws IOException {
        ByteBuffer fields = ByteBuffer.wrap(SpatialStcEngine.read(green, order, HEADER_BYTES));
        if (fields.getInt() != MAGIC || fields.getInt() != VERSION) {
            throw new IOException("Missing supported spatial STC frame");
        }
        int size = fields.getInt();
        int expected = fields.getInt();
        if (size < 0 || size > capacity(green.length)) {
            throw new IOException("Invalid spatial STC payload length");
        }
        byte[] frame = SpatialStcEngine.read(green, order, HEADER_BYTES + size);
        if (checksum(frame, HEADER_BYTES, size) != expected) {
            throw new IOException("Spatial STC payload checksum mismatch");
        }
        return Arrays.copyOfRange(frame, HEADER_BYTES, frame.length);
    }

    private static int checksum(byte[] bytes, int start, int count) {
        CRC32 crc = new CRC32();
        crc.update(bytes, start, count);
        return (int) crc.getValue();
    }
}
