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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.util.zip.DataFormatException;
import java.util.zip.DeflaterOutputStream;
import java.util.zip.Inflater;

/** Provides bounded stream reads and exact auxiliary zlib processing for RDH carriers. */
final class RdhIo {
    private static final int BUFFER_BYTES = 8192;

    private RdhIo() {}

    /**
     * Reads through EOF or rejects a stream that exceeds the limit or fails to make progress.
     * Leaves the stream open and consumes at most one byte beyond the limit.
     *
     * @param input the caller-owned input stream
     * @param maximum the nonnegative accepted byte count
     * @param excessMessage the error message when the limit is exceeded
     * @return all accepted input bytes
     * @throws IOException if reading fails, stalls, or exceeds the limit
     */
    /* package */ static byte[] readBounded(InputStream input, int maximum, String excessMessage) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream(Math.min(BUFFER_BYTES, maximum));
        readBounded(input, maximum, excessMessage, bytes);
        return bytes.toByteArray();
    }

    /**
     * Reads a bounded stream into a caller-owned empty byte buffer.
     * Leaves the stream open and consumes at most one byte beyond the limit.
     *
     * @param input the caller-owned input stream
     * @param maximum the nonnegative accepted byte count
     * @param excessMessage the error message when the limit is exceeded
     * @param output the destination stream, which remains open
     * @throws IOException if reading fails, stalls, or exceeds the limit
     */
    /* package */ static void readBounded(InputStream input, int maximum, String excessMessage, OutputStream output)
            throws IOException {
        byte[] buffer = new byte[Math.min(BUFFER_BYTES, maximum)];
        int total = 0;
        while (total < maximum) {
            int length = Math.min(buffer.length, maximum - total);
            int count = input.read(buffer, 0, length);
            if (count < 0) {
                return;
            }
            if (count == 0) {
                throw new IOException("RDH input stream did not make progress");
            }
            output.write(buffer, 0, count);
            total += count;
        }
        if (input.read() != -1) {
            throw new IOException(excessMessage);
        }
    }

    /**
     * Writes one dictionary-free RFC 1950 stream with the JDK defaults.
     *
     * @param raw auxiliary bytes to compress
     * @return the complete zlib stream
     * @throws IOException if compression fails
     */
    /* package */ static byte[] deflate(byte[] raw) throws IOException {
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (DeflaterOutputStream compressed = new DeflaterOutputStream(bytes)) {
            compressed.write(raw);
        }
        return bytes.toByteArray();
    }

    /**
     * Reads one complete auxiliary stream at an already validated output size.
     * The checksum and end of input are required even for empty output.
     *
     * @param compressed the complete candidate zlib stream
     * @param length the nonnegative expected number of bytes
     * @return exactly the declared auxiliary bytes
     * @throws IOException if the stream is malformed or its length does not match
     */
    /* package */ static byte[] inflateExact(byte[] compressed, int length) throws IOException {
        byte[] raw = new byte[length];
        try (Inflater inflater = new Inflater()) {
            inflater.setInput(compressed);
            int written = 0;
            while (written < raw.length && !inflater.finished()) {
                int count = inflater.inflate(raw, written, raw.length - written);
                if (count == 0) {
                    break;
                }
                written += count;
            }
            // An exact-size output may leave the zlib checksum unread.
            if (written != raw.length || (!inflater.finished() && inflater.inflate(new byte[1]) != 0)
                    || !inflater.finished() || inflater.getRemaining() != 0) {
                throw new IOException("Invalid RDH auxiliary zlib length or trailing input");
            }
            return raw;
        } catch (DataFormatException exception) {
            throw new IOException("Invalid RDH auxiliary zlib stream", exception);
        }
    }
}
