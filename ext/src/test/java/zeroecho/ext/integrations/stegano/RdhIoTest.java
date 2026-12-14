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
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import org.junit.jupiter.api.Test;

class RdhIoTest {
    @Test
    void acceptsEmptyAndExactInputsAndStopsAtTheFirstExcessByte() throws IOException {
        byte[] bytes = {0, 1, (byte) 255};
        assertArrayEquals(new byte[0], RdhIo.readBounded(new ByteArrayInputStream(new byte[0]), 0, "Too long"));
        assertArrayEquals(bytes, RdhIo.readBounded(new ByteArrayInputStream(bytes), bytes.length, "Too long"));

        ByteArrayInputStream excess = new ByteArrayInputStream(bytes);
        IOException failure = assertThrows(IOException.class, () -> RdhIo.readBounded(excess, 1, "Too long"));
        assertEquals("Too long", failure.getMessage());
        assertEquals(255, excess.read());
    }

    @Test
    void rejectsNonprogressWithoutRetryingOrClosingThroughEitherFacade() {
        for (SteganographyMethod method : new SteganographyMethod[] {
                new Sel32SteganographyMethod(), new IdpvoSteganographyMethod()}) {
            StalledStream input = new StalledStream();
            assertThrows(IOException.class, () -> method.extract(input));
            assertEquals(1, input.readCount);
            assertFalse(input.closed);
        }
    }

    @Test
    void validatesExactAuxiliaryZlibFramingIncludingEmptyOutput() throws IOException {
        byte[] raw = {0, (byte) 255, 7};
        byte[] compressed = RdhIo.deflate(raw);
        assertArrayEquals(raw, RdhIo.inflateExact(compressed, raw.length));
        assertArrayEquals(new byte[0], RdhIo.inflateExact(RdhIo.deflate(new byte[0]), 0));
        assertThrows(IOException.class, () -> RdhIo.inflateExact(compressed, raw.length - 1));
        assertThrows(IOException.class, () -> RdhIo.inflateExact(compressed, raw.length + 1));
        assertThrows(IOException.class,
                () -> RdhIo.inflateExact(Arrays.copyOf(compressed, compressed.length + 1), raw.length));
        assertThrows(IOException.class,
                () -> RdhIo.inflateExact(Arrays.copyOf(compressed, compressed.length - 1), raw.length));
    }

    private static final class StalledStream extends InputStream {
        private int readCount;
        private boolean closed;

        @Override
        public int read(byte[] bytes, int offset, int length) {
            if (++readCount != 1) {
                throw new AssertionError("Retried a stalled input");
            }
            return 0;
        }

        @Override
        public int read() {
            throw new AssertionError("Unexpected single-byte read");
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
