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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.IOException;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.Random;
import org.junit.jupiter.api.Test;

class W3ParityTest {
    // Independent polynomial long division modulo the generator with roots 2^0 through 2^11.
    // The W3 domain bytes and tier length are included in the preceding CRC calculation.
    private static final String SHORT_WORD = "000102030405060708090a0b0c0d0e0f5ddd1d64fbeb00e9e21fac4ce6d3daf2";
    private static final String LONG_WORD = "000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f"
            + "4db3d0985e0aa437b9603a8f50121a45";

    @Test
    void matchesBothIndependentlyDerivedFrames() throws IOException {
        System.out.println("matchesBothIndependentlyDerivedFrames");
        for (String encoded : new String[]{SHORT_WORD, LONG_WORD}) {
            byte[] expected = HexFormat.of().parseHex(encoded);
            byte[] payload = Arrays.copyOf(expected, expected.length - 16);
            assertArrayEquals(toBits(expected), DwtDctSvdFrame.encode(payload));
            boolean[] codeBits = toBits(expected);
            // 1536 is a multiple of both frame lengths, as in the cyclic tile channel.
            boolean[] observations = new boolean[1536];
            for (int i = 0; i < observations.length; i++) {
                observations[i] = codeBits[i % codeBits.length];
            }
            assertArrayEquals(payload, DwtDctSvdFrame.extract(observations));
        }
        System.out.println("...ok");
    }

    @Test
    void preservesBothUndamagedCodewords() {
        System.out.println("preservesBothUndamagedCodewords");
        for (String encoded : new String[]{SHORT_WORD, LONG_WORD}) {
            byte[] expected = HexFormat.of().parseHex(encoded);
            byte[] word = expected.clone();
            assertTrue(W3Parity.repair(word));
            assertArrayEquals(expected, word);
        }
        System.out.println("...ok");
    }

    @Test
    void correctsUnknownErrorsIncludingTheFirstAndLastSymbols() {
        System.out.println("correctsUnknownErrorsIncludingTheFirstAndLastSymbols");
        for (String encoded : new String[]{SHORT_WORD, LONG_WORD}) {
            byte[] expected = HexFormat.of().parseHex(encoded);
            byte[] word = expected.clone();
            word[0] ^= (byte) 0xf1;
            word[1] ^= (byte) 0x08;
            word[8] ^= (byte) 0x17;
            word[15] ^= (byte) 0xad;
            word[word.length - 2] ^= (byte) 0x44;
            word[word.length - 1] ^= (byte) 0xff;
            assertTrue(W3Parity.repair(word));
            assertArrayEquals(expected, word);
        }
        System.out.println("...ok");
    }

    @Test
    void correctsEverySingleSymbolPositionInBothTiers() {
        System.out.println("correctsEverySingleSymbolPositionInBothTiers");
        for (String encoded : new String[]{SHORT_WORD, LONG_WORD}) {
            byte[] expected = HexFormat.of().parseHex(encoded);
            for (int position = 0; position < expected.length; position++) {
                byte[] word = expected.clone();
                word[position] ^= (byte) (1 + 5 * position);
                assertTrue(W3Parity.repair(word));
                assertArrayEquals(expected, word);
            }
        }
        System.out.println("...ok");
    }

    @Test
    void correctsSeededDamageAcrossTheFullCodeword() {
        System.out.println("correctsSeededDamageAcrossTheFullCodeword");
        Random random = new Random(28021);
        for (int informationSize : new int[]{20, 36}) {
            for (int count = 2; count <= 6; count++) {
                for (int trial = 0; trial < 80; trial++) {
                    byte[] information = new byte[informationSize];
                    random.nextBytes(information);
                    byte[] expected = W3Parity.encode(information);
                    byte[] word = expected.clone();
                    boolean[] occupied = new boolean[word.length];
                    for (int i = 0; i < count; i++) {
                        int position;
                        do {
                            position = random.nextInt(word.length);
                        } while (occupied[position]);
                        occupied[position] = true;
                        word[position] ^= (byte) (1 + random.nextInt(255));
                    }
                    assertTrue(W3Parity.repair(word));
                    assertArrayEquals(expected, word);
                }
            }
        }
        System.out.println("...ok");
    }

    @Test
    void rejectsAnUncorrectableWordWithoutChangingIt() {
        System.out.println("rejectsAnUncorrectableWordWithoutChangingIt");
        byte[] word = HexFormat.of().parseHex(SHORT_WORD);
        for (int i = 0; i < 7; i++) {
            word[i * 3] ^= (byte) (i + 1);
        }
        byte[] damaged = word.clone();
        assertFalse(W3Parity.repair(word));
        assertArrayEquals(damaged, word);
        System.out.println("...ok");
    }

    private static boolean[] toBits(byte[] word) {
        boolean[] bits = new boolean[word.length * Byte.SIZE];
        for (int bit = 0; bit < bits.length; bit++) {
            bits[bit] = (word[bit / Byte.SIZE] & (128 >>> (bit % Byte.SIZE))) != 0;
        }
        return bits;
    }
}
