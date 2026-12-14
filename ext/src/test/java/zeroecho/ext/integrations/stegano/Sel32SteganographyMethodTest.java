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
import static org.junit.jupiter.api.Assertions.assertDoesNotThrow;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;
import org.junit.jupiter.api.Test;

class Sel32SteganographyMethodTest {
    private final Sel32SteganographyMethod method = new Sel32SteganographyMethod();

    @Test
    void decodesIndependentSelectorAndFallbackCarriers() {
        assertDoesNotThrow(Sel32Verification::knownAnswer);
    }

    @Test
    void predictsAndSelectsWithIndependentIntegerExpectations() {
        assertDoesNotThrow(Sel32Verification::predictorsAndSelection);
    }

    @Test
    void reversesIndependentResidualMappings() {
        assertDoesNotThrow(Sel32Verification::arithmeticDomains);
    }

    @Test
    void accountsForCapacityIncludingAllReservedSamples() {
        assertDoesNotThrow(Sel32Verification::capacity);
    }

    @Test
    void rejectsMalformedCarriersAndUnsupportedPngProfiles() {
        assertDoesNotThrow(Sel32Verification::malformed);
    }

    @Test
    void recoversSamplesAndExtractsTheSamePayloadFromAnIndependentPng() throws IOException {
        Sel32Verification.Fixture fixture = Sel32Verification.coldFixture();
        int width = Sel32Verification.WIDTH;
        int height = Sel32Verification.HEIGHT;
        byte[] carrier = Sel32Verification.png(width, height, fixture.marked());
        byte[] expected = HexFormat.of().parseHex("a500ff");

        Sel32SteganographyMethod.Recovery recovered = method.recover(input(carrier));
        try (InputStream restoredPng = recovered.image(); InputStream restoredPayload = recovered.payload();
             InputStream extracted = method.extract(input(carrier))) {
            assertArrayEquals(fixture.original(), Sel32Verification.samples(restoredPng.readAllBytes(), width, height));
            assertArrayEquals(expected, restoredPayload.readAllBytes());
            assertArrayEquals(expected, extracted.readAllBytes());
        }
        System.out.println("recoversSamplesAndExtractsTheSamePayloadFromAnIndependentPng ...A5 00 FF, 882 samples ...ok");
    }

    @Test
    void roundTripsOpaqueBinaryThroughThePublicStreamContract() throws IOException {
        int width = 64;
        int height = 14;
        byte[] original = flatSamples(width, height);
        byte[] cover = Sel32Verification.png(width, height, original);
        byte[] payload = HexFormat.of().parseHex("0080ff55aa");

        try (InputStream carrier = method.embed(input(cover), ImageFormat.PNG, input(payload))) {
            Sel32SteganographyMethod.Recovery recovered = method.recover(carrier);
            try (InputStream restoredPng = recovered.image(); InputStream restoredPayload = recovered.payload()) {
                assertArrayEquals(original, Sel32Verification.samples(restoredPng.readAllBytes(), width, height));
                assertArrayEquals(payload, restoredPayload.readAllBytes());
            }
        }
        System.out.println("roundTripsOpaqueBinaryThroughThePublicStreamContract ...5 payload bytes, 896 samples ...ok");
    }

    @Test
    void providesSel32Metadata() {
        StegoMetadata metadata = method.getMetadata();

        assertEquals("SEL-32", metadata.name());
        assertFalse(metadata.fullName().isBlank());
        assertFalse(metadata.description().isBlank());
        System.out.println("providesSel32Metadata ...SEL-32 ...ok");
    }

    @Test
    void rejectsNonPngOutputFormats() throws IOException {
        byte[] cover = Sel32Verification.png(64, 14, flatSamples(64, 14));
        byte[] payload = {1};

        assertThrows(IllegalArgumentException.class, () -> method.embed(input(cover), ImageFormat.BMP, input(payload)));
        assertThrows(IllegalArgumentException.class, () -> method.embed(input(cover), ImageFormat.JPEG, input(payload)));
        System.out.println("rejectsNonPngOutputFormats ...BMP and JPEG ...ok");
    }

    @Test
    void rejectsAPayloadAboveThePublicCapacityBoundary() throws IOException {
        byte[] cover = Sel32Verification.png(64, 14, flatSamples(64, 14));

        assertThrows(IOException.class, () -> method.embed(input(cover), ImageFormat.PNG, input(new byte[24])));
        System.out.println("rejectsAPayloadAboveThePublicCapacityBoundary ...24 bytes ...ok");
    }

    @Test
    void rejectsAnUnmarkedPngThroughBothRecoveryEntrypoints() throws IOException {
        byte[] unmarked = Sel32Verification.png(64, 14, flatSamples(64, 14));

        assertThrows(IOException.class, () -> method.recover(input(unmarked)));
        assertThrows(IOException.class, () -> method.extract(input(unmarked)));
        System.out.println("rejectsAnUnmarkedPngThroughBothRecoveryEntrypoints ...valid PNG without SEL-32 frame ...ok");
    }

    private static ByteArrayInputStream input(byte[] bytes) {
        return new ByteArrayInputStream(bytes);
    }

    private static byte[] flatSamples(int width, int height) {
        byte[] samples = new byte[width * height];
        Arrays.fill(samples, (byte) 128);
        return samples;
    }
}
