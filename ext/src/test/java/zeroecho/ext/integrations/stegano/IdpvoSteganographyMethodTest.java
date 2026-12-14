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
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.HexFormat;
import javax.imageio.ImageIO;
import org.junit.jupiter.api.Test;

class IdpvoSteganographyMethodTest {
    private final IdpvoSteganographyMethod method = new IdpvoSteganographyMethod();

    @Test
    void reproducesThePublishedCycleAndInvertsBothBackwardGroups() {
        assertDoesNotThrow(IdpvoVerification::publishedCycle);
    }

    @Test
    void continuesFromAZeroSlotHorizontalCycleToVerticalCapacity() {
        assertDoesNotThrow(IdpvoVerification::zeroSlotCycle);
    }

    @Test
    void decodesAnIndependentlyFramedThreeCycleCarrier() {
        assertDoesNotThrow(IdpvoVerification::threeCycleColdCarrier);
    }

    @Test
    void restoresCycleBoundariesBeforeUndoingEarlierCycles() {
        assertDoesNotThrow(IdpvoVerification::cycleBoundaryRestoration);
    }

    @Test
    void accountsForCapacityAndRetainsIncompleteTripleRemainders() {
        assertDoesNotThrow(IdpvoVerification::capacityAndRemainders);
    }

    @Test
    void rejectsMalformedPrivateFramingAndUnsupportedCarrierProfiles() {
        assertDoesNotThrow(IdpvoVerification::malformedCarriers);
    }

    @Test
    void reportsTheSharedPngProfileForAnUnsupportedIdpvoCover() throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        assertTrue(ImageIO.write(new BufferedImage(3, 3, BufferedImage.TYPE_INT_RGB), "png", encoded));
        TrackingInput cover = new TrackingInput(encoded.toByteArray());
        TrackingInput payload = new TrackingInput(new byte[0]);

        IOException failure = assertThrows(IOException.class, () -> method.embed(cover, ImageFormat.PNG, payload));

        assertEquals("Unsupported PNG profile. Expected bounded 8-bit grayscale samples.", failure.getMessage());
        assertFalse(cover.closed);
        assertFalse(payload.closed);
    }

    @Test
    void recoversSamplesAndExtractsTheSamePayloadFromAnIndependentPng() throws IOException {
        byte[] carrier = IdpvoVerification.coldThreeCyclePng();
        byte[] expected = HexFormat.of().parseHex("a5");
        byte[] samples = {100, 100, 100, 101, 101, 101, 102, 102, 102};
        TrackingInput recoveryInput = new TrackingInput(carrier);
        TrackingInput extractionInput = new TrackingInput(carrier);

        IdpvoSteganographyMethod.Recovery recovered = method.recover(recoveryInput);
        try (InputStream restoredPng = recovered.image(); InputStream restoredPayload = recovered.payload();
             InputStream extracted = method.extract(extractionInput)) {
            assertArrayEquals(samples, IdpvoVerification.samples(restoredPng.readAllBytes(), 3, 3));
            assertArrayEquals(expected, restoredPayload.readAllBytes());
            assertArrayEquals(expected, extracted.readAllBytes());
        }
        assertFalse(recoveryInput.closed);
        assertFalse(extractionInput.closed);
        System.out.println("recoversSamplesAndExtractsTheSamePayloadFromAnIndependentPng ...A5, nine samples ...ok");
    }

    @Test
    void roundTripsOpaqueBinaryThroughThePublicStreamContract() throws IOException {
        int width = 9;
        int height = 9;
        byte[] original = new byte[width * height];
        for (int row = 0; row < height; row++) {
            Arrays.fill(original, row * width, (row + 1) * width, (byte) (100 + row));
        }
        byte[] payload = HexFormat.of().parseHex("0080ff55aa");
        TrackingInput cover = new TrackingInput(IdpvoVerification.png(original, width, height));
        TrackingInput data = new TrackingInput(payload);

        try (InputStream carrier = method.embed(cover, ImageFormat.PNG, data)) {
            IdpvoSteganographyMethod.Recovery recovered = method.recover(carrier);
            try (InputStream restoredPng = recovered.image(); InputStream restoredPayload = recovered.payload()) {
                assertArrayEquals(original, IdpvoVerification.samples(restoredPng.readAllBytes(), width, height));
                assertArrayEquals(payload, restoredPayload.readAllBytes());
            }
        }
        assertFalse(cover.closed);
        assertFalse(data.closed);
        System.out.println("roundTripsOpaqueBinaryThroughThePublicStreamContract ...5 payload bytes, 81 samples ...ok");
    }

    @Test
    void providesIdpvoMetadata() {
        StegoMetadata metadata = method.getMetadata();

        assertEquals("I-DPVO", metadata.name());
        assertFalse(metadata.fullName().isBlank());
        assertFalse(metadata.description().isBlank());
        System.out.println("providesIdpvoMetadata ...I-DPVO ...ok");
    }

    @Test
    void rejectsNonPngOutputFormats() throws IOException {
        byte[] cover = flatPng();
        byte[] payload = {1};

        assertThrows(IllegalArgumentException.class,
                () -> method.embed(input(cover), ImageFormat.BMP, input(payload)));
        assertThrows(IllegalArgumentException.class,
                () -> method.embed(input(cover), ImageFormat.JPEG, input(payload)));
        System.out.println("rejectsNonPngOutputFormats ...BMP and JPEG ...ok");
    }

    @Test
    void rejectsAPayloadAboveThePublicCapacityBoundary() throws IOException {
        byte[] cover = flatPng();

        assertThrows(IOException.class, () -> method.embed(input(cover), ImageFormat.PNG, input(new byte[]{1})));
        System.out.println("rejectsAPayloadAboveThePublicCapacityBoundary ...constant 3 by 3 cover ...ok");
    }

    @Test
    void rejectsAnUnmarkedOrDamagedPngThroughBothRecoveryEntrypoints() throws IOException {
        byte[] damaged = IdpvoVerification.coldThreeCyclePng();
        damaged[41] ^= 1;
        for (byte[] carrier : new byte[][]{flatPng(), damaged}) {
            assertThrows(IOException.class, () -> method.recover(input(carrier)));
            assertThrows(IOException.class, () -> method.extract(input(carrier)));
        }
        System.out.println("rejectsAnUnmarkedOrDamagedPngThroughBothRecoveryEntrypoints ...missing idPV and CRC ...ok");
    }

    private static byte[] flatPng() throws IOException {
        byte[] samples = new byte[9];
        Arrays.fill(samples, (byte) 128);
        return IdpvoVerification.png(samples, 3, 3);
    }

    private static InputStream input(byte[] bytes) {
        return new ByteArrayInputStream(bytes);
    }

    private static final class TrackingInput extends ByteArrayInputStream {
        private boolean closed;

        TrackingInput(byte[] bytes) {
            super(bytes);
        }

        @Override
        public void close() {
            closed = true;
        }
    }
}
