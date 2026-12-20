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

import java.io.ByteArrayInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Objects;

/**
 * Embeds an opaque payload using blind SEL-32 prediction-error expansion and
 * the ZeroEcho version 1 carrier format.
 *
 * <p>The carrier is a single 8-bit grayscale PNG without transparency, with
 * each dimension between 2 and 1024 samples and an encoded size up to 8 MiB.
 * The transport carries recovery information in the raster. Preserve the
 * dimensions and every marked sample through subsequent processing.
 * Re-encoding that preserves the supported profile and the exact samples
 * may discard ancillary chunks. Actual payload capacity depends on the
 * cover samples and the space needed for recovery information.
 *
 * <p>{@link #extract(InputStream)} returns the exact opaque payload.
 * {@link #recover(InputStream)} also restores the original image dimensions
 * and sample values. The restored PNG is newly encoded and can differ in
 * its bytes and ancillary metadata. Inputs are buffered in memory within
 * the carrier and payload limits, and remain open.
 *
 * <p>The format provides no authentication or encryption. Each operation owns
 * its working buffers, so calls on one instance may run concurrently with
 * distinct input streams.
 */
public final class Sel32SteganographyMethod implements SteganographyMethod {
    private static final int MAX_PAYLOAD_BYTES = Sel32Png.MAX_DIMENSION * Sel32Png.MAX_DIMENSION / Byte.SIZE;
    private static final StegoMetadata METADATA = new StegoMetadata("SEL-32",
            "Blind SEL-32 Reversible Data Hiding",
            "Uses causal pixel selection and prediction-error expansion with a ZeroEcho v1 PNG carrier.");

    /** Creates a stateless SEL-32 method. */
    public Sel32SteganographyMethod() {
        // Stateless service implementation.
    }

    /**
     * Embeds the complete message in a new PNG stream. The inputs remain open.
     *
     * @param inputImage supported 8-bit grayscale PNG stream
     * @param outputFormat the required {@link ImageFormat#PNG} format
     * @param message opaque binary stream, which may be empty
     * @return the marked PNG, positioned at its first byte
     * @throws IOException if a stream fails, the input PNG is unsupported or invalid,
     *                     or the payload and recovery information do not fit
     * @throws IllegalArgumentException if the format is not PNG
     * @throws NullPointerException if any argument is null
     */
    @Override
    public InputStream embed(InputStream inputImage, ImageFormat outputFormat, InputStream message)
            throws IOException {
        if (Objects.requireNonNull(outputFormat, "outputFormat") != ImageFormat.PNG) {
            throw new IllegalArgumentException("SEL-32 requires PNG output");
        }
        Objects.requireNonNull(message, "message");
        byte[] image = readPng(inputImage);
        byte[] payload = RdhIo.readBounded(message, MAX_PAYLOAD_BYTES, "SEL-32 payload exceeds absolute capacity");
        return new ByteArrayInputStream(Sel32Codec.embed(image, payload).png());
    }

    /**
     * Extracts the opaque payload from a ZeroEcho version 1 marked PNG.
     * The input remains open.
     *
     * @param inputImage the marked PNG stream
     * @return the entire recovered payload, positioned at its first byte
     * @throws IOException if reading fails or carrier validation fails
     * @throws NullPointerException if the input is null
     */
    @Override
    public InputStream extract(InputStream inputImage) throws IOException {
        return new ByteArrayInputStream(Sel32Codec.extract(readPng(inputImage)));
    }

    /**
     * Recovers the payload and the original image samples from the marked PNG alone.
     * The input remains open.
     *
     * @param inputImage the marked ZeroEcho version 1 PNG stream
     * @return caller-owned streams positioned at the start of the restored PNG and recovered payload
     * @throws IOException if reading, carrier validation or PNG encoding fails
     * @throws NullPointerException if the input is null
     */
    public Recovery recover(InputStream inputImage) throws IOException {
        Sel32Codec.Recovered recovered = Sel32Codec.recover(readPng(inputImage));
        return new Recovery(new ByteArrayInputStream(recovered.image()),
                new ByteArrayInputStream(recovered.payload()));
    }

    @Override
    public StegoMetadata getMetadata() {
        return METADATA;
    }

    /**
     * Holds the two caller-owned outputs of image and payload recovery.
     *
     * <p>Values returned by {@code recover} contain independent streams positioned at
     * their first bytes. The record's constructor stores the supplied streams as-is.
     *
     * @param image stream of the newly encoded 8-bit grayscale PNG with original dimensions and samples
     * @param payload stream of the recovered opaque payload bytes
     */
    public record Recovery(InputStream image, InputStream payload) {
    }

    private static byte[] readPng(InputStream image) throws IOException {
        return RdhIo.readBounded(Objects.requireNonNull(image, "inputImage"), Sel32Png.MAX_ENCODED_BYTES,
                "SEL-32 PNG exceeds its encoded size limit");
    }
}
