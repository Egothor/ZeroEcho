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
import java.util.Arrays;
import java.util.Objects;

/**
 * Embeds an opaque 16- or 32-byte payload in the luminance of an image using W3 v1.
 *
 * <p>Inputs use opaque 8-bit grayscale or sRGB PNG, or 8-bit baseline or
 * progressive JPEG decoded to grayscale or sRGB. Both axes must be 256 to
 * 2560 pixels inclusive, with at most 3,686,400 decoded pixels and 16 MiB
 * encoded input. PNG must be noninterlaced and free of transparency,
 * animation and optional palettes. Explicit ICC profiles are unsupported.
 * Embedding produces a new PNG.
 *
 * <p>Successful embedding verifies exact payload extraction from the serialized
 * output. Exact extraction was also measured after sample-preserving PNG
 * reserialization and same-size JDK JPEG recompression at qualities 0.85 and
 * 0.75. Recovery after processing depends on the image and transformation.
 * Resizing, cropping and deliberate removal are outside the qualified profile.
 * The frame provides error correction and an accidental-error checksum.
 *
 * <p>Operations buffer data within the documented limits, leave caller-owned
 * inputs open and return independent, caller-owned streams. Instances may be
 * shared by concurrent calls that use distinct input streams.
 */
public final class DwtDctSvdSteganographyMethod implements SteganographyMethod {
    private static final int MAX_PAYLOAD_BYTES = 32;
    private static final StegoMetadata METADATA = new StegoMetadata("DWT-DCT-SVD",
            "Robust DWT-DCT-SVD Image Watermark",
            "Embeds a fixed-size opaque payload in image luminance with repeated block votes and error correction.");

    /** Creates a stateless DWT-DCT-SVD method. */
    public DwtDctSvdSteganographyMethod() {
        // Stateless service provider.
    }

    /**
     * Embeds 16 or 32 opaque bytes and verifies the returned PNG.
     *
     * @param inputImage supported PNG or JPEG stream
     * @param outputFormat the required {@link ImageFormat#PNG} format
     * @param message stream containing exactly 16 or 32 opaque bytes
     * @return marked PNG stream positioned at its first byte
     * @throws IOException if reading or encoding fails, the carrier is malformed or unsupported,
     *                     the payload length is invalid, or exact extraction from the output fails
     * @throws IllegalArgumentException if the requested format is not PNG
     * @throws NullPointerException if any argument is null
     */
    @Override
    public InputStream embed(InputStream inputImage, ImageFormat outputFormat, InputStream message)
            throws IOException {
        if (Objects.requireNonNull(outputFormat, "outputFormat") != ImageFormat.PNG) {
            throw new IllegalArgumentException("DWT-DCT-SVD requires PNG output");
        }
        Objects.requireNonNull(message, "message");
        DwtDctSvdImage.EncodedImage source = readImage(inputImage);
        byte[] payload = RdhIo.readBounded(message, MAX_PAYLOAD_BYTES, "DWT-DCT-SVD payload exceeds 32 bytes");
        DwtDctSvdImage.EncodedImage marked = DwtDctSvdImage.markOwned(source, DwtDctSvdFrame.encode(payload));
        try {
            if (Arrays.equals(payload, DwtDctSvdFrame.extract(DwtDctSvdImage.decisions(marked)))) {
                return marked.openStream();
            }
        } catch (IOException failure) {
            throw new IOException("Cover cannot carry a recoverable DWT-DCT-SVD payload", failure);
        }
        throw new IOException("Cover cannot carry a recoverable DWT-DCT-SVD payload");
    }

    /**
     * Extracts one valid v1 payload from the marked image alone.
     *
     * @param inputImage supported marked PNG or JPEG stream
     * @return exact payload stream positioned at its first byte
     * @throws IOException if reading fails, the carrier is malformed or unsupported,
     *                     or recovery yields no valid frame or more than one valid frame
     * @throws NullPointerException if the input is null
     */
    @Override
    public InputStream extract(InputStream inputImage) throws IOException {
        return new ByteArrayInputStream(DwtDctSvdFrame.extract(DwtDctSvdImage.decisions(readImage(inputImage))));
    }

    @Override
    public StegoMetadata getMetadata() {
        return METADATA;
    }

    private static DwtDctSvdImage.EncodedImage readImage(InputStream input) throws IOException {
        return DwtDctSvdImage.readOwned(Objects.requireNonNull(input, "inputImage"));
    }
}
