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
import java.io.InputStream;

/**
 * Embeds and extracts opaque binary payloads in image carriers.
 *
 * <p>Choose an implementation using its supported image profiles, payload sizes
 * and transformation limits. ZeroEcho implementations borrow the input streams
 * and return independent, caller-owned streams. A streaming interface permits
 * I/O composition. Buffering and resource bounds depend on the implementation.
 */
public interface SteganographyMethod {

    /**
     * Encodes a new marked image from the cover and the payload.
     *
     * @param inputImage nonnull stream of a supported cover image, positioned at the image start
     * @param outputFormat nonnull container format supported by the implementation
     * @param message nonnull stream of the opaque payload bytes
     * @return the encoded marked image, positioned at its first byte
     * @throws IOException if a stream fails, the image is malformed or unsupported,
     *                     or the payload cannot be embedded within the method's limits
     * @throws IllegalArgumentException if the output format is unsupported
     */
    InputStream embed(InputStream inputImage, ImageFormat outputFormat, InputStream message) throws IOException;

    /**
     * Reads the payload from a carrier marked with this method.
     *
     * @param inputImage nonnull stream of a supported marked image, positioned at the image start
     * @return the recovered opaque payload, positioned at its first byte
     * @throws IOException if reading fails, the carrier is malformed or unsupported,
     *                     or the implementation cannot recover a valid payload
     */
    InputStream extract(InputStream inputImage) throws IOException;

    /**
     * Identifies the method for presentation or use by a caller.
     *
     * @return the method's nonnull identifier, technical name and descriptive text
     */
    StegoMetadata getMetadata();
}
