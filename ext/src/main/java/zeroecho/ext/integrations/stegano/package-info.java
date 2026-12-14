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
/**
 * Image steganography and carrier assessment for the ZeroEcho Java API.
 *
 * <p>Applications choose a concrete {@link zeroecho.ext.integrations.stegano.SteganographyMethod}
 * and use the same method to extract the embedded bytes from the marked carrier.
 * Each method's contract specifies allowed image profiles, payload limits,
 * caller-owned streams and supported carrier transformations. The stream
 * interfaces allow composition with other I/O. Consult the method contract for
 * buffering and resource bounds.
 *
 * <h2>Reversible PNG methods</h2>
 * <p>{@link zeroecho.ext.integrations.stegano.Sel32SteganographyMethod SEL-32}
 * stores recovery information in the marked raster.
 * {@link zeroecho.ext.integrations.stegano.IdpvoSteganographyMethod I-DPVO}
 * requires the private {@code idPV} chunk immediately after {@code IHDR}.
 * Both methods require preservation of the marked samples. Their recovery API
 * returns the original dimensions and sample values in a newly encoded PNG.
 * Original file bytes and ancillary metadata may differ.
 *
 * <h2>Other image methods</h2>
 * <p>{@link zeroecho.ext.integrations.stegano.DwtDctSvdSteganographyMethod DWT-DCT-SVD}
 * embeds 16 or 32 bytes in luminance using repeated block votes and error
 * correction. It accepts supported PNG and JPEG inputs, produces PNG and was
 * tested with same-size JPEG recompression at documented quality settings.
 * {@link zeroecho.ext.integrations.stegano.SpatialStcSteganographyMethod Spatial STC}
 * embeds variable-length payloads in green samples of opaque RGB PNGs. Its
 * capacity query validates the cover and accounts for framing.
 * {@link zeroecho.ext.integrations.stegano.LSBSteganographyMethod LSB}
 * is an experimental Java API.
 *
 * <h2>Carrier assessment</h2>
 * <p>{@link zeroecho.ext.integrations.stegano.ImageCarrierAnalysis} inventories
 * PNG and JPEG containers, computes selected sample statistics and compares
 * aligned decoded images. Structural validity, sample distortion and
 * statistical evidence are distinct. These methods provide observations
 * without deciding whether a hidden payload exists.
 */
package zeroecho.ext.integrations.stegano;
