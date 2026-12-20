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

import java.awt.image.BufferedImage;
import java.awt.image.Raster;
import java.awt.image.WritableRaster;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.util.Arrays;
import java.util.Iterator;
import java.util.Objects;
import javax.imageio.IIOImage;
import javax.imageio.ImageWriter;
import javax.imageio.spi.IIORegistry;
import javax.imageio.spi.ImageWriterSpi;
import javax.imageio.stream.MemoryCacheImageOutputStream;

/**
 * Embeds an opaque binary payload in RGB PNG using spatial UNIWARD costs and
 * the complete binary syndrome-trellis coding construction.
 *
 * <p>Inputs must be noninterlaced opaque 8-bit RGB PNG without explicit ICC
 * or cICP color profiles, animation or bytes following IEND. Both dimensions
 * must be 256 to 1024 pixels inclusive and the encoded input may occupy at most
 * 16 MiB. The output preserves dimensions and the red and blue sample planes.
 * Embedded changes to green have absolute deviation one. Input metadata is
 * discarded on output.
 *
 * <p>For a supported image with P pixels, capacity is the lesser of 16,384
 * bytes and {@code floor(P / 48) - 16} bytes. The fixed 16-byte frame is
 * included in the bound. Extraction needs only the marked PNG. It tolerates
 * PNG reserialization which preserves the decoded samples and supported
 * profile. Sample-changing operations, including JPEG recompression, are
 * outside the supported channel. The checksum detects accidental errors.
 *
 * <p>Instances are stateless and thread-safe. Methods consume the caller's
 * input streams and leave them open. Each successful operation returns a
 * private stream positioned at its first byte.
 */
public final class SpatialStcSteganographyMethod implements SteganographyMethod {
    private static final int RGB_COMPONENTS = 3;
    private static final int MIN_AXIS = 256;
    private static final int MAX_AXIS = 1024;
    private static final StegoMetadata METADATA = new StegoMetadata("SPATIAL-STC",
            "Spatial Syndrome-Trellis Coding",
            "Embeds opaque binary data in sample-preserving RGB PNG using spatial UNIWARD costs.");

    /** Creates a stateless spatial STC method. */
    public SpatialStcSteganographyMethod() {
        // Stateless service implementation.
    }

    /**
     * Embeds opaque bytes and returns a marked RGB PNG.
     *
     * @param inputImage supported caller-owned RGB PNG stream
     * @param outputFormat required {@link ImageFormat#PNG} format
     * @param message caller-owned payload stream, possibly empty
     * @return marked PNG stream positioned at its first byte
     * @throws IOException if a stream fails, the carrier is malformed or unsupported, or the payload exceeds capacity
     * @throws IllegalArgumentException if the requested output format is not PNG
     * @throws NullPointerException if any argument is null
     */
    @Override
    public InputStream embed(InputStream inputImage, ImageFormat outputFormat, InputStream message) throws IOException {
        Objects.requireNonNull(inputImage, "inputImage");
        Objects.requireNonNull(message, "message");
        if (Objects.requireNonNull(outputFormat, "outputFormat") != ImageFormat.PNG) {
            throw new IllegalArgumentException("Spatial STC requires PNG output");
        }
        CarrierStructure carrier = inspect(inputImage);
        byte[] payload = RdhIo.readBounded(message, SpatialStcFrame.capacity(carrier.width * carrier.height),
                "Insufficient spatial STC capacity");
        Raster reference = CarrierSamples.decode(carrier);
        int width = reference.getWidth();
        int height = reference.getHeight();
        byte[] green = green(reference);
        SpatialStcEngine.embed(green, width, SpatialStcEngine.order(green.length),
                SpatialUniwardCost.compute(green, width, height), SpatialStcFrame.encode(payload));
        return write(reference, green);
    }

    /**
     * Recovers a valid v1 opaque payload from the marked PNG.
     *
     * @param inputImage supported caller-owned marked PNG stream
     * @return extracted payload stream positioned at its first byte
     * @throws IOException if reading fails, the carrier is malformed or unsupported, or the
     *                     marked frame is missing or fails length or checksum validation
     * @throws NullPointerException if inputImage is null
     */
    @Override
    public InputStream extract(InputStream inputImage) throws IOException {
        CarrierStructure carrier = inspect(Objects.requireNonNull(inputImage, "inputImage"));
        byte[] green = green(CarrierSamples.decode(carrier));
        return new ByteArrayInputStream(SpatialStcFrame.extract(green, SpatialStcEngine.order(green.length)));
    }

    /**
     * Validates an RGB PNG cover and returns its exact v1 payload capacity.
     * The operation checks and decodes the image. The caller owns the stream
     * and may reopen the image for embedding after this read.
     *
     * @param inputImage caller-owned cover stream
     * @return maximum supported payload size in bytes, excluding the format header
     * @throws IOException if the stream fails or the cover is malformed or unsupported
     * @throws NullPointerException if inputImage is null
     */
    public int capacity(InputStream inputImage) throws IOException {
        CarrierStructure carrier = inspect(Objects.requireNonNull(inputImage, "inputImage"));
        CarrierSamples.decode(carrier);
        return SpatialStcFrame.capacity(carrier.width * carrier.height);
    }

    /**
     * Returns the profile identifier and descriptive metadata.
     *
     * @return spatial STC method metadata
     */
    @Override
    public StegoMetadata getMetadata() {
        return METADATA;
    }

    private static CarrierStructure inspect(InputStream input) throws IOException {
        CarrierStructure carrier = CarrierStructure.read(input);
        if (carrier.format != ImageFormat.PNG) {
            throw unsupportedProfile("Spatial STC requires PNG input. The supplied carrier is JPEG.");
        }
        if (!carrier.structure().structurallyValid() || carrier.end != carrier.bytes.length) {
            throw new IOException("Malformed spatial STC PNG");
        }
        if (carrier.width < MIN_AXIS || carrier.height < MIN_AXIS
                || carrier.width > MAX_AXIS || carrier.height > MAX_AXIS) {
            throw unsupportedProfile("The PNG is " + carrier.width + " × " + carrier.height
                    + " pixels. Spatial STC requires " + MIN_AXIS + "–" + MAX_AXIS + " pixels on each axis.");
        }
        if (carrier.pngProfileIssue != null) {
            throw unsupportedProfile(carrier.pngProfileIssue);
        }
        if (carrier.components != RGB_COMPONENTS) {
            throw unsupportedProfile("The PNG uses grayscale samples. Spatial STC requires RGB samples.");
        }
        if (!carrier.canDecode()) {
            throw unsupportedProfile("Spatial STC requires a decodable opaque RGB PNG.");
        }
        return carrier;
    }

    private static UnsupportedCarrierProfileException unsupportedProfile(String diagnostic) {
        return new UnsupportedCarrierProfileException("Unsupported spatial STC PNG profile", diagnostic);
    }

    private static byte[] green(Raster raster) {
        int width = raster.getWidth();
        int height = raster.getHeight();
        int[] row = new int[width];
        byte[] green = new byte[width * height];
        for (int y = 0; y < height; y++) {
            raster.getSamples(0, y, width, 1, 1, row);
            for (int x = 0; x < width; x++) {
                green[y * width + x] = (byte) row[x];
            }
        }
        return green;
    }

    private static InputStream write(Raster reference, byte[] green) throws IOException {
        int width = reference.getWidth();
        int height = reference.getHeight();
        BufferedImage marked = new BufferedImage(width, height, BufferedImage.TYPE_3BYTE_BGR);
        WritableRaster raster = marked.getRaster();
        int[] row = new int[width * 3];
        for (int y = 0; y < height; y++) {
            reference.getPixels(0, y, width, 1, row);
            for (int x = 0; x < width; x++) {
                row[x * 3 + 1] = Byte.toUnsignedInt(green[y * width + x]);
            }
            raster.setPixels(0, y, width, 1, row);
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        ImageWriter writer = pngWriter();
        try (MemoryCacheImageOutputStream output = new MemoryCacheImageOutputStream(bytes)) {
            writer.setOutput(output);
            writer.write(null, new IIOImage(marked, null, null), null);
        } finally {
            writer.dispose();
        }
        if (bytes.size() > CarrierStructure.MAX_BYTES) {
            throw new IOException("Marked spatial STC PNG exceeds the encoded size limit");
        }
        return new ByteArrayInputStream(bytes.toByteArray());
    }

    private static ImageWriter pngWriter() throws IOException {
        Iterator<ImageWriterSpi> providers = IIORegistry.getDefaultInstance()
                .getServiceProviders(ImageWriterSpi.class, true);
        while (providers.hasNext()) {
            ImageWriterSpi provider = providers.next();
            if (provider.getClass().getModule().equals(ImageWriter.class.getModule())
                    && Arrays.asList(provider.getFormatNames()).contains("PNG")) {
                return provider.createWriterInstance();
            }
        }
        throw new IOException("No built-in PNG writer is available");
    }
}
