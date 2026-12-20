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
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.util.HashSet;
import java.util.Set;
import java.util.zip.CRC32;
import java.util.zip.DataFormatException;
import java.util.zip.Inflater;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Code;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Element;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ElementKind;

/** Checks PNG framing, core and selected ancillary rules without decoding pixel samples. */
final class PngCarrierInspection { // NOPMD - The PNG chunk grammar and row geometry require ordered checks for framing and malformed input.
    private static final int MAX_FILTER_TYPE = 4;
    private static final int HEADER_BYTES = 13;
    private static final String PALETTE = "PLTE";
    private static final int SIGNATURE_BYTES = 8;
    private static final int CHUNK_OVERHEAD = 12;
    private static final Set<String> PRE_PALETTE = Set.of("cHRM", "gAMA", "iCCP", "sBIT", "sRGB",
            "cICP", "mDCV", "cLLI");
    private static final Set<String> PRE_DATA = Set.of("bKGD", "hIST", "tRNS", "pHYs", "eXIf", "acTL");
    private static final Set<String> ANCILLARY = Set.of("tEXt", "zTXt", "iTXt", "sPLT", "tIME",
            "oFFs", "sCAL", "pCAL", "sTER", "dSIG", "fcTL", "fdAT");
    private static final int[][] ADAM7 = {
        {0, 0, 8, 8}, {4, 0, 8, 8}, {0, 4, 4, 8}, {2, 0, 4, 4},
        {0, 2, 2, 4}, {1, 0, 2, 2}, {0, 1, 1, 2}
    };

    private final CarrierStructure result;
    private final ByteBuffer fields;
    private final Set<String> seen = new HashSet<>();
    private boolean hasData;
    private boolean afterData;
    private int color = -1;
    private int interlace;
    private int paletteEntries;

    private PngCarrierInspection(CarrierStructure result) {
        this.result = result;
        this.fields = ByteBuffer.wrap(result.bytes);
    }

    /* package */ static void inspect(CarrierStructure result) throws IOException {
        new PngCarrierInspection(result).inspect();
    }

    private void inspect() throws IOException { // NOPMD - The PNG chunk grammar and row geometry require ordered checks for framing and malformed input.
        CRC32 crc = new CRC32();
        int offset = SIGNATURE_BYTES;
        while (offset < result.bytes.length) {
            int remaining = result.bytes.length - offset;
            if (remaining < CHUNK_OVERHEAD) {
                result.invalidate(Code.INVALID_LENGTH, offset);
                return;
            }
            int length = fields.getInt(offset);
            if (length < 0 || length > remaining - CHUNK_OVERHEAD) {
                result.invalidate(Code.INVALID_LENGTH, offset);
                return;
            }
            int name = offset + Integer.BYTES;
            String type = new String(result.bytes, name, 4, StandardCharsets.ISO_8859_1); // NOPMD - Each chunk has a distinct four-byte type.
            if (!validName(name)) {
                result.invalidate(Code.INVALID_IDENTIFIER, offset);
                return;
            }
            boolean ancillary = (result.u8(name) & 32) != 0;
            result.add(type, offset, length, ancillary ? ElementKind.ANCILLARY : ElementKind.CRITICAL);
            if ((result.u8(name + 2) & 32) != 0) {
                result.invalidate(Code.RESERVED_PROPERTY, offset);
            }
            crc.reset();
            crc.update(result.bytes, name, length + 4);
            int next = offset + length + CHUNK_OVERHEAD;
            if (crc.getValue() != Integer.toUnsignedLong(fields.getInt(next - 4))) {
                result.invalidate(Code.INVALID_CRC, offset);
            }
            if (offset == SIGNATURE_BYTES && !"IHDR".equals(type)) {
                result.invalidate(Code.INVALID_ORDER, offset);
            }
            switch (type) {
                case "IHDR" -> {
                    if (offset == SIGNATURE_BYTES) {
                        header(offset, length);
                    } else {
                        result.invalidate(Code.INVALID_ORDER, offset);
                    }
                }
                case PALETTE -> palette(offset, length);
                case "IDAT" -> {
                    if (afterData || (!hasData && color == 3 && !seen.contains(PALETTE))) {
                        result.invalidate(Code.INVALID_ORDER, offset);
                    }
                    hasData = true;
                }
                case "IEND" -> {
                    if (length != 0) {
                        result.invalidate(Code.INVALID_LENGTH, offset);
                    }
                    if (!hasData) {
                        result.invalidate(Code.INVALID_ORDER, offset);
                    }
                    result.end = next;
                    if (hasData && color >= 0 && result.hasSupportedDimensions()) {
                        validateRaster();
                    }
                    return;
                }
                default -> ancillary(type, offset, length, ancillary);
            }
            if (hasData && !"IDAT".equals(type)) {
                afterData = true;
            }
            offset = next;
        }
        result.invalidate(Code.INVALID_ORDER, result.bytes.length);
    }

    private boolean validName(int name) {
        for (int i = 0; i < 4; i++) {
            int letter = result.u8(name + i) | 32;
            if (letter < 'a' || letter > 'z') {
                return false;
            }
        }
        return true;
    }

    private void header(int offset, int length) { // NOPMD - The PNG chunk grammar and row geometry require ordered checks for framing and malformed input.
        if (length != HEADER_BYTES) {
            result.invalidate(Code.INVALID_LENGTH, offset);
            return;
        }
        int data = offset + 8;
        int width = fields.getInt(data);
        int height = fields.getInt(data + 4);
        result.width = Math.max(0, width);
        result.height = Math.max(0, height);
        result.bits = result.u8(data + 8);
        int type = result.u8(data + 9);
        interlace = result.u8(data + 12);
        int channels = switch (type) {
            case 0, 3 -> 1;
            case 2 -> 3;
            case 4 -> 2;
            case 6 -> 4;
            default -> 0;
        };
        result.components = channels;
        int depth = result.bits;
        boolean validDepth = depth == 8 || (type != 3 && depth == 16)
                || ((type == 0 || type == 3) && (depth == 1 || depth == 2 || depth == 4));
        if (width <= 0 || height <= 0 || channels == 0 || !validDepth
                || result.u8(data + 10) != 0 || result.u8(data + 11) != 0 || interlace > 1) {
            result.invalidate(Code.INVALID_HEADER, offset);
            return;
        }
        color = type;
        if (!result.hasSupportedDimensions()) {
            result.unsupported(Code.RESOURCE_LIMIT, offset);
        }
        if (color != 0 && color != 2) {
            unsupportedProfile(offset, "The PNG uses " + colorDescription(color) + ".");
            return;
        }
        if (depth != Byte.SIZE) {
            unsupportedProfile(offset, "The PNG has " + depth + "-bit samples. 8-bit samples are required.");
            return;
        }
        if (interlace != 0) {
            unsupportedProfile(offset, "The PNG is Adam7-interlaced. A noninterlaced PNG is required.");
        }
    }

    /* package */ static String colorDescription(int color) {
        return switch (color) {
            case 0 -> "grayscale samples";
            case 2 -> "RGB samples";
            case 3 -> "an indexed color palette";
            case 4, 6 -> "an alpha channel";
            default -> "an unsupported PNG color type";
        };
    }

    private void unsupportedProfile(int offset, String issue) {
        if (result.pngProfileIssue == null) {
            result.pngProfileIssue = issue;
        }
        result.unsupported(Code.UNSUPPORTED_PROFILE, offset);
    }

    private void palette(int offset, int length) {
        if (!seen.add(PALETTE) || hasData || seen.contains("bKGD") || seen.contains("tRNS")) {
            result.invalidate(Code.INVALID_ORDER, offset);
        }
        if (color == 0 || color == 4 || length == 0 || length > 768 || length % 3 != 0
                || (color == 3 && length / 3 > (1 << result.bits))) {
            result.invalidate(Code.INVALID_HEADER, offset);
        }
        paletteEntries = length / 3;
    }

    private void ancillary(String type, int offset, int length, boolean ancillary) { // NOPMD - The PNG chunk grammar and row geometry require ordered checks for framing and malformed input.
        if (!ancillary) {
            if (result.pngProfileIssue == null) {
                result.pngProfileIssue = "The PNG contains an unsupported critical chunk.";
            }
            result.unsupported(Code.UNKNOWN_CRITICAL, offset);
            return;
        }
        boolean prePalette = PRE_PALETTE.contains(type);
        boolean preData = PRE_DATA.contains(type);
        if ((prePalette || preData || "tIME".equals(type)) && !seen.add(type)) {
            result.invalidate(Code.INVALID_ORDER, offset);
        }
        if ((prePalette && (seen.contains(PALETTE) || hasData))
                || ((preData || "sPLT".equals(type)) && hasData)
                || ("hIST".equals(type) && !seen.contains(PALETTE))
                || (color == 3 && ("bKGD".equals(type) || "tRNS".equals(type)) && !seen.contains(PALETTE))) {
            result.invalidate(Code.INVALID_ORDER, offset);
        }
        boolean wrongSize = switch (type) {
            case "gAMA", "cICP" -> length != 4;
            case "cHRM" -> length != 32;
            case "sRGB" -> length != 1;
            case "pHYs" -> length != 9;
            case "tIME" -> length != 7;
            case "acTL", "cLLI" -> length != 8;
            case "mDCV" -> length != 24;
            case "hIST" -> length != paletteEntries * 2;
            case "tRNS" -> switch (color) {
                case 0 -> length != 2;
                case 2 -> length != 6;
                case 3 -> length == 0 || length > paletteEntries;
                case 4, 6 -> true;
                default -> false;
            };
            default -> false;
        };
        if (wrongSize) {
            result.invalidate(Code.INVALID_LENGTH, offset);
        }
        if (!prePalette && !preData && !ANCILLARY.contains(type)) {
            result.note(Code.UNKNOWN_ANCILLARY, offset);
        }
        switch (type) {
            case "tRNS" -> unsupportedProfile(offset, "The PNG contains a tRNS transparency chunk.");
            case "iCCP" -> unsupportedProfile(offset, "The PNG contains an explicit ICC color profile (iCCP).");
            case "cICP" -> unsupportedProfile(offset, "The PNG contains a cICP color signaling chunk.");
            case "acTL", "fcTL", "fdAT" -> unsupportedProfile(offset, "The PNG contains APNG animation chunks.");
            default -> {
                // Other ancillary chunks leave the sample profile unchanged.
            }
        }
    }

    private void validateRaster() { // NOPMD - The PNG chunk grammar and row geometry require ordered checks for framing and malformed input.
        byte[] output = new byte[8192];
        Scanlines lines = new Scanlines(result.width, result.height, result.bits * result.components, interlace);
        int offset = 0;
        int unused = -1;
        try (Inflater inflater = new Inflater()) {
            for (Element element : result.elements) {
                if (!"IDAT".equals(element.identifier()) || element.dataBytes() == 0) {
                    continue;
                }
                offset = element.offset();
                if (inflater.finished()) {
                    if (unused < 0) {
                        unused = offset + 8;
                    }
                    continue;
                }
                inflater.setInput(result.bytes, offset + 8, element.dataBytes());
                while (!inflater.needsInput() && !inflater.finished()) {
                    int count = inflater.inflate(output);
                    if (count > 0 && !lines.accept(output, count)) {
                        result.invalidate(Code.INVALID_IMAGE_DATA, offset);
                        return;
                    }
                    if (count == 0 && !inflater.needsInput() && !inflater.finished()) {
                        result.invalidate(Code.INVALID_IMAGE_DATA, offset);
                        return;
                    }
                }
                if (inflater.finished() && inflater.getRemaining() > 0) {
                    unused = offset + 8 + element.dataBytes() - inflater.getRemaining();
                }
            }
            if (!inflater.finished() || !lines.done()) {
                result.invalidate(Code.INVALID_IMAGE_DATA, offset);
                return;
            }
            if (unused >= 0) {
                result.note(Code.UNUSED_IDAT_BYTES, unused);
            }
        } catch (DataFormatException failure) {
            result.invalidate(Code.INVALID_IMAGE_DATA, offset);
        }
    }

    /** Counts bytes and filter positions through the declared row and pass geometry. */
    private static final class Scanlines {
        private final int width;
        private final int height;
        private final int bitsPerPixel;
        private final int[][] passes;
        private int pass;
        private int rows;
        private int dataBytes;
        private int remaining;

        /* package */ Scanlines(int width, int height, int bitsPerPixel, int interlace) {
            this.width = width;
            this.height = height;
            this.bitsPerPixel = bitsPerPixel;
            passes = interlace == 0 ? new int[][]{{0, 0, 1, 1}} : ADAM7;
            nextPass();
        }

        /* package */ boolean accept(byte[] output, int length) {
            int offset = 0;
            while (offset < length) {
                if (remaining == 0) {
                    if (rows == 0 && !nextPass()) {
                        return false;
                    }
                    if (Byte.toUnsignedInt(output[offset++]) > MAX_FILTER_TYPE) {
                        return false;
                    }
                    remaining = dataBytes;
                    rows--;
                }
                int count = Math.min(remaining, length - offset);
                offset += count;
                remaining -= count;
            }
            return true;
        }

        /* package */ boolean done() {
            return remaining == 0 && rows == 0 && !nextPass();
        }

        private boolean nextPass() {
            while (pass < passes.length) {
                int[] geometry = passes[pass++];
                if (width > geometry[0] && height > geometry[1]) {
                    int columns = 1 + (width - 1 - geometry[0]) / geometry[2];
                    rows = 1 + (height - 1 - geometry[1]) / geometry[3];
                    dataBytes = (columns * bitsPerPixel + 7) / 8;
                    return true;
                }
            }
            return false;
        }
    }
}
