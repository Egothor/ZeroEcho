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
import java.nio.charset.StandardCharsets;
import java.util.Arrays;
import java.util.HexFormat;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Code;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ElementKind;

/** Inspects JPEG marker framing and common frame/scan headers without decoding entropy codes. */
final class JpegCarrierInspection { // NOPMD - The JPEG marker grammar requires ordered checks for framing, headers and scan data.
    private static final int MARKER_PREFIX = 255;
    private static final int MIN_SCAN_LENGTH = 8;
    private static final int MIN_FRAME_LENGTH = 11;
    private static final int HIERARCHICAL_PROGRESSION = 0xde;
    private static final int DEFINE_LINES_LENGTH = 4;
    private static final int DEFINE_LINES = 0xdc;
    private static final int START_SCAN = 0xda;
    private static final int LENGTH_BYTES = 2;
    private static final int END_IMAGE = 0xd9;
    private static final int MAX_SCANS = 256;
    private static final long MAX_SAMPLE_SCAN_AREA = 96_000_000;
    private static final byte[] ICC = "ICC_PROFILE\0".getBytes(StandardCharsets.US_ASCII);
    private final CarrierStructure result;
    private final int[] components = new int[256];
    private final int[] samplingArea = new int[256];
    private int frame = -1;
    private int scans;
    private boolean hierarchical;

    private JpegCarrierInspection(CarrierStructure result) {
        this.result = result;
        Arrays.fill(components, -1);
    }

    /* package */ static void inspect(CarrierStructure result) throws IOException {
        new JpegCarrierInspection(result).inspect();
    }

    private void inspect() throws IOException { // NOPMD - The JPEG marker grammar requires ordered checks for framing, headers and scan data.
        result.add("SOI", 0, 0, ElementKind.MARKER);
        int limit = result.bytes.length;
        boolean inScan = false;
        int offset = 2;
        while (offset < limit) {
            if (inScan) {
                offset = scan(offset);
                if (offset >= limit) {
                    break;
                }
            }
            if (result.u8(offset++) != MARKER_PREFIX) {
                result.invalidate(Code.INVALID_IDENTIFIER, offset - 1);
                return;
            }
            while (offset < limit && result.u8(offset) == 255) {
                offset++;
            }
            if (offset == limit) {
                break;
            }
            int marker = offset - 1;
            int code = result.u8(offset++);
            if (code == 0 || code < 0xc0 && code != 1) {
                result.invalidate(Code.INVALID_IDENTIFIER, marker);
                return;
            }
            boolean cameFromScan = inScan;
            inScan = false;
            if (code == END_IMAGE) {
                result.add("EOI", marker, 0, ElementKind.MARKER);
                finish(marker, offset);
                return;
            }
            if (code == 0xd8 || restart(code) || code == 1) {
                result.add(name(code), marker, 0, ElementKind.MARKER);
                if (restart(code) || code == 0xd8) {
                    result.invalidate(Code.INVALID_ORDER, marker);
                }
                // TEM can be part of an arithmetic-coded scan.
                inScan = code == 1 && cameFromScan;
                continue;
            }
            if (limit - offset < LENGTH_BYTES) {
                result.invalidate(Code.INVALID_LENGTH, marker);
                return;
            }
            int length = result.u16(offset);
            if (length < 2 || length > limit - offset) {
                result.invalidate(Code.INVALID_LENGTH, marker);
                return;
            }
            int data = offset + 2;
            result.add(name(code), marker, length - 2,
                    code == 0xfe || (code >= 0xe0 && code <= 0xef) ? ElementKind.METADATA : ElementKind.MARKER);
            if (isFrame(code)) {
                frame(code, marker, data, length);
            } else if (code == START_SCAN) {
                scanHeader(marker, data, length);
                inScan = true;
            } else if (code == DEFINE_LINES) {
                if (length < DEFINE_LINES_LENGTH) {
                    result.invalidate(Code.INVALID_LENGTH, marker);
                } else if (!cameFromScan || scans != 1 || result.u16(data) == 0) {
                    result.invalidate(Code.INVALID_HEADER, marker);
                } else {
                    result.height = result.u16(data);
                }
                result.unsupported(Code.UNSUPPORTED_PROFILE, marker);
            } else if (code == HIERARCHICAL_PROGRESSION) {
                hierarchical = true;
                result.unsupported(Code.UNSUPPORTED_PROFILE, marker);
            } else if (code == 0xdd && length != 4) {
                result.invalidate(Code.INVALID_LENGTH, marker);
            } else if (code == 0xe2 && length - 2 >= ICC.length
                    && Arrays.equals(result.bytes, data, data + ICC.length, ICC, 0, ICC.length)) {
                result.unsupported(Code.UNSUPPORTED_PROFILE, marker);
            }
            offset += length;
        }
        result.invalidate(Code.INVALID_ORDER, limit);
    }

    private void finish(int marker, int offset) {
        if (frame == -1 && scans == 0) {
            // T.81 permits an abbreviated table-specification stream.
            result.unsupported(Code.UNSUPPORTED_PROFILE, marker);
        } else if (frame == -1 || scans == 0 || result.height == 0) {
            result.invalidate(Code.INVALID_ORDER, marker);
        }
        if (frame >= 0 && result.height != 0 && !result.hasSupportedDimensions()) {
            result.unsupported(Code.RESOURCE_LIMIT, marker);
        }
        result.end = offset;
    }

    private void frame(int code, int marker, int data, int length) { // NOPMD - The JPEG marker grammar requires ordered checks for framing, headers and scan data.
        if (length < MIN_FRAME_LENGTH) {
            result.invalidate(Code.INVALID_LENGTH, marker);
            return;
        }
        int count = result.u8(data + 5);
        if (count < 1 || length != 8 + count * 3) {
            result.invalidate(Code.INVALID_LENGTH, marker);
            return;
        }
        if (frame >= 0 && !hierarchical) {
            result.invalidate(Code.INVALID_ORDER, marker);
            return;
        }
        frame = code;
        result.bits = result.u8(data);
        result.height = result.u16(data + 1);
        result.width = result.u16(data + 3);
        result.components = count;
        if (result.width == 0 || result.bits < 2 || result.bits > 16) {
            result.invalidate(Code.INVALID_HEADER, marker);
        }
        if (result.bits != 8 || result.height == 0 || (code != 0xc0 && code != 0xc2)
                || (count != 1 && count != 3)) {
            result.unsupported(Code.UNSUPPORTED_PROFILE, marker);
        }
        if (code == 0xc0 && result.bits != 8) {
            result.invalidate(Code.INVALID_HEADER, marker);
        }
        Arrays.fill(components, -1);
        for (int component = 0; component < count; component++) {
            int field = data + 6 + component * 3;
            int id = result.u8(field);
            int factors = result.u8(field + 1);
            int horizontal = factors >>> 4;
            int vertical = factors & 15;
            if (components[id] >= 0 || horizontal == 0 || horizontal > 4 || vertical == 0 || vertical > 4
                    || result.u8(field + 2) > 3) {
                result.invalidate(Code.INVALID_HEADER, marker);
                break;
            }
            components[id] = component;
            samplingArea[id] = horizontal * vertical;
        }
    }

    private void scanHeader(int marker, int data, int length) throws IOException { // NOPMD - The JPEG marker grammar requires ordered checks for framing, headers and scan data.
        if (++scans > MAX_SCANS) {
            throw new IOException("JPEG exceeds the 256-scan inspection limit");
        }
        if (frame == -1) {
            result.invalidate(Code.INVALID_ORDER, marker);
        }
        if (length < MIN_SCAN_LENGTH) {
            result.invalidate(Code.INVALID_LENGTH, marker);
            return;
        }
        int count = result.u8(data);
        if (count < 1 || count > 4 || length != 6 + 2 * count) {
            result.invalidate(Code.INVALID_LENGTH, marker);
            return;
        }
        int last = -1;
        int area = 0;
        for (int index = 0; index < count; index++) {
            int id = result.u8(data + 1 + index * 2);
            int table = result.u8(data + 2 + index * 2);
            int order = components[id];
            int maximumTable = switch (frame) {
                case 0xc0 -> 1;
                case 0xc9, 0xca, 0xcb, 0xcd, 0xce, 0xcf -> 15;
                default -> 3;
            };
            if (order <= last || (table >>> 4) > maximumTable || (table & 15) > maximumTable) {
                result.invalidate(Code.INVALID_HEADER, marker);
                return;
            }
            area += samplingArea[id];
            last = order;
        }
        int start = result.u8(data + 1 + 2 * count);
        int end = result.u8(data + 2 + 2 * count);
        int approximation = result.u8(data + 3 + 2 * count);
        if ((count > 1 && area > 10)
                || (frame == 0xc0 && (start != 0 || end != 63 || approximation != 0))
                || (frame == 0xc2 && !progressiveFields(count, start, end, approximation))) {
            result.invalidate(Code.INVALID_HEADER, marker);
        }
        if (result.supported && (long) result.width * result.height * scans > MAX_SAMPLE_SCAN_AREA) {
            result.unsupported(Code.RESOURCE_LIMIT, marker);
        }
    }

    private static boolean progressiveFields(int count, int start, int end, int approximation) {
        int upper = approximation >>> 4;
        int lower = approximation & 15;
        return end <= 63 && start <= end && (start == 0 ? end == 0 : count == 1)
                && upper <= 13 && lower <= 13 && (upper == 0 || upper == lower + 1);
    }

    private int scan(int start) throws IOException {
        int offset = start;
        boolean dataSeen = false;
        int limit = result.bytes.length;
        while (offset < limit) {
            if (result.u8(offset++) != MARKER_PREFIX) {
                dataSeen = true;
                continue;
            }
            int firstPrefix = offset - 1;
            while (offset < limit && result.u8(offset) == 255) {
                offset++;
            }
            if (offset == limit) {
                return limit;
            }
            int prefix = offset - 1;
            int code = result.u8(offset++);
            if (code == 0) {
                if (prefix != firstPrefix) {
                    result.invalidate(Code.INVALID_IDENTIFIER, firstPrefix);
                    return limit;
                }
                dataSeen = true;
            } else if (restart(code)) {
                result.add(name(code), prefix, 0, ElementKind.MARKER);
            } else {
                if (!dataSeen) {
                    result.invalidate(Code.INVALID_IMAGE_DATA, start);
                }
                return prefix;
            }
        }
        return limit;
    }

    private static boolean restart(int code) {
        return code >= 0xd0 && code <= 0xd7;
    }

    private static boolean isFrame(int code) {
        return code >= 0xc0 && code <= 0xcf && code != 0xc4 && code != 0xc8 && code != 0xcc;
    }

    private static String name(int code) {
        if (code >= 0xe0 && code <= 0xef) {
            return "APP" + (code - 0xe0);
        }
        if (restart(code)) {
            return "RST" + (code - 0xd0);
        }
        if (isFrame(code)) {
            return "SOF" + (code - 0xc0);
        }
        return switch (code) {
            case 1 -> "TEM";
            case 0xc4 -> "DHT";
            case 0xcc -> "DAC";
            case 0xd8 -> "SOI";
            case 0xda -> "SOS";
            case 0xdb -> "DQT";
            case 0xdc -> "DNL";
            case 0xdd -> "DRI";
            case 0xde -> "DHP";
            case 0xdf -> "EXP";
            case 0xfe -> "COM";
            default -> "FF" + HexFormat.of().withUpperCase().toHexDigits((byte) code);
        };
    }
}
