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
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Code;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Element;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.ElementKind;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Finding;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Structure;

/** Internal bounded container state shared by inspection and sample preflight. */
final class CarrierStructure {
    /* package */ static final int MAX_BYTES = 16 * 1024 * 1024;
    private static final int MAX_ELEMENTS = 16_384;
    private static final int MAX_AXIS = 2560;
    private static final long MAX_AREA = 3_686_400;
    private static final byte[] PNG = {(byte) 137, 80, 78, 71, 13, 10, 26, 10};

    /* package */ final byte[] bytes;
    /* package */ final ImageFormat format;
    /* package */ final List<Element> elements = new ArrayList<>();
    private final List<Finding> findings = new ArrayList<>();
    /* package */ int width;
    /* package */ int height;
    /* package */ int bits;
    /* package */ int components;
    /* package */ int end;
    /* package */ boolean supported = true;
    /* package */ String pngProfileIssue;
    private boolean valid = true;

    private CarrierStructure(byte[] bytes, ImageFormat format) {
        this.bytes = bytes;
        this.format = format;
    }

    /* package */ static CarrierStructure read(InputStream input) throws IOException {
        byte[] bytes = RdhIo.readBounded(input, MAX_BYTES, "Carrier exceeds the 16 MiB encoded limit");
        CarrierStructure result;
        if (bytes.length >= PNG.length && Arrays.equals(bytes, 0, PNG.length, PNG, 0, PNG.length)) {
            result = new CarrierStructure(bytes, ImageFormat.PNG);
            PngCarrierInspection.inspect(result);
        } else if (bytes.length >= 2 && (bytes[0] & 255) == 255 && (bytes[1] & 255) == 216) {
            result = new CarrierStructure(bytes, ImageFormat.JPEG);
            JpegCarrierInspection.inspect(result);
        } else {
            throw new IOException("Unsupported carrier signature");
        }
        if (result.end > 0 && result.end < bytes.length) {
            result.note(Code.TRAILING_DATA, result.end);
        }
        return result;
    }

    /* package */ boolean hasSupportedDimensions() {
        return width > 0 && height > 0 && width <= MAX_AXIS && height <= MAX_AXIS
                && (long) width * height <= MAX_AREA;
    }

    /* package */ void add(String identifier, int offset, int dataBytes, ElementKind kind) throws IOException {
        if (elements.size() == MAX_ELEMENTS) {
            throw new IOException("Carrier exceeds the 16384-element inventory limit");
        }
        elements.add(new Element(identifier, offset, dataBytes, kind));
    }

    /* package */ void note(Code code, int offset) {
        findings.add(new Finding(code, offset));
    }

    /* package */ void invalidate(Code code, int offset) {
        valid = false;
        note(code, offset);
    }

    /* package */ void unsupported(Code code, int offset) {
        supported = false;
        note(code, offset);
    }

    /* package */ boolean canDecode() {
        return valid && supported && end == bytes.length && hasSupportedDimensions();
    }

    /* package */ Structure structure() {
        return new Structure(format, width, height, bits, components, canDecode(), valid,
                end == 0 ? 0 : bytes.length - end, elements, findings);
    }

    /* package */ int u8(int offset) {
        return Byte.toUnsignedInt(bytes[offset]);
    }

    /* package */ int u16(int offset) {
        return u8(offset) << 8 | u8(offset + 1);
    }
}
