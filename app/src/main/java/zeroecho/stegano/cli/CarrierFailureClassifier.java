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
package zeroecho.stegano.cli;

import java.util.Locale;

/** Maps carrier failures to the stable CLI exit codes and safe diagnostics. */
final class CarrierFailureClassifier {
    private CarrierFailureClassifier() {}

    // Existing codecs expose different checked messages under the same IOException contract.
    /* default */ static SteganoCli.Failure classify(String message, boolean extracting) {
        String detail = message == null ? "" : message.toLowerCase(Locale.ROOT);
        if (!extracting && payloadRejected(detail)) {
            return new SteganoCli.Failure(5, payloadDiagnostic(detail));
        }
        if (providerUnavailable(detail)) {
            return new SteganoCli.Failure(8, "A required image provider is unavailable.");
        }
        if (payloadMissing(detail)) {
            return new SteganoCli.Failure(7, "No supported payload could be extracted.");
        }
        if (unsupportedProfile(detail)) {
            return new SteganoCli.Failure(4, profileDiagnostic(detail));
        }
        if (!extracting || malformed(detail)) {
            return new SteganoCli.Failure(6, malformedDiagnostic(detail));
        }
        return new SteganoCli.Failure(7, "No supported payload could be extracted.");
    }

    private static String payloadDiagnostic(String detail) {
        return switch (detail) {
            case "w3 payload must contain 16 or 32 bytes", "dwt-dct-svd payload exceeds 32 bytes" ->
                    "W3 requires a payload of exactly 16 or 32 bytes.";
            case "cover cannot carry a recoverable dwt-dct-svd payload" ->
                    "W3 could not recover the payload from the marked image during embedding. Choose another cover.";
            case "insufficient spatial stc capacity" ->
                    "The payload exceeds this Spatial STC carrier's capacity. Run capacity to get its byte limit.";
            case "insufficient capacity for sel-32 payload and recovery data" ->
                    "This SEL-32 carrier has insufficient space for the payload and its recovery data.";
            case "insufficient capacity for i-dpvo payload in three cycles" ->
                    "The payload does not fit this I-DPVO carrier within three embedding cycles.";
            default -> "The requested payload does not fit the selected method and carrier.";
        };
    }

    private static String profileDiagnostic(String detail) {
        return switch (detail) {
            case "carrier exceeds the 16 mib encoded limit",
                    "dwt-dct-svd carrier exceeds its encoded size limit" ->
                    "The encoded carrier exceeds the 16 MiB limit.";
            case "sel-32 png exceeds its encoded size limit", "i-dpvo png exceeds its encoded size limit" ->
                    "The encoded PNG exceeds the 8 MiB limit.";
            case "unsupported carrier signature" ->
                    "The input has neither a PNG nor a JPEG signature.";
            default -> "The carrier or operation is outside the supported profile.";
        };
    }

    private static String malformedDiagnostic(String detail) {
        return switch (detail) {
            case "invalid png signature or encoded length" ->
                    "The input has an invalid PNG signature or is too short to contain its header.";
            case "invalid png chunk crc" -> "The PNG contains a chunk with an invalid CRC.";
            case "invalid jpeg image boundaries" -> "The input lacks a valid JPEG start or end marker.";
            case "malformed spatial stc png" ->
                    "The Spatial STC PNG has structural violations or trailing data. Run inspect to see the findings.";
            default -> "The carrier is malformed or inconsistent.";
        };
    }

    private static boolean payloadRejected(String detail) {
        return detail.contains("insufficient") || detail.contains("payload exceeds")
                || detail.contains("payload must contain") || detail.startsWith("cover cannot carry");
    }

    private static boolean providerUnavailable(String detail) {
        return detail.startsWith("no png writer") || detail.startsWith("no built-in")
                || detail.contains("reader is available") || detail.contains("writer is available");
    }

    private static boolean payloadMissing(String detail) {
        return (detail.contains("frame") && detail.startsWith("missing or unsupported"))
                || detail.startsWith("missing supported spatial")
                || detail.startsWith("no valid w3") || detail.startsWith("ambiguous w3")
                || detail.startsWith("missing i-dpvo");
    }

    private static boolean unsupportedProfile(String detail) {
        return detail.startsWith("unsupported") || detail.startsWith("explicit jpeg icc")
                || detail.startsWith("dwt-dct-svd requires") || detail.startsWith("image comparison requires")
                || detail.startsWith("i-dpvo requires") || detail.contains("encoded size limit")
                || detail.contains("encoded limit") || detail.contains("inventory limit")
                || detail.contains("scan inspection limit");
    }

    private static boolean malformed(String detail) {
        return detail.startsWith("malformed") || detail.contains("invalid png")
                || detail.contains("invalid jpeg") || detail.contains("png chunk")
                || detail.startsWith("png ") || detail.startsWith("incomplete png")
                || detail.startsWith("missing complete png") || detail.startsWith("invalid dwt-dct-svd")
                || detail.startsWith("jpeg ") || detail.startsWith("unexpected jpeg marker")
                || detail.startsWith("unterminated jpeg") || detail.startsWith("missing supported jpeg");
    }

}
