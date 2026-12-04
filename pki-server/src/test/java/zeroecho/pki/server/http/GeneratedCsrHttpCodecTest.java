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
package zeroecho.pki.server.http;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;

/** Checks strict generated CSR request decoding and temporary secret ownership. */
class GeneratedCsrHttpCodecTest {
    private static final String PASSPHRASE = "test export passphrase";
    private static final String PRIMARY = """
            {"role":"primary","algorithm":"rsa","signature":"rsa-sha256","parameters":{"bits":3072}}
            """;
    private static final String ALTERNATIVE = """
            {"role":"alternative","algorithm":"ml-dsa","signature":"ml-dsa","parameters":{"variant":"ml-dsa-87"}}
            """;
    private static final int LIMIT = 48_000;

    /**
     * Decodes the exact parameters for both roles and erases the mutable passphrase on close.
     */
    @Test
    void decodesTwoRolesAndClearsPassphrase() {
        var request = GeneratedCsrHttpCodec.decode(document(PRIMARY + "," + ALTERNATIVE), LIMIT);
        char[] secret = request.passphrase();
        try (request) {
            assertEquals("request-1", request.requestId());
            assertEquals("CN=Example", request.subject().getName());
            assertEquals(2, request.keys().size());
            assertEquals(3072, request.keys().getFirst().parameters().get("bits"));
            assertEquals("ml-dsa-87", request.keys().getLast().parameters().get("variant"));
            assertEquals("alternative", request.keys().getLast().role());
            assertArrayEquals(PASSPHRASE.toCharArray(), secret);
            assertFalse(request.toString().contains(PASSPHRASE));
        }
        assertArrayEquals(new char[PASSPHRASE.length()], secret);
    }

    /**
     * Rejects ambiguous role sets and bounded-body violations before generation.
     */
    @Test
    void rejectsDuplicateMissingAndOverBudgetRequests() {
        assertThrows(IllegalArgumentException.class,
                () -> GeneratedCsrHttpCodec.decode(document(PRIMARY + "," + PRIMARY), LIMIT));
        assertThrows(IllegalArgumentException.class,
                () -> GeneratedCsrHttpCodec.decode(document(ALTERNATIVE), LIMIT));
        byte[] valid = document(PRIMARY);
        assertThrows(IllegalArgumentException.class, () -> GeneratedCsrHttpCodec.decode(valid, valid.length - 1));
    }

    /**
     * Rejects invalid fields and short export passphrases.
     */
    @Test
    void rejectsUnknownFieldsAndInvalidSecrets() {
        String body = new String(document(PRIMARY), StandardCharsets.UTF_8);
        assertThrows(IllegalArgumentException.class, () -> GeneratedCsrHttpCodec.decode(
                body.replaceFirst("\\{", "{\"unexpected\":true,").getBytes(StandardCharsets.UTF_8), LIMIT));
        assertThrows(GeneratedCsrHttpCodec.InvalidPassphrase.class, () -> GeneratedCsrHttpCodec.decode(
                body.replace(PASSPHRASE, "short").getBytes(StandardCharsets.UTF_8), LIMIT));
    }

    /** Identifies an address entered with the wrong alternative name type. */
    @Test
    void identifiesMalformedAlternativeName() {
        String body = new String(document(PRIMARY), StandardCharsets.UTF_8);
        assertThrows(GeneratedCsrHttpCodec.InvalidSan.class, () -> GeneratedCsrHttpCodec.decode(
                body.replace("DNS_NAME", "IP_ADDRESS").getBytes(StandardCharsets.UTF_8), LIMIT));
    }

    private static byte[] document(String keys) {
        return """
                {"version":1,"requestId":"request-1","authorityId":"ca:1","profileId":"leaf",
                "policyCommitment":"%s","subject":"CN=Example",
                "sans":[{"type":"DNS_NAME","value":"example.test"}],"keys":[%s],"passphrase":"%s"}
                """.formatted("1".repeat(64), keys, PASSPHRASE).getBytes(StandardCharsets.UTF_8);
    }
}
