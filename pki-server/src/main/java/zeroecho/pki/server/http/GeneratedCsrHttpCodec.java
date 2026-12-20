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

import java.net.InetAddress;
import java.net.URI;
import java.nio.charset.StandardCharsets;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HashSet;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.application.PkiOperationValue;
import zeroecho.pkix.GeneralName;

/** Strict transport parsing for a single generated certificate request. */
final class GeneratedCsrHttpCodec {
    private static final Set<String> REQUEST_FIELDS = Set.of("version", "requestId", "authorityId", "profileId",
            "policyCommitment", "subject", "sans", "keys", "passphrase");
    private static final Set<String> KEY_FIELDS = Set.of("role", "algorithm", "signature", "parameters");
    private static final Set<String> SAN_FIELDS = Set.of("type", "value");
    private static final int MAXIMUM_BODY_BYTES = 48_000;
    private static final int MAXIMUM_SANS = 64;
    private static final int MAXIMUM_PARAMETERS = 16;

    private GeneratedCsrHttpCodec() { }

    /* default */ record Key(String role, String algorithm, String signature, Map<String, Object> parameters) { }

    /** A well-framed request supplied an invalid X.500 subject name. */
    /* default */ static final class InvalidSubject extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private InvalidSubject() { super("Invalid generated CSR subject"); }
    }

    /** A subject alternative name is malformed or exceeds the supported bounds. */
    /* default */ static final class InvalidSan extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private InvalidSan() { super("Invalid generated CSR alternative name"); }
    }

    /** The passphrase does not meet the encrypted key export requirements. */
    /* default */ static final class InvalidPassphrase extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private InvalidPassphrase() { super("Invalid generated CSR export passphrase"); }
    }

    /**
     * Parsed request with local ownership of the mutable export passphrase.
     * Its string representation must never expose the passphrase.
     */
    /* default */ record Submission(String requestId, PkiId authorityId, String profileId, String policyCommitment,
            X500Principal subject, List<GeneralName> sans, List<Key> keys, char[] passphrase) implements AutoCloseable {
        @Override public String toString() { return "GeneratedCsrSubmission"; }

        @Override public void close() { Arrays.fill(passphrase, '\0'); }
    }

    /**
     * Parses a bounded version-one document. The caller must erase its input buffer and close the result.
     * @param encoded exact JSON request bytes
     * @param listenerMaximumBytes maximum bytes permitted by the listener
     * @return validated wire values, including the caller-owned temporary export passphrase
     * @throws IllegalArgumentException if the envelope or an input value is malformed
     */
    /* default */ static Submission decode(byte[] encoded, int listenerMaximumBytes) {
        Map<String, PkiOperationValue> fields = fields(StrictJson.parse(encoded,
                Math.min(MAXIMUM_BODY_BYTES, listenerMaximumBytes)), REQUEST_FIELDS);
        if (!(fields.get("version") instanceof PkiOperationValue.IntegerValue version) || version.value() != 1L) {
            throw invalid();
        }
        String id = identity(fields.get("requestId"));
        PkiId authority = new PkiId(identity(fields.get("authorityId")));
        String profile = text(fields.get("profileId"), 128);
        if (profile.isBlank()) { throw invalid(); }
        String commitment = text(fields.get("policyCommitment"), 64);
        if (!commitment.matches("[0-9a-f]{64}")) { throw invalid(); }
        String subjectText = text(fields.get("subject"), 2048);
        X500Principal subject;
        try {
            subject = new X500Principal(subjectText);
        } catch (IllegalArgumentException invalid) {
            throw new InvalidSubject(); // NOPMD PreserveStackTrace - Untrusted request data must not be echoed via parser causes.
        }
        List<GeneralName> sans;
        try {
            sans = list(fields.get("sans"), MAXIMUM_SANS).stream().map(GeneratedCsrHttpCodec::san).toList();
        } catch (IllegalArgumentException invalid) {
            throw new InvalidSan(); // NOPMD PreserveStackTrace - Untrusted request data must not be echoed via parser causes.
        }
        List<Key> keys = keys(fields.get("keys"));
        String passphrase = passphrase(fields.get("passphrase"));
        return new Submission(id, authority, profile, commitment, subject, sans, keys, passphrase.toCharArray());
    }

    private static List<Key> keys(PkiOperationValue value) {
        List<Key> keys = new ArrayList<>();
        Set<String> roles = new HashSet<>();
        for (PkiOperationValue item : list(value, 2)) {
            Key key = key(item);
            if (!roles.add(key.role())) { throw invalid(); }
            keys.add(key);
        }
        if (!roles.contains("primary")) { throw invalid(); }
        return List.copyOf(keys);
    }

    private static String passphrase(PkiOperationValue value) {
        String passphrase;
        try {
            passphrase = text(value, 1024);
        } catch (IllegalArgumentException invalid) {
            throw new InvalidPassphrase(); // NOPMD PreserveStackTrace - Untrusted request data must not be echoed via parser causes.
        }
        if (passphrase.codePointCount(0, passphrase.length()) < 16
                || passphrase.codePoints().allMatch(Character::isDigit) || passphrase.indexOf('\0') >= 0) {
            throw new InvalidPassphrase();
        }
        return passphrase;
    }

    private static Key key(PkiOperationValue value) {
        Map<String, PkiOperationValue> fields = fields(value, KEY_FIELDS);
        String role = text(fields.get("role"), 16);
        if (!"primary".equals(role) && !"alternative".equals(role)) { throw invalid(); }
        if (!(fields.get("parameters") instanceof PkiOperationValue.ObjectValue parameters)
                || parameters.fields().size() > MAXIMUM_PARAMETERS) {
            throw invalid();
        }
        Map<String, Object> decoded = new LinkedHashMap<>();
        parameters.fields().forEach((name, parameter) -> decoded.put(identity(new PkiOperationValue.Text(name)),
                switch (parameter) {
                    case PkiOperationValue.IntegerValue integer -> {
                        if (integer.value() < Integer.MIN_VALUE || integer.value() > Integer.MAX_VALUE) { throw invalid(); }
                        yield (int) integer.value();
                    }
                    case PkiOperationValue.BooleanValue bool -> bool.value();
                    case PkiOperationValue.Text choice -> text(choice, 512);
                    default -> throw invalid();
                }));
        return new Key(role, identity(fields.get("algorithm")), identity(fields.get("signature")), Map.copyOf(decoded));
    }

    private static GeneralName san(PkiOperationValue value) {
        Map<String, PkiOperationValue> fields = fields(value, SAN_FIELDS);
        String name = text(fields.get("value"), 1024);
        if (name.isBlank() || !StandardCharsets.US_ASCII.newEncoder().canEncode(name)
                || name.codePoints().anyMatch(Character::isISOControl)) {
            throw invalid();
        }
        return switch (text(fields.get("type"), 32)) {
            case "DNS_NAME" -> new GeneralName.DnsName(name);
            case "IP_ADDRESS" -> new GeneralName.IpAddress(InetAddress.ofLiteral(name).getHostAddress());
            case "RFC822_NAME" -> new GeneralName.Rfc822Name(name);
            case "URI" -> {
                if (!URI.create(name).isAbsolute()) { throw invalid(); }
                yield new GeneralName.UniformResourceIdentifier(name);
            }
            default -> throw invalid();
        };
    }

    private static List<PkiOperationValue> list(PkiOperationValue value, int maximum) {
        if (value instanceof PkiOperationValue.ListValue array && array.values().size() <= maximum) {
            return array.values();
        }
        throw invalid();
    }

    private static Map<String, PkiOperationValue> fields(PkiOperationValue value, Set<String> exact) {
        if (value instanceof PkiOperationValue.ObjectValue object && object.fields().keySet().equals(exact)) {
            return object.fields();
        }
        throw invalid();
    }

    private static String text(PkiOperationValue value, int maximum) {
        if (value instanceof PkiOperationValue.Text text && text.value().getBytes(StandardCharsets.UTF_8).length <= maximum) {
            return text.value();
        }
        throw invalid();
    }

    private static String identity(PkiOperationValue value) {
        String id = text(value, 128);
        if (!id.matches("[A-Za-z0-9][A-Za-z0-9._:+-]{0,127}")) { throw invalid(); }
        return id;
    }

    private static IllegalArgumentException invalid() { return new IllegalArgumentException("Invalid generated CSR request"); }
}
