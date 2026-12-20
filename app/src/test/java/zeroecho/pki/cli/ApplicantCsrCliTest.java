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

package zeroecho.pki.cli;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.junit.jupiter.api.Assumptions.assumeTrue;

import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.Map;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import zeroecho.pkix.Pkix;
import zeroecho.pkix.csr.CertificationRequest;

/** Exercises scripting-facing CSR generation and fail-closed output handling. */
class ApplicantCsrCliTest {
    private static final String PASSWORD = "private applicant passphrase for test";
    private static final Map<String, String> ENVIRONMENT = Map.of("ZEROECHO_CSR_PASSWORD", PASSWORD);

    @TempDir Path directory;

    @Test
    void generatesClassicalAndPostQuantumRequestsWithPrivateFilePermissions() throws Exception {
        assumeTrue(Files.getFileStore(directory).supportsFileAttributeView("posix"));
        Path classical = directory.resolve("classical");
        Path pqc = directory.resolve("pqc");
        Invocation first = invoke(ENVIRONMENT, "--algorithm", "ECDSA", "--signature", "SHA384WITHECDSA",
                "--parameters-json", "{\"curve\":\"secp384r1\"}", "--subject", "CN=Service",
                "--dns", "example.internal", "--ip", "127.0.0.1", "--output-dir", classical.toString());
        assertGenerated(classical, first);
        Invocation second = invoke(ENVIRONMENT, "--algorithm", "ML-DSA-87", "--signature", "ML-DSA-87",
                "--subject", "CN=Service", "--dns", "example.internal", "--output-dir", pqc.toString());
        assertGenerated(pqc, second);
    }

    private static void assertGenerated(Path destination, Invocation result) throws Exception {
        assertEquals(0, result.status(), result.stderr());
        assertTrue(result.stdout().contains("request.der"));
        assertFalse(result.stdout().contains(PASSWORD));
        assertEquals(PosixFilePermissions.fromString("rwx------"), Files.getPosixFilePermissions(destination));
        for (String filename : new String[] {"private-key.pem", "request.der", "request.pem"}) {
            assertEquals(PosixFilePermissions.fromString("rw-------"),
                    Files.getPosixFilePermissions(destination.resolve(filename)));
        }
        assertTrue(Files.readString(destination.resolve("private-key.pem"))
                .startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        assertTrue(Files.readString(destination.resolve("request.pem"))
                .startsWith("-----BEGIN CERTIFICATE REQUEST-----"));
        CertificationRequest request = Pkix.parseCertificationRequest(Files.readAllBytes(destination.resolve("request.der")));
        assertEquals(new X500Principal("CN=Service"), request.subject());
        assertTrue(request.verifySelfSignature());
    }

    @Test
    void rejectsExistingDestinationMissingPasswordAndMalformedParameters() throws Exception {
        Path existing = Files.createDirectory(directory.resolve("existing"));
        assertEquals(2, invoke(ENVIRONMENT, "--algorithm", "Ed25519", "--signature", "Ed25519", "--subject",
                "CN=Service", "--output-dir", existing.toString()).status());
        try (var files = Files.list(existing)) {
            assertEquals(0L, files.count());
        }
        Path missing = directory.resolve("new");
        Invocation noPassword = invoke(Map.of(), "--algorithm", "Ed25519", "--signature", "Ed25519",
                "--subject", "CN=Service", "--output-dir", missing.toString());
        assertEquals(2, noPassword.status());
        assertTrue(noPassword.stderr().contains("ZEROECHO_CSR_PASSWORD"));
        Invocation invalid = invoke(ENVIRONMENT, "--algorithm", "Ed25519", "--signature", "Ed25519",
                "--parameters-json", "{\"x\":{}}", "--subject", "CN=Service", "--output-dir", missing.toString());
        assertEquals(2, invalid.status());
        assertFalse(invalid.stderr().contains(PASSWORD));
        assertFalse(Files.exists(missing));
    }

    @Test
    void capabilitiesDoesNotRequireSecrets() {
        Invocation result = invoke(Map.of(), "--capabilities");
        assertEquals(0, result.status(), result.stderr());
        assertTrue(result.stdout().contains("ML-DSA-87"));
        assertTrue(result.stdout().contains("ECDSA"));
        assertTrue(result.stdout().contains("publicExponent"));
    }

    private static Invocation invoke(Map<String, String> environment, String... arguments) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ByteArrayOutputStream diagnostic = new ByteArrayOutputStream();
        try (PrintStream stdout = new PrintStream(output, true, StandardCharsets.UTF_8);
                PrintStream stderr = new PrintStream(diagnostic, true, StandardCharsets.UTF_8)) {
            int code = ApplicantCsrCli.execute(arguments, environment, stdout, stderr);
            return new Invocation(code, output.toString(StandardCharsets.UTF_8),
                    diagnostic.toString(StandardCharsets.UTF_8));
        }
    }

    private record Invocation(int status, String stdout, String stderr) { }
}
