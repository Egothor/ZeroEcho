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

package zeroecho.pki.server;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.api.parallel.ResourceLock;
import org.junit.jupiter.api.parallel.Resources;

/** Verifies the production CLI's actionable, bounded configuration rejection diagnostics. */
@ResourceLock(Resources.SYSTEM_ERR)
class PkiServerMainDiagnosticTest {
    @TempDir
    Path directory;

    /** Verifies the exact missing file is identified before any listener starts. */
    @Test
    void missingFileReportsPath() {
        Path missing = directory.resolve("missing.json");
        String diagnostic = reject(missing);
        assertTrue(diagnostic.contains("Configuration file does not exist"), diagnostic);
        assertTrue(diagnostic.contains("missing.json"), diagnostic);
    }

    /** Verifies a missing required field and its nested location are reported. */
    @Test
    void missingNestedFieldReportsLocation() throws IOException {
        String document = example().replace("\"port\": 8443,", "");
        String diagnostic = reject(write(document));
        assertTrue(diagnostic.contains("$.listener.port: required field is missing"), diagnostic);
    }

    /** Verifies an unknown key reports the relevant schema field and never its value. */
    @Test
    void unknownFieldReportsKeyWithoutValue() throws IOException {
        String document = example().replace("\"port\": 8443,", "\"porrt\": \"must-not-log-this\",");
        String diagnostic = reject(write(document));
        assertTrue(diagnostic.contains("$.listener.porrt: unknown field"), diagnostic);
        assertFalse(diagnostic.contains("must-not-log-this"), diagnostic);
    }

    /** Verifies wrong typed and overflowing numbers produce input errors at the same field. */
    @Test
    void invalidIntegerReportsFieldAndExpectedType() throws IOException {
        String document = example();
        String wrongType = reject(write(document.replace("\"port\": 8443", "\"port\": \"bad-value\"")));
        assertTrue(wrongType.contains("$.listener.port: must be a JSON integer"), wrongType);
        assertFalse(wrongType.contains("bad-value"), wrongType);
        String overflow = reject(write(document.replace("\"port\": 8443", "\"port\": 2147483648")));
        assertTrue(overflow.contains("$.listener.port: integer is outside the 32-bit range"), overflow);
    }

    /** Verifies indexed mappings and incorrect enum values are diagnosed without echoing input. */
    @Test
    void mappingArrayAndEnumReportExactLocation() throws IOException {
        String document = example();
        String mapping = reject(write(document.replaceFirst("\"principalId\": \"bootstrap-admin\"", "\"principalId\": false")));
        assertTrue(mapping.contains("$.authentication.directClientMappings[0].principalId: must be a JSON string"), mapping);
        String badMode = reject(write(document.replaceFirst("DIRECT_MTLS", "private-value-not-for-logging")));
        assertTrue(badMode.contains("$.authentication.mode: must be one of"), badMode);
        assertFalse(badMode.contains("private-value-not-for-logging"), badMode);
    }

    /** Verifies invalid and duplicate string-array items identify their indices without values. */
    @Test
    void stringArrayErrorsReportIndices() throws IOException {
        String document = example();
        String wrongType = reject(write(document.replace("\"eligibleApprovers\": [\"bootstrap-approver\"]",
                "\"eligibleApprovers\": [false]")));
        assertTrue(wrongType.contains("$.realm.approvalPolicy.eligibleApprovers[0]: must be a JSON string"), wrongType);
        String duplicate = reject(write(document.replace("\"eligibleApprovers\": [\"bootstrap-approver\"]",
                "\"eligibleApprovers\": [\"bootstrap-approver\",\"bootstrap-approver\"]")));
        assertTrue(duplicate.contains("$.realm.approvalPolicy.eligibleApprovers[1]: duplicate string value"), duplicate);
    }

    /** Verifies malformed JSON identifies a parser location without disclosing the source text. */
    @Test
    void malformedJsonReportsLocation() throws IOException {
        String diagnostic = reject(write("{\n  \"private\": secret-not-for-logging\n}"));
        assertTrue(diagnostic.contains("Invalid JSON near line 2, column"), diagnostic);
        assertFalse(diagnostic.contains("secret-not-for-logging"), diagnostic);
    }

    /** Verifies strict framing and unsupported JSON values state the actual rejection reason. */
    @Test
    void strictJsonRejectionsReportReason() throws IOException {
        String bom = reject(write("\uFEFF{}"));
        assertTrue(bom.contains("UTF-8 byte-order mark is not permitted"), bom);
        String whitespace = reject(write(" \n "));
        assertTrue(whitespace.contains("document contains no JSON value"), whitespace);
        String trailing = reject(write("{} {}"));
        assertTrue(trailing.contains("additional JSON value after the root value"), trailing);
        String unsupported = reject(write("{\"version\": null}"));
        assertTrue(unsupported.contains("unsupported JSON token VALUE_NULL"), unsupported);
    }

    /** Verifies policy commitment mismatch reports both configuration fields. */
    @Test
    void approvalCommitmentMismatchReportsPolicy() throws IOException {
        String document = example().replaceFirst("(\"approvalCommitment\"\\s*:\\s*)\"[0-9a-f]{64}\"",
                "$1\"" + "0".repeat(64) + "\"");
        String diagnostic = reject(write(document));
        assertTrue(diagnostic.contains("$.realm.approvalCommitment: does not match realm.approvalPolicy"), diagnostic);
    }

    /** Verifies a supported configuration remains valid without opening its runtime resources. */
    @Test
    void validConfigurationStillSucceeds() throws IOException {
        assertEquals(0, PkiServerMain.run("--validate-config", "--config", write(example()).toString()));
    }

    private String example() throws IOException {
        return Files.readString(Path.of(System.getProperty("configurationExamples.repository"))
                .resolve("documentation/examples/configuration/pki-server-loopback-example.json"));
    }

    private Path write(String document) throws IOException {
        return Files.writeString(directory.resolve("config.json"), document);
    }

    private static String reject(Path path) {
        ByteArrayOutputStream captured = new ByteArrayOutputStream();
        PrintStream previous = System.err;
        try (PrintStream diagnostics = new PrintStream(captured, true, StandardCharsets.UTF_8)) {
            System.setErr(diagnostics);
            assertEquals(2, PkiServerMain.run("--validate-config", "--config", path.toString()));
        } finally {
            System.setErr(previous);
        }
        return captured.toString(StandardCharsets.UTF_8);
    }
}
