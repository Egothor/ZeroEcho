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
package zeroecho;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.InputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.Security;
import java.util.Arrays;
import java.util.List;
import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

/** End-to-end checks through the same command path as the main entry point. */
class UnifiedCliTest {
    @TempDir
    Path folder;

    @Test
    void discoversEveryLevelWithoutTouchingProvidersOrExternalInputs() throws IOException {
        System.out.println("discoversEveryLevelWithoutTouchingProvidersOrExternalInputs");
        List<String> providers = Arrays.stream(Security.getProviders()).map(p -> p.getName()).toList();
        Result root = call();
        assertHelp(root, "Commands:");
        assertEquals(root.text(), call("-h").text());
        assertEquals(root.text(), call("--help").text());
        String[][] cases = {{"guard", "encrypt"}, {"ksm", "generate"}, {"kem", "decrypt"},
            {"covert", "embed"}, {"tag", "produce"}, {"pki", "credential.issue"}, {"stegano", "extract"}};
        for (String[] path : cases) {
            assertTrue(root.text().contains(path[0]));
            assertHelp(call(path[0]), path[0]);
            assertEquals(call(path[0], "-h").text(), call(path[0], "--help").text());
            assertHelp(call(path), path[1]);
            assertEquals(call(path[0], path[1], "-h").text(), call(path[0], path[1], "--help").text());
        }
        assertHelp(call("-G", "-h"), "guard");
        assertHelp(call("pki", "credential.issue", "--config", "missing.json", "--help"), "--request-id");
        assertHelp(call("pki", "issuer.path.inspect", "--url", "https://127.0.0.1:1",
                "--client-keystore", "missing.p12", "--help"), "--path-id");
        assertHelp(call("pki", "algorithm.binding.list"), "--limit");
        assertHelp(call("pki", "run"), "plan-file");
        assertHelp(call("stegano", "capacity"), "--method");
        assertEquals(providers, Arrays.stream(Security.getProviders()).map(p -> p.getName()).toList());
        System.out.println("...ok");
    }

    @Test
    void rejectsUnknownIncompleteAndConflictingInvocations() throws IOException {
        System.out.println("rejectsUnknownIncompleteAndConflictingInvocations");
        assertEquals(1, call("unknown").status());
        assertEquals(1, call("--bogus").status());
        assertEquals(1, call("guard", "unknown").status());
        assertEquals(1, call("guard", "encrypt", "source", "--decrypt", "other").status());
        assertEquals(1, call("tag", "produce", "--mode", "verify").status());
        assertEquals(1, call("ksm", "generate", "--bogus").status());
        assertEquals(2, call("pki", "unknown").status());
        assertEquals(2, call("pki", "credential.issue", "--url", "https://127.0.0.1:1").status());
        assertEquals(2, call("stegano", "embed", "--method", "spatial-stc").status());
        assertEquals(4, call("stegano", "info", "--method", "unknown").status());
        System.out.println("...ok");
    }

    @Test
    void preservesCanonicalAndLegacyCatalogs() throws IOException {
        System.out.println("preservesCanonicalAndLegacyCatalogs");
        Result keyCatalog = call("ksm", "list-algorithms");
        assertEquals(0, keyCatalog.status(), keyCatalog.error());
        assertFalse(keyCatalog.text().isBlank());
        assertEquals(keyCatalog.text(), call("-K", "--list-algorithms").text());
        assertEquals(keyCatalog.text(), call("--ksm", "--list-algorithms").text());
        Result kemCatalog = call("kem", "list-kems");
        assertEquals(0, kemCatalog.status(), kemCatalog.error());
        assertFalse(kemCatalog.text().isBlank());
        assertEquals(kemCatalog.text(), call("-E", "--list-kems").text());
        assertEquals(kemCatalog.text(), call("--kem", "--list-kems").text());
        System.out.println("...ok");
    }

    @Test
    void routesGuardAndTagAcrossPositionalAndLegacyForms() throws IOException {
        System.out.println("routesGuardAndTagAcrossPositionalAndLegacyForms");
        byte[] binary = {0, 7, (byte) 255, 13, 10, 0};
        Path source = Files.write(folder.resolve("input.bin"), binary);
        Path encrypted = folder.resolve("encrypted.bin");
        Path plain = folder.resolve("plain.bin");
        Result produced = call("guard", "encrypt", source.toString(), "--output", encrypted.toString(),
                "--to-psw", "fixture-password", "--pbkdf2-max", "1000000", "--pbkdf2-hard-max", "1000000");
        assertEquals(0, produced.status(), produced.error());
        Result recovered = call("--guard", "--decrypt", encrypted.toString(), "--output", plain.toString(),
                "--password", "fixture-password", "--pbkdf2-max", "1000000", "--pbkdf2-hard-max", "1000000");
        assertEquals(0, recovered.status(), recovered.error());
        assertArrayEquals(binary, Files.readAllBytes(plain));

        Result tagged = call(binary, "tag", "produce", "--type", "digest", "--alg", "SHA-256",
                "--in", "-", "--out", "-");
        assertEquals(0, tagged.status(), tagged.error());
        assertTrue(tagged.bytes().length > binary.length);
        Result verified = call(tagged.bytes(), "-T", "--mode", "verify", "--type", "digest", "--alg", "SHA-256",
                "--in", "-", "--out", "-");
        assertEquals(0, verified.status(), verified.error());
        assertArrayEquals(binary, verified.bytes());
        System.out.println("...ok");
    }

    @Test
    void routesCovertFileOperationsAndKeepsPkiJson() throws IOException {
        System.out.println("routesCovertFileOperationsAndKeepsPkiJson");
        Path cover = folder.resolve("cover.jpg");
        try (InputStream fixture = getClass().getResourceAsStream("/test.jpg")) {
            Files.copy(java.util.Objects.requireNonNull(fixture), cover);
        }
        byte[] binary = {0, (byte) 144, 22, 7};
        Path payload = Files.write(folder.resolve("payload.bin"), binary);
        Path marked = folder.resolve("marked.jpg");
        Path extracted = folder.resolve("out.bin");
        assertEquals(0, call("covert", "embed", "--jpeg", cover.toString(), "--payload", payload.toString(),
                "--output", marked.toString()).status());
        assertEquals(0, call("-C", "--extract", "--jpeg", marked.toString(), "--output", extracted.toString()).status());
        assertArrayEquals(binary, Files.readAllBytes(extracted));

        Path configuration = Files.writeString(folder.resolve("config.json"), """
                {"version":1,"mode":"local","operatorId":"cli-test","publishers":[],"bindingProviders":[],
                 "store":{"provider":"fs","properties":{"root":"%s"}},
                 "audit":{"provider":"memory","properties":{"size":"64"}}}
                """.formatted(folder.resolve("state").toString().replace('\\', '/')));
        Result local = call("pki", "configuration.validate", "--config", configuration.toString(), "--output", "json");
        assertEquals(0, local.status(), local.error() + local.text());
        assertTrue(local.text().contains("\"status\":\"SUCCEEDED\""));
        assertTrue(local.text().strip().endsWith("}"));
        Result remoteRejected = call("pki", "credential.issue", "--url", "https://127.0.0.1:1", "--output", "json");
        assertEquals(2, remoteRejected.status());
        assertTrue(remoteRejected.text().contains("INVALID_INVOCATION"));
        System.out.println("...ok");
    }

    @Test
    void preservesSteganoBinaryStreamsAndStructuredResults() throws IOException {
        System.out.println("preservesSteganoBinaryStreamsAndStructuredResults");
        BufferedImage image = new BufferedImage(256, 256, BufferedImage.TYPE_INT_RGB);
        ByteArrayOutputStream png = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream stream = new MemoryCacheImageOutputStream(png)) {
            assertTrue(ImageIO.write(image, "PNG", stream));
        }
        Path cover = Files.write(folder.resolve("cover.png"), png.toByteArray());
        byte[] payload = {0, 11, 0, (byte) 255, 10};
        String[] embed = {"embed", "--method", "spatial-stc", "--carrier", cover.toString(), "--payload", "-",
            "--output", "-"};
        String[] extract = {"extract", "--method", "spatial-stc", "--carrier", "-", "--output", "-"};
        Result integrated = call(payload, prefixed(embed));
        assertEquals(0, integrated.status(), integrated.error());
        assertEquals("", integrated.error());
        assertArrayEquals(payload, call(integrated.bytes(), prefixed(extract)).bytes());
        Result list = call("stegano", "list", "--json");
        assertEquals(0, list.status(), list.error());
        assertTrue(list.text().contains("\"id\":\"spatial-stc\""));
        Result inspect = call(integrated.bytes(), "stegano", "inspect", "--carrier", "-", "--json");
        assertEquals(0, inspect.status(), inspect.error());
        assertTrue(inspect.text().contains("\"structurallyValid\":true"));
        System.out.println("...ok");
    }

    private static String[] prefixed(String[] tail) {
        String[] args = new String[tail.length + 1];
        args[0] = "stegano";
        System.arraycopy(tail, 0, args, 1, tail.length);
        return args;
    }

    private static void assertHelp(Result result, String expected) {
        assertEquals(0, result.status(), result.error() + result.text());
        assertEquals("", result.error());
        assertTrue(result.text().contains(expected), result.text());
    }

    private static Result call(String... args) throws IOException {
        return call(new byte[0], args);
    }

    private static Result call(byte[] input, String... args) throws IOException {
        InputStream previousIn = System.in;
        PrintStream previousOut = System.out;
        PrintStream previousErr = System.err;
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ByteArrayOutputStream diagnostic = new ByteArrayOutputStream();
        try (PrintStream stdout = new PrintStream(output, true, StandardCharsets.UTF_8);
             PrintStream stderr = new PrintStream(diagnostic, true, StandardCharsets.UTF_8)) {
            System.setIn(new ByteArrayInputStream(input));
            System.setOut(stdout);
            System.setErr(stderr);
            return new Result(ZeroEcho.mainProcess(args), output.toByteArray(), diagnostic.toString(StandardCharsets.UTF_8));
        } finally {
            System.setIn(previousIn);
            System.setOut(previousOut);
            System.setErr(previousErr);
        }
    }

    private record Result(int status, byte[] bytes, String error) {
        String text() {
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }
}
