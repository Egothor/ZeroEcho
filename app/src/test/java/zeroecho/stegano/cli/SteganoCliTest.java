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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.awt.image.BufferedImage;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.List;
import javax.imageio.ImageIO;
import javax.imageio.stream.MemoryCacheImageOutputStream;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class SteganoCliTest {
    @TempDir
    Path folder;

    @Test
    void rendersHierarchicalHelpForTheIntegratedCommand() {
        System.out.println("rendersHierarchicalHelpForTheIntegratedCommand");
        assertEquals(0, run(new byte[0], "-h").status());
        assertEquals(0, run(new byte[0], "embed").status());
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
        try (PrintStream error = new PrintStream(diagnostics, true, StandardCharsets.UTF_8)) {
            assertEquals(0, SteganoCli.run(new String[]{"embed", "-h"},
                    new ByteArrayInputStream(new byte[0]), output, error));
        }
        assertTrue(output.toString(StandardCharsets.UTF_8).contains("Usage: zeroecho stegano embed"));
        assertEquals(0, diagnostics.size());
        System.out.println("...ok");
    }

    @Test
    void discoversProductionMethodsAndExplainsCommands() {
        System.out.println("discoversProductionMethodsAndExplainsCommands");
        Result list = run(new byte[0], "list", "--json");
        assertEquals(0, list.status);
        for (String id : List.of("sel-32", "i-dpvo", "w3", "spatial-stc")) {
            assertTrue(list.text().contains("\"id\":\"" + id + "\""));
            assertEquals(0, run(new byte[0], "info", "--method", id, "--json").status);
        }
        assertFalse(list.text().contains("prototype"));
        assertTrue(run(new byte[0], "help", "embed").text().contains("--output PATH"));
        assertTrue(run(new byte[0], "version").text().startsWith("zeroecho stegano "));
        assertEquals(4, run(new byte[0], "info", "--method", "dPVO").status);
        assertEquals(2, run(new byte[0], "help", "unknown").status);
        assertEquals(2, run(new byte[0], "extract", "--method", "w3", "--carrier").status);
        assertEquals(2, run(new byte[0], "info", "--method", "w3", "--json", "--json").status);
        assertEquals(2, run(new byte[0], "embed", "--method", "spatial-stc", "--carrier", "-", "--payload", "-",
                "--output", "-").status);
        System.out.println("...ok");
    }

    @Test
    void roundTripsAllFourMethodsThroughCommandExecution() throws IOException {
        System.out.println("roundTripsAllFourMethodsThroughCommandExecution");
        Path payload = folder.resolve("payload.bin");
        byte[] binary = {0, 1, (byte) 255, 13, 10, 4, 0, (byte) 201, 77, 51, 61, 0, 111, 34, 41, 12};
        Files.write(payload, binary);
        for (String method : List.of("sel-32", "i-dpvo", "w3", "spatial-stc")) {
            Path cover = folder.resolve(method + "-cover.png");
            Path marked = folder.resolve(method + "-marked.png");
            Path result = folder.resolve(method + "-result.bin");
            Files.write(cover, png("spatial-stc".equals(method), "w3".equals(method)));
            Result embedded = run(new byte[0], "embed", "--method", method, "--carrier", cover.toString(),
                    "--payload", payload.toString(), "--output", marked.toString());
            assertEquals(0, embedded.status, embedded::diagnostics);
            assertEquals("", embedded.text());
            Result extracted = run(new byte[0], "extract", "--method", method, "--carrier", marked.toString(),
                    "--output", result.toString());
            assertEquals(0, extracted.status, extracted::diagnostics);
            assertArrayEquals(binary, Files.readAllBytes(result));
        }
        System.out.println("...ok");
    }

    @Test
    void supportsBinaryStreamingAndDoesNotMixDiagnostics() throws IOException {
        System.out.println("supportsBinaryStreamingAndDoesNotMixDiagnostics");
        Path carrier = folder.resolve("cover.png");
        Files.write(carrier, png(true, false));
        byte[] payload = {0, (byte) 255, 10, 0, 99};
        Result marked = run(payload, "embed", "--method", "spatial-stc", "--carrier", carrier.toString(),
                "--payload", "-", "--output", "-");
        assertEquals(0, marked.status, marked::diagnostics);
        assertEquals("", marked.diagnostics());
        assertEquals(137, Byte.toUnsignedInt(marked.bytes[0]));
        Result extracted = run(marked.bytes, "extract", "--method", "spatial-stc", "--carrier", "-", "--output", "-");
        assertEquals(0, extracted.status, extracted::diagnostics);
        assertArrayEquals(payload, extracted.bytes);
        assertEquals("", extracted.diagnostics());
        System.out.println("...ok");
    }

    @Test
    void rejectsMalformedInvalidAndInsufficientInputsWithoutPublishing() throws IOException {
        System.out.println("rejectsMalformedInvalidAndInsufficientInputsWithoutPublishing");
        Path marked = folder.resolve("marked.png");
        Path cover = folder.resolve("cover.png");
        Path output = folder.resolve("out.bin");
        byte[] rgb = png(true, false);
        Files.write(cover, rgb);
        String[] embed = {"embed", "--method", "spatial-stc", "--carrier", cover.toString(), "--payload", "-",
                "--output", marked.toString()};
        String[] extract = {"extract", "--method", "spatial-stc", "--carrier", cover.toString(),
                "--output", output.toString()};
        byte[] overCapacity = new byte[1500];
        Arrays.fill(overCapacity, (byte) 'Q');
        Result failure = run(overCapacity, embed);
        assertEquals(5, failure.status);
        assertTrue(failure.diagnostics().contains("Run capacity"), failure::diagnostics);
        assertFalse(failure.diagnostics().contains("QQQ"));
        assertEquals("", failure.text());
        assertFalse(Files.exists(marked));
        assertEquals(7, run(new byte[0], extract).status);
        assertFalse(Files.exists(output));
        Files.write(cover, Arrays.copyOf(rgb, rgb.length - 7));
        assertEquals(6, run(new byte[]{1}, embed).status);
        assertEquals(6, run(new byte[0], extract).status);
        Result malformed = run(new byte[0], "inspect", "--carrier", cover.toString(), "--json");
        assertEquals(6, malformed.status);
        assertTrue(malformed.text().contains("\"structurallyValid\":false"));
        Files.write(cover, png(false, false));
        assertEquals(4, run(new byte[]{1}, embed).status);
        Files.delete(cover);
        assertEquals(3, run(new byte[]{1}, embed).status);
        assertFalse(Files.exists(marked));
        System.out.println("...ok");
    }

    @Test
    void explainsUnsupportedCarriersForEveryMethod() throws IOException {
        System.out.println("explainsUnsupportedCarriersForEveryMethod");
        Path cover = folder.resolve("profile.png");
        Path marked = folder.resolve("marked.png");

        BufferedImage alpha = new BufferedImage(256, 256, BufferedImage.TYPE_INT_ARGB);
        assertTrue(ImageIO.write(alpha, "PNG", cover.toFile()));
        for (String method : List.of("sel-32", "i-dpvo", "w3", "spatial-stc")) {
            assertProfileFailure(cover, marked, method, "alpha channel");
        }

        Files.write(cover, png(true, false));
        for (String method : List.of("sel-32", "i-dpvo")) {
            assertProfileFailure(cover, marked, method, "grayscale");
        }
        Files.write(cover, png(false, false));
        assertProfileFailure(cover, marked, "spatial-stc", "grayscale");

        BufferedImage indexed = new BufferedImage(256, 256, BufferedImage.TYPE_BYTE_INDEXED);
        assertTrue(ImageIO.write(indexed, "PNG", cover.toFile()));
        for (String method : List.of("sel-32", "i-dpvo", "w3", "spatial-stc")) {
            assertProfileFailure(cover, marked, method, "indexed color palette");
        }

        BufferedImage deep = new BufferedImage(256, 256, BufferedImage.TYPE_USHORT_GRAY);
        assertTrue(ImageIO.write(deep, "PNG", cover.toFile()));
        for (String method : List.of("sel-32", "i-dpvo", "w3", "spatial-stc")) {
            assertProfileFailure(cover, marked, method, "16-bit");
        }

        BufferedImage narrow = new BufferedImage(255, 256, BufferedImage.TYPE_INT_RGB);
        assertTrue(ImageIO.write(narrow, "PNG", cover.toFile()));
        for (String method : List.of("w3", "spatial-stc")) {
            assertProfileFailure(cover, marked, method, "255 × 256");
        }
        System.out.println("...ok");
    }

    private static void assertProfileFailure(Path cover, Path marked, String method, String issue) {
        Result result = run("sensitive-binary".getBytes(StandardCharsets.UTF_8), "embed", "--method", method,
                "--carrier", cover.toString(), "--payload", "-", "--output", marked.toString());
        assertEquals(4, result.status, result::diagnostics);
        assertTrue(result.diagnostics().contains(issue), result::diagnostics);
        assertFalse(result.diagnostics().contains("sensitive-binary"));
        assertEquals("", result.text());
        assertFalse(Files.exists(marked));
    }

    @Test
    void explainsW3PayloadLengthWithoutPublishing() throws IOException {
        System.out.println("explainsW3PayloadLengthWithoutPublishing");
        Path cover = folder.resolve("w3.png");
        Path marked = folder.resolve("marked.png");
        Files.write(cover, png(false, true));
        for (int length : new int[]{15, 33}) {
            Result result = run(new byte[length], "embed", "--method", "w3", "--carrier", cover.toString(),
                    "--payload", "-", "--output", marked.toString());
            assertEquals(5, result.status, result::diagnostics);
            assertTrue(result.diagnostics().contains("exactly 16 or 32 bytes"), result::diagnostics);
            assertEquals("", result.text());
            assertFalse(Files.exists(marked));
        }
        System.out.println("...ok");
    }

    @Test
    void publishesOnlyWithExplicitOverwriteAndRejectsInputAlias() throws IOException {
        System.out.println("publishesOnlyWithExplicitOverwriteAndRejectsInputAlias");
        Path carrier = folder.resolve("cover.png");
        Path output = folder.resolve("out.png");
        byte[] original = png(true, false);
        Files.write(carrier, original);
        byte[] previous = {7, 8, 9};
        Files.write(output, previous);
        String[] replace = {"embed", "--method", "spatial-stc", "--carrier", carrier.toString(), "--payload", "-",
                "--output", output.toString(), "--force"};
        assertEquals(3, run(new byte[]{4}, Arrays.copyOf(replace, replace.length - 1)).status);
        assertArrayEquals(previous, Files.readAllBytes(output));
        assertEquals(5, run(new byte[1500], replace).status);
        assertArrayEquals(previous, Files.readAllBytes(output));
        String[] alias = replace.clone();
        alias[alias.length - 2] = carrier.toString();
        assertEquals(3, run(new byte[]{4}, alias).status);
        assertArrayEquals(original, Files.readAllBytes(carrier));
        assertEquals(0, run(new byte[]{4}, replace).status);
        assertArrayEquals(new byte[]{4}, run(new byte[0], "extract", "--method", "spatial-stc",
                "--carrier", output.toString(), "--output", "-").bytes);
        try (java.util.stream.Stream<Path> paths = Files.list(folder)) {
            assertFalse(paths.anyMatch(path -> path.getFileName().toString().startsWith(".zeroecho-")));
        }
        System.out.println("...ok");
    }

    @Test
    void distinguishesCapacityProfilesAndRendersStructuredAnalysis() throws IOException {
        System.out.println("distinguishesCapacityProfilesAndRendersStructuredAnalysis");
        Path cover = folder.resolve("cover.png");
        byte[] rgb = png(true, false);
        Files.write(cover, rgb);
        assertEquals("{\"method\":\"spatial-stc\",\"kind\":\"exact\",\"maxPayloadBytes\":1349}\n",
                run(rgb, "capacity", "--method", "spatial-stc", "--carrier", "-", "--json").text());
        assertEquals("{\"method\":\"w3\",\"kind\":\"fixed\",\"payloadSizesBytes\":[16,32]}\n",
                run(new byte[0], "capacity", "--method", "w3", "--json").text());
        assertTrue(run(new byte[0], "capacity", "--method", "sel-32", "--json").text().contains("\"unsupported\""));
        Result inspect = run(rgb, "inspect", "--carrier", "-", "--json");
        assertEquals(0, inspect.status, inspect::diagnostics);
        assertTrue(inspect.text().contains("\"identifier\":\"IHDR\""));
        Result stats = run(rgb, "statistics", "--carrier", "-", "--features", "entropy,moments", "--json");
        assertEquals(0, stats.status, stats::diagnostics);
        assertTrue(stats.text().contains("\"histogram\":null"));
        assertTrue(stats.text().contains("\"moments\":{"));
        Result compare = run(rgb, "compare", "--reference", cover.toString(), "--modified", "-", "--json");
        assertEquals(0, compare.status, compare::diagnostics);
        assertTrue(compare.text().contains("\"psnrDb\":null,\"identical\":true"));
        assertEquals(2, run(rgb, "statistics", "--carrier", "-", "--features", "unknown").status);
        System.out.println("...ok");
    }

    private static Result run(byte[] input, String... args) {
        ByteArrayOutputStream output = new ByteArrayOutputStream();
        ByteArrayOutputStream diagnostics = new ByteArrayOutputStream();
        try (PrintStream error = new PrintStream(diagnostics, true, StandardCharsets.UTF_8)) {
            int status = SteganoCli.run(args, new ByteArrayInputStream(input), output, error);
            return new Result(status, output.toByteArray(), diagnostics.toString(StandardCharsets.UTF_8));
        }
    }

    private static byte[] png(boolean rgb, boolean w3) throws IOException {
        BufferedImage image = new BufferedImage(256, 256, rgb ? BufferedImage.TYPE_INT_RGB : BufferedImage.TYPE_BYTE_GRAY);
        for (int y = 0; y < 256; y++) {
            for (int x = 0; x < 256; x++) {
                int level = w3 ? 45 + (3 * x + 5 * y) % 161 : 120 + (x + y) / 64;
                if (rgb) {
                    image.setRGB(x, y, (level << 16) | (level << 8) | ((x + y) & 255));
                } else {
                    image.getRaster().setSample(x, y, 0, level);
                }
            }
        }
        ByteArrayOutputStream bytes = new ByteArrayOutputStream();
        try (MemoryCacheImageOutputStream stream = new MemoryCacheImageOutputStream(bytes)) {
            assertTrue(ImageIO.write(image, "PNG", stream));
        }
        return bytes.toByteArray();
    }

    private record Result(int status, byte[] bytes, String diagnostics) {
        String text() {
            return new String(bytes, StandardCharsets.UTF_8);
        }
    }
}
