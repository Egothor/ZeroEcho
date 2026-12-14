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

import static zeroecho.stegano.cli.CliResults.object;

import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.InvalidPathException;
import java.nio.file.Path;
import java.util.Arrays;
import java.util.EnumSet;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Set;
import zeroecho.ext.integrations.stegano.DwtDctSvdSteganographyMethod;
import zeroecho.ext.integrations.stegano.IdpvoSteganographyMethod;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis;
import zeroecho.ext.integrations.stegano.ImageCarrierAnalysis.Statistic;
import zeroecho.ext.integrations.stegano.ImageFormat;
import zeroecho.ext.integrations.stegano.Sel32SteganographyMethod;
import zeroecho.ext.integrations.stegano.SpatialStcSteganographyMethod;
import zeroecho.ext.integrations.stegano.SteganographyMethod;
import zeroecho.ext.integrations.stegano.UnsupportedCarrierProfileException;

/** Steganography and carrier assessment commands for the ZeroEcho application. */
public final class SteganoCli {
    private SteganoCli() {}

    private enum Method {
        SEL("sel-32", new Sel32SteganographyMethod(), "Opaque 8-bit grayscale PNG", 2, 1024, 1_048_576, 8,
                "Variable by cover", "Keep PNG dimensions and marked samples."),
        IDPVO("i-dpvo", new IdpvoSteganographyMethod(), "Opaque 8-bit grayscale PNG", 3, 1024, 1_048_576, 8,
                "Variable by cover, up to three cycles", "Keep PNG samples and the private idPV chunk after IHDR."),
        W3("w3", new DwtDctSvdSteganographyMethod(), "Opaque 8-bit grayscale or sRGB PNG/JPEG without explicit ICC",
                256, 2560, 3_686_400, 16, "Exactly 16 or 32 bytes",
                "Qualified for tested same-size JPEG recompression. Unrecoverable covers are rejected."),
        SPATIAL("spatial-stc", new SpatialStcSteganographyMethod(), "Opaque 8-bit RGB PNG without ICC or cICP",
                256, 1024, 1_048_576, 16, "0 to min(16384, floor(pixels / 48) - 16) bytes",
                "Preserve PNG samples. JPEG recompression and other sample-changing transforms are outside the profile.");

        final String id;
        final SteganographyMethod codec;
        private final String carrier;
        private final int minAxis;
        private final int maxAxis;
        private final int maxPixels;
        private final int maxEncodedMiB;
        private final String payload;
        private final String channel;

        Method(String id, SteganographyMethod codec, String carrier, int minAxis, int maxAxis, int maxPixels,
                int maxEncodedMiB, String payload, String channel) {
            this.id = id;
            this.codec = codec;
            this.carrier = carrier;
            this.minAxis = minAxis;
            this.maxAxis = maxAxis;
            this.maxPixels = maxPixels;
            this.maxEncodedMiB = maxEncodedMiB;
            this.payload = payload;
            this.channel = channel;
        }

        static Method forId(String id) throws Failure {
            for (Method method : values()) {
                if (method.id.equals(id)) {
                    return method;
                }
            }
            throw new Failure(4, "Unknown production method. Run zeroecho stegano list.");
        }

        Map<String, Object> info() {
            return object("method", id, "name", codec.getMetadata().fullName(), "carrier", carrier, "output", "PNG",
                    "minAxis", minAxis, "maxAxis", maxAxis, "maxPixels", maxPixels,
                    "maxEncodedBytes", maxEncodedMiB * 1024 * 1024, "payload", payload, "channel", channel);
        }
    }

    /**
     * Executes one {@code zeroecho stegano} command and returns control to its caller.
     *
     * <p>File inputs and outputs are managed by the command. The supplied streams
     * remain open. File results are published after the complete result is staged.
     * A downstream failure writing to stdout can leave a partial stream.
     *
     * @param arguments nonnull argument tokens after {@code zeroecho stegano}, possibly empty for help
     * @param stdin nonnull binary input used when an input path is {@code -}
     * @param stdout nonnull destination for the selected text, JSON or binary result
     * @param stderr nonnull destination for diagnostics
     * @return 0 for success or help, 2 for invalid arguments, 3 for I/O failure,
     *         4 for unsupported input or operation, 5 for payload capacity or length rejection,
     *         6 for malformed carrier, 7 for extraction failure, or 8 for an internal failure
     * @throws NullPointerException if a diagnostic is required and {@code stderr} is null
     */
    public static int run(String[] arguments, InputStream stdin, OutputStream stdout, PrintStream stderr) {
        try {
            return execute(CliArguments.parse(arguments), stdin, stdout, stderr);
        } catch (Failure failure) {
            stderr.println(failure.getMessage());
            return failure.status;
        } catch (InvalidPathException failure) {
            stderr.println("An argument is not a valid filesystem path.");
            return 2;
        } catch (IOException | SecurityException failure) {
            stderr.println("Input or output failed. Check paths, permissions and filesystem support.");
            return 3;
        } catch (RuntimeException failure) {
            stderr.println("Unexpected internal failure.");
            return 8;
        }
    }

    private static int execute(CliArguments args, InputStream stdin, OutputStream stdout, PrintStream stderr)
            throws Failure, IOException {
        boolean json = args.has("--json");
        switch (args.command()) {
            case HELP -> print(stdout, help(args.helpFor()));
            case VERSION -> {
                String version = SteganoCli.class.getPackage().getImplementationVersion();
                print(stdout, "zeroecho stegano " + (version == null ? "development" : version) + "\n");
            }
            case LIST -> report(stdout, json, object("methods", Arrays.stream(Method.values())
                    .map(method -> object("id", method.id, "name", method.codec.getMetadata().fullName())).toList()));
            case INFO -> report(stdout, json, Method.forId(args.value("--method")).info());
            case CAPACITY -> report(stdout, json, capacity(args, stdin));
            case EMBED, EXTRACT -> transfer(args, stdin, stdout);
            case INSPECT -> {
                try (InputStream carrier = CliFiles.open(CliFiles.path(args.value("--carrier")), stdin)) {
                    ImageCarrierAnalysis.Structure result = evaluate(() -> ImageCarrierAnalysis.inspect(carrier), false);
                    report(stdout, json, CliResults.structure(result));
                    if (!result.structurallyValid()) {
                        stderr.println("The carrier has structural violations.");
                        return 6;
                    }
                }
            }
            case STATISTICS -> {
                Set<Statistic> selection = features(args.value("--features"));
                try (InputStream carrier = CliFiles.open(CliFiles.path(args.value("--carrier")), stdin)) {
                    report(stdout, json, CliResults.statistics(
                            evaluate(() -> ImageCarrierAnalysis.statistics(carrier, selection), false)));
                }
            }
            case COMPARE -> {
                try (InputStream reference = CliFiles.open(CliFiles.path(args.value("--reference")), stdin);
                     InputStream modified = CliFiles.open(CliFiles.path(args.value("--modified")), stdin)) {
                    report(stdout, json, CliResults.comparison(
                            evaluate(() -> ImageCarrierAnalysis.compare(reference, modified), false)));
                }
            }
        }
        return 0;
    }

    private static Map<String, Object> capacity(CliArguments args, InputStream stdin) throws Failure, IOException {
        Method method = Method.forId(args.value("--method"));
        String carrier = args.value("--carrier");
        if (method == Method.SPATIAL) {
            if (carrier == null) {
                throw new Failure(2, "Spatial STC capacity requires --carrier PATH.");
            }
            try (InputStream input = CliFiles.open(CliFiles.path(carrier), stdin)) {
                SpatialStcSteganographyMethod codec = (SpatialStcSteganographyMethod) method.codec;
                return object("method", method.id, "kind", "exact", "maxPayloadBytes",
                        evaluate(() -> codec.capacity(input), false));
            }
        }
        if (carrier != null) {
            throw new Failure(2, "Only spatial-stc accepts --carrier for capacity.");
        }
        return method == Method.W3 ? object("method", method.id, "kind", "fixed", "payloadSizesBytes", List.of(16, 32))
                : object("method", method.id, "kind", "unsupported", "reason", "Capacity depends on the cover samples.");
    }

    private static void transfer(CliArguments args, InputStream stdin, OutputStream stdout) throws IOException, Failure {
        Method method = Method.forId(args.value("--method"));
        boolean embed = args.command() == CliArguments.Command.EMBED;
        Path carrier = CliFiles.path(args.value("--carrier"));
        Path payload = embed ? CliFiles.path(args.value("--payload")) : null;
        Path output = CliFiles.path(args.value("--output"));
        boolean force = args.has("--force");
        CliFiles.validateDestination(output, force, carrier, payload);
        InputStream completed;
        try (InputStream source = CliFiles.open(carrier, stdin);
             InputStream message = embed ? CliFiles.open(payload, stdin) : InputStream.nullInputStream()) {
            completed = evaluate(() -> embed ? method.codec.embed(source, ImageFormat.PNG, message)
                    : method.codec.extract(source), !embed);
        }
        try (InputStream result = completed) {
            CliFiles.publish(result, output, force, stdout);
        }
    }

    private static Set<Statistic> features(String list) throws Failure {
        if (list == null) {
            return EnumSet.allOf(Statistic.class);
        }
        EnumSet<Statistic> selected = EnumSet.noneOf(Statistic.class);
        for (String name : list.split(",", -1)) {
            try {
                Statistic value = Statistic.valueOf(name.toUpperCase(Locale.ROOT).replace('-', '_'));
                if (!selected.add(value)) {
                    throw new Failure(2, "Duplicate statistics feature. Run help statistics.");
                }
            } catch (IllegalArgumentException failure) {
                throw new Failure(2, "Unknown statistics feature. Run help statistics.");
            }
        }
        return selected;
    }

    private static <T> T evaluate(ImageOperation<T> operation, boolean extracting) throws IOException, Failure {
        try {
            return operation.run();
        } catch (CliFiles.InputFailure failure) {
            throw failure;
        } catch (UnsupportedCarrierProfileException failure) {
            throw new Failure(4, failure.getDiagnostic());
        } catch (IOException failure) {
            throw domainFailure(failure.getMessage(), extracting);
        }
    }

    // Existing codecs expose different checked messages under the same IOException contract.
    private static Failure domainFailure(String message, boolean extracting) {
        String detail = message == null ? "" : message.toLowerCase(Locale.ROOT);
        if (!extracting && (detail.contains("insufficient") || detail.contains("payload exceeds")
                || detail.contains("payload must contain") || detail.startsWith("cover cannot carry"))) {
            String diagnostic = switch (detail) {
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
            return new Failure(5, diagnostic);
        }
        if (detail.startsWith("no png writer") || detail.startsWith("no built-in")
                || detail.contains("reader is available") || detail.contains("writer is available")) {
            return new Failure(8, "A required image provider is unavailable.");
        }
        if ((detail.contains("frame") && detail.startsWith("missing or unsupported"))
                || detail.startsWith("missing supported spatial")
                || detail.startsWith("no valid w3") || detail.startsWith("ambiguous w3")
                || detail.startsWith("missing i-dpvo")) {
            return new Failure(7, "No supported payload could be extracted.");
        }
        if (detail.startsWith("unsupported") || detail.startsWith("explicit jpeg icc")
                || detail.startsWith("dwt-dct-svd requires") || detail.startsWith("image comparison requires")
                || detail.startsWith("i-dpvo requires") || detail.contains("encoded size limit")
                || detail.contains("encoded limit") || detail.contains("inventory limit")
                || detail.contains("scan inspection limit")) {
            String diagnostic = switch (detail) {
                case "carrier exceeds the 16 mib encoded limit",
                        "dwt-dct-svd carrier exceeds its encoded size limit" ->
                        "The encoded carrier exceeds the 16 MiB limit.";
                case "sel-32 png exceeds its encoded size limit", "i-dpvo png exceeds its encoded size limit" ->
                        "The encoded PNG exceeds the 8 MiB limit.";
                case "unsupported carrier signature" ->
                        "The input has neither a PNG nor a JPEG signature.";
                default -> "The carrier or operation is outside the supported profile.";
            };
            return new Failure(4, diagnostic);
        }
        if (!extracting || detail.startsWith("malformed") || detail.contains("invalid png")
                || detail.contains("invalid jpeg") || detail.contains("png chunk")
                || detail.startsWith("png ") || detail.startsWith("incomplete png")
                || detail.startsWith("missing complete png") || detail.startsWith("invalid dwt-dct-svd")
                || detail.startsWith("jpeg ") || detail.startsWith("unexpected jpeg marker")
                || detail.startsWith("unterminated jpeg") || detail.startsWith("missing supported jpeg")) {
            String diagnostic = switch (detail) {
                case "invalid png signature or encoded length" ->
                        "The input has an invalid PNG signature or is too short to contain its header.";
                case "invalid png chunk crc" -> "The PNG contains a chunk with an invalid CRC.";
                case "invalid jpeg image boundaries" -> "The input lacks a valid JPEG start or end marker.";
                case "malformed spatial stc png" ->
                        "The Spatial STC PNG has structural violations or trailing data. Run inspect to see the findings.";
                default -> "The carrier is malformed or inconsistent.";
            };
            return new Failure(6, diagnostic);
        }
        return new Failure(7, "No supported payload could be extracted.");
    }

    private static void report(OutputStream stdout, boolean json, Map<String, Object> fields) throws IOException {
        print(stdout, CliResults.render(fields, json));
    }

    private static void print(OutputStream stdout, String text) throws IOException {
        stdout.write(text.getBytes(StandardCharsets.UTF_8));
        CliFiles.flush(stdout);
    }

    private static String help(CliArguments.Command selected) {
        if (selected == null) {
            StringBuilder output = new StringBuilder("Usage: zeroecho stegano COMMAND [OPTIONS]\n\n");
            for (CliArguments.Command command : CliArguments.Command.values()) {
                output.append("  ").append(command.name).append(' ').append(command.usage);
                if (!command.flag.isEmpty()) {
                    output.append(" [").append(command.flag).append(']');
                }
                output.append('\n');
            }
            return output.append("\nRun zeroecho stegano help COMMAND for details.\n").toString();
        }
        String notes = switch (selected) {
            case LIST -> "Lists the four accepted production methods. --json emits structured method identifiers.";
            case INFO -> "Reports the selected method's carrier limits, payload profile and channel restrictions.";
            case EMBED -> "Writes marked PNG. Use - for one input or binary stdout. --force replaces an existing file.";
            case EXTRACT -> "Writes opaque bytes. Use - for one input or binary stdout. --force replaces an existing file.";
            case CAPACITY -> "Spatial STC requires a carrier. W3 lists fixed byte sizes. RDH estimation is unsupported.";
            case INSPECT -> "Inventories PNG or JPEG structure. A malformed recognized report is emitted with exit 6.";
            case STATISTICS -> "Features: histogram,moments,entropy,horizontal-correlation,lsb-pairs. Default: all.";
            case COMPARE -> "Compares aligned decoded samples. JSON uses null PSNR with identical=true for equal samples.";
            case HELP -> "Shows general or command-specific usage.";
            case VERSION -> "Reports the distribution build version.";
        };
        String flag = selected.flag.isEmpty() ? "" : " [" + selected.flag + "]";
        return "Usage: zeroecho stegano " + selected.name + " " + selected.usage + flag + "\n\n" + notes + "\n";
    }

    @FunctionalInterface
    private interface ImageOperation<T> {
        T run() throws IOException;
    }

    static final class Failure extends Exception {
        private static final long serialVersionUID = 1L;
        final int status;

        Failure(int status, String message) {
            super(message);
            this.status = status;
        }
    }
}
