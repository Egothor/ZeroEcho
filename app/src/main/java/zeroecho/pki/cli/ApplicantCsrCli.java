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

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.PrintStream;
import java.net.URI;
import java.nio.ByteBuffer;
import java.nio.channels.SeekableByteChannel;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.nio.file.StandardOpenOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.security.GeneralSecurityException;
import java.security.SecureRandom;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import tools.jackson.core.JsonGenerator;
import tools.jackson.core.ObjectWriteContext;
import tools.jackson.core.json.JsonFactory;
import zeroecho.pki.application.PkiOperationValue;
import zeroecho.pkix.CertificationRequestException;
import zeroecho.pkix.GeneralName;
import zeroecho.pkix.csr.ApplicantCertificationRequest;
import zeroecho.pkix.csr.ApplicantKeyGeneration;

/**
 * Creates applicant-owned PKCS#10 requests and encrypted PKCS#8 private keys.
 * The command uses the native generation catalog, independently of any issuer
 * policy, and writes newly created artifacts into one private directory.
 */
public final class ApplicantCsrCli {
    private static final String PASSWORD_ENV = "ZEROECHO_CSR_PASSWORD";
    private static final String ALGORITHM = "--algorithm";
    private static final String SIGNATURE = "--signature";
    private static final String PARAMETERS = "--parameters-json";
    private static final String SUBJECT = "--subject";
    private static final String DESTINATION = "--output-dir";
    private static final Set<String> SINGLE_OPTIONS = Set.of(ALGORITHM, SIGNATURE, PARAMETERS, SUBJECT, DESTINATION);
    private static final JsonFactory JSON_FACTORY = JsonFactory.builder().build();
    private static final int MAXIMUM_SAN_COUNT = 64;
    private static final int MAXIMUM_SAN_LENGTH = 1024;
    private static final int MINIMUM_PASSWORD_LENGTH = 16;
    private static final int MAXIMUM_SUBJECT_LENGTH = 2048;

    private ApplicantCsrCli() { }

    /**
     * Executes the applicant command, reporting a safe error to standard error on failure.
     * @param arguments command-line options, or the sole option --help or --capabilities
     */
    public static void main(String... arguments) {
        System.exit(execute(arguments, System.getenv(), System.out, System.err));
    }

    /**
     * Executes one invocation using the supplied environment and output streams.
     * @param arguments invocation options
     * @param environment source of the export passphrase
     * @param output caller-owned machine output
     * @param diagnostics caller-owned diagnostic output
     * @return process exit status
     */
    /* default */ static int execute(String[] arguments, Map<String, String> environment,
            PrintStream output, PrintStream diagnostics) {
        try {
            if (arguments.length == 1 && "--help".equals(arguments[0])) {
                output.println("Usage: zeroecho-pki-csr --algorithm ID --signature ID [--parameters-json OBJECT]"
                        + " --subject DN [--dns NAME] [--ip ADDRESS] [--email MAILBOX] [--uri URI]"
                        + " --output-dir NEW_DIRECTORY");
                output.println("Use --capabilities to list algorithm/signature IDs and generation parameters.");
                output.println("Set " + PASSWORD_ENV + " to a strong passphrase before requesting a CSR.");
                return PkiExitCodes.SUCCESS;
            }
            if (arguments.length == 1 && "--capabilities".equals(arguments[0])) {
                render(capabilities(), output);
                return PkiExitCodes.SUCCESS;
            }
            Request request = parse(arguments);
            char[] password = password(environment);
            try {
                render(generate(request, password), output);
            } finally {
                Arrays.fill(password, '\0');
            }
            return PkiExitCodes.SUCCESS;
        } catch (UsageFailure invalid) {
            diagnostics.println(invalid.getMessage());
            return PkiExitCodes.INVALID_INVOCATION;
        } catch (IllegalArgumentException invalid) {
            diagnostics.println("Invalid CSR subject, SAN, algorithm choice or generation parameters. See --capabilities.");
            return PkiExitCodes.VALIDATION_OR_POLICY;
        } catch (IOException failure) {
            diagnostics.println("Cannot create or write CSR artifacts. Check the destination and file permissions.");
            return PkiExitCodes.RESOURCE_FAILURE;
        } catch (GeneralSecurityException | CertificationRequestException failure) {
            diagnostics.println("CSR generation, signing, verification or encrypted key export failed.");
            return PkiExitCodes.VALIDATION_OR_POLICY;
        } catch (RuntimeException failure) { // NOPMD AvoidCatchingGenericException - Safe boundary for unchecked provider failures.
            diagnostics.println("Unexpected CSR operation failure. No successful result is reported.");
            return PkiExitCodes.INTERNAL_FAILURE;
        }
    }

    private record Request(String algorithm, String signature, Map<String, Object> parameters,
            X500Principal subject, List<GeneralName> names, Path destination) { }

    private static Request parse(String... arguments) {
        if (arguments.length % 2 != 0) {
            throw new UsageFailure("Options require one value each; see --help.");
        }
        Map<String, String> options = new LinkedHashMap<>();
        List<GeneralName> names = new ArrayList<>();
        for (int index = 0; index < arguments.length; index += 2) {
            String name = arguments[index];
            String value = arguments[index + 1];
            if (SINGLE_OPTIONS.contains(name)) {
                if (options.putIfAbsent(name, value) != null) {
                    throw new UsageFailure("A single-value option was supplied more than once.");
                }
            } else {
                names.add(san(name, value));
            }
        }
        String subject = required(options, SUBJECT);
        if (subject.length() > MAXIMUM_SUBJECT_LENGTH || names.size() > MAXIMUM_SAN_COUNT
                || subject.isEmpty() && names.isEmpty()) {
            throw new UsageFailure("The requested subject or alternative name count is invalid.");
        }
        return new Request(required(options, ALGORITHM), required(options, SIGNATURE),
                parameters(options.getOrDefault(PARAMETERS, "{}")), new X500Principal(subject), List.copyOf(names),
                Path.of(required(options, DESTINATION)).toAbsolutePath().normalize());
    }

    private static String required(Map<String, String> options, String name) {
        String value = options.get(name);
        if (value == null || (!SUBJECT.equals(name) && value.isBlank())) {
            throw new UsageFailure("A required option is missing or empty: " + name);
        }
        return value;
    }

    private static GeneralName san(String option, String value) {
        if (value.isBlank() || value.length() > MAXIMUM_SAN_LENGTH
                || !StandardCharsets.US_ASCII.newEncoder().canEncode(value)
                || value.codePoints().anyMatch(Character::isISOControl)) {
            throw new UsageFailure("Alternative names require bounded, nonempty ASCII text.");
        }
        return switch (option) {
            case "--dns" -> new GeneralName.DnsName(value);
            case "--ip" -> new GeneralName.IpAddress(ipLiteral(value));
            case "--email" -> new GeneralName.Rfc822Name(value);
            case "--uri" -> new GeneralName.UniformResourceIdentifier(absoluteUri(value));
            default -> throw new UsageFailure("Unknown CSR option; see --help.");
        };
    }

    private static String ipLiteral(String value) {
        if (!value.matches("[0-9.]+|[0-9A-Fa-f:.]+")) {
            throw new UsageFailure("IP alternative names must be IPv4 or IPv6 literals.");
        }
        return value;
    }

    private static String absoluteUri(String value) {
        if (!URI.create(value).isAbsolute()) {
            throw new UsageFailure("URI alternative names must be absolute.");
        }
        return value;
    }

    private static Map<String, Object> parameters(String encoded) {
        if (!(PkiCliJson.parse(encoded.getBytes(StandardCharsets.UTF_8))
                instanceof PkiOperationValue.ObjectValue object)) {
            throw new UsageFailure("Generation parameters must be a JSON object.");
        }
        Map<String, Object> result = new LinkedHashMap<>();
        object.fields().forEach((name, value) -> result.put(name, parameter(value)));
        return Map.copyOf(result);
    }

    private static Object parameter(PkiOperationValue value) {
        return switch (value) {
            case PkiOperationValue.Text text -> text.value();
            case PkiOperationValue.IntegerValue integer -> integer.value();
            case PkiOperationValue.BooleanValue flag -> flag.value();
            default -> throw new UsageFailure("Generation parameter values must be strings, integers or booleans.");
        };
    }

    private static char[] password(Map<String, String> environment) {
        String value = environment.get(PASSWORD_ENV);
        if (value == null || value.codePointCount(0, value.length()) < MINIMUM_PASSWORD_LENGTH
                || value.codePoints().allMatch(Character::isDigit) || value.indexOf('\0') >= 0) {
            throw new UsageFailure(PASSWORD_ENV + " must contain a nonnumeric passphrase of at least 16 characters.");
        }
        return value.toCharArray();
    }

    private static PkiOperationValue.ObjectValue generate(Request request, char... password)
            throws IOException, GeneralSecurityException, CertificationRequestException {
        Path destination = request.destination();
        ApplicantKeyGeneration.validate(request.algorithm(), request.parameters(), request.signature());
        if (Files.exists(destination, LinkOption.NOFOLLOW_LINKS)) {
            throw new UsageFailure("The CSR output directory must not already exist.");
        }
        SecureRandom random = new SecureRandom();
        byte[] csr;
        String privateKey;
        try (ApplicantKeyGeneration.KeyHandle key = ApplicantKeyGeneration.generate(
                request.algorithm(), request.parameters(), request.signature(), random)) {
            csr = ApplicantCertificationRequest.create(request.subject(), request.names(), key.publicKey(),
                    Optional.empty(), key.signer()).encoded();
            // The stateful key export must follow the completed proof signature.
            privateKey = key.export(password, random);
        }
        Files.createDirectory(destination, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        Path keyFile = destination.resolve("private-key.pem");
        Path derFile = destination.resolve("request.der");
        Path pemFile = destination.resolve("request.pem");
        writePrivate(keyFile, privateKey.getBytes(StandardCharsets.US_ASCII));
        writePrivate(derFile, csr);
        writePrivate(pemFile, csrPem(csr).getBytes(StandardCharsets.US_ASCII));
        return new PkiOperationValue.ObjectValue(Map.of("privateKey", text(keyFile.toString()),
                "csrDer", text(derFile.toString()), "csrPem", text(pemFile.toString())));
    }

    private static String csrPem(byte[] csr) {
        return "-----BEGIN CERTIFICATE REQUEST-----\n"
                + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(csr)
                + "\n-----END CERTIFICATE REQUEST-----\n";
    }

    private static void writePrivate(Path path, byte[] contents) throws IOException {
        try (SeekableByteChannel channel = Files.newByteChannel(path,
                Set.of(StandardOpenOption.CREATE_NEW, StandardOpenOption.WRITE, LinkOption.NOFOLLOW_LINKS),
                PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rw-------")))) {
            ByteBuffer data = ByteBuffer.wrap(contents);
            while (data.hasRemaining()) {
                channel.write(data);
            }
        }
    }

    private static PkiOperationValue.ObjectValue capabilities() {
        List<PkiOperationValue> entries = ApplicantKeyGeneration.capabilities().stream()
                .map(ApplicantCsrCli::capability).map(PkiOperationValue.class::cast).toList();
        return new PkiOperationValue.ObjectValue(Map.of("capabilities", new PkiOperationValue.ListValue(entries)));
    }

    private static PkiOperationValue.ObjectValue capability(ApplicantKeyGeneration.Capability capability) {
        List<PkiOperationValue> parameters = capability.parameters().stream().map(ApplicantCsrCli::descriptor)
                .map(PkiOperationValue.class::cast).toList();
        List<PkiOperationValue> signatures = capability.signatures().stream().map(ApplicantCsrCli::signature)
                .map(PkiOperationValue.class::cast).toList();
        return new PkiOperationValue.ObjectValue(Map.of("id", text(capability.id()), "family", text(capability.family()),
                "parameters", new PkiOperationValue.ListValue(parameters), "signatures",
                new PkiOperationValue.ListValue(signatures)));
    }

    private static PkiOperationValue.ObjectValue descriptor(ApplicantKeyGeneration.Parameter parameter) {
        Map<String, PkiOperationValue> fields = new LinkedHashMap<>();
        fields.put("name", text(parameter.name()));
        fields.put("kind", text(parameter.kind()));
        fields.put("choices", new PkiOperationValue.ListValue(parameter.choices().stream()
                .map(ApplicantCsrCli::text).map(PkiOperationValue.class::cast).toList()));
        if (parameter.minimum() != null) {
            fields.put("minimum", new PkiOperationValue.IntegerValue(parameter.minimum()));
            fields.put("maximum", new PkiOperationValue.IntegerValue(parameter.maximum()));
            fields.put("step", new PkiOperationValue.IntegerValue(parameter.step()));
        }
        return new PkiOperationValue.ObjectValue(fields);
    }

    private static PkiOperationValue.ObjectValue signature(ApplicantKeyGeneration.SignatureOption option) {
        return new PkiOperationValue.ObjectValue(Map.of("id", text(option.id()), "oid", text(option.algorithm().oid())));
    }

    private static PkiOperationValue.Text text(String value) {
        return new PkiOperationValue.Text(value);
    }

    private static void render(PkiOperationValue value, PrintStream output) throws IOException {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (JsonGenerator generator = JSON_FACTORY.createGenerator(ObjectWriteContext.empty(), encoded)) {
            PkiCliValueJson.writeValue(generator, value);
        }
        output.println(encoded.toString(StandardCharsets.UTF_8));
        if (output.checkError()) {
            throw new IOException("Cannot write CSR result");
        }
    }

    /** Carries an explicitly selected diagnostic without echoing any user-supplied values. */
    private static final class UsageFailure extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;

        private UsageFailure(String message) {
            super(message);
        }
    }
}
