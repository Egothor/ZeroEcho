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

import java.io.IOException;
import java.io.InterruptedIOException;
import java.io.PrintStream;
import java.nio.file.AccessDeniedException;
import java.nio.file.DirectoryStream;
import java.nio.file.FileSystemException;
import java.nio.file.Files;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.NotDirectoryException;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.Comparator;
import java.util.HexFormat;
import java.util.List;
import zeroecho.core.io.CancellationSignal;
import zeroecho.pki.api.PkiException;
import zeroecho.pki.api.PkiFailureException;
import zeroecho.pki.api.profile.CertificateProfileDefinition;
import zeroecho.pki.api.profile.CertificateProfileDocumentCodec;
import zeroecho.pki.application.LocalPkiSessionConfiguration;
import zeroecho.pki.application.PkiOperation;
import zeroecho.pki.application.PkiOperationOutcome;
import zeroecho.pki.application.PkiOperationResult;
import zeroecho.pki.application.PkiOperationValue;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.application.PkiSessionRuntimeDependencies;

/**
 * Deployment-only profile initializer executed before the permanent server starts.
 * Profiles whose active content matches the incoming document are skipped; profiles
 * with changed or absent content are registered and activated at the version declared
 * in their document. The local session exclusively owns the configured store until
 * initialization finishes.
 */
public final class PkiProfileBootstrap {
    private static final int MAXIMUM_DIAGNOSTIC_LENGTH = 512;
    private static final int MAXIMUM_CAUSE_DEPTH = 8;

    private PkiProfileBootstrap() { }

    /**
     * Imports configured profile documents and exits with a PKI CLI status code.
     * @param arguments ordered {@code --config FILE --profiles-dir DIRECTORY --store-dir DIRECTORY}
     */
    public static void main(String[] arguments) {
        System.exit(execute(arguments, System.err));
    }

    /**
     * Imports profile files through a locally opened session and reports a classified exit status.
     *
     * @param arguments exactly the config, profiles-directory, and store-directory option pairs
     * @param diagnostics destination for progress and sanitized failure messages; must not be null
     * @return success, invocation, configuration, or execution status from {@link PkiExitCodes}
     */
    /* default */ // This custody boundary must classify or clean up every provider/runtime failure while preserving the established outcome.
                  // Untrusted input/provider diagnostics are deliberately excluded from the safe boundary exception.
                  // Each iteration requires its own immutable value or failure object; sharing would conflate distinct records or attempts.
                  // Input rejection is classified after resource close, preserving close-failure precedence.
                  @SuppressWarnings({ "PMD.AvoidCatchingGenericException", "PMD.AvoidInstantiatingObjectsInLoops", "PMD.PreserveStackTrace", "PMD.ExceptionAsFlowControl" })
                  static int execute(String[] arguments, PrintStream diagnostics) {
        if (arguments.length != 6 || !"--config".equals(arguments[0])
                || !"--profiles-dir".equals(arguments[2]) || !"--store-dir".equals(arguments[4])) {
            diagnostics.println("Profile bootstrap requires --config FILE --profiles-dir DIRECTORY --store-dir DIRECTORY");
            return PkiExitCodes.INVALID_INVOCATION;
        }
        LocalPkiSessionConfiguration configuration;
        List<Path> profiles = new ArrayList<>();
        String phase = "reading bootstrap configuration " + printable(arguments[1]);
        try {
            // Kubernetes ConfigMap projections are symlinks. Resolve the projection, then
            // retain the CLI's bounded, no-follow regular-file read of that exact target.
            configuration = PkiCliConfiguration.read(Path.of(arguments[1]).toRealPath());
            phase = "validating bootstrap configuration " + printable(arguments[1]);
            requireBootstrapConfiguration(configuration, arguments[5]);
            phase = "listing profile directory " + printable(arguments[3]);
            try (DirectoryStream<Path> entries = Files.newDirectoryStream(Path.of(arguments[3]), "*.json")) {
                for (Path entry : entries) {
                    profiles.add(entry);
                }
            }
            profiles.sort(Comparator.comparing(path -> path.getFileName().toString()));
        } catch (IOException | RuntimeException failure) {
            diagnostics.printf("Profile bootstrap failed while %s: %s%n", phase, diagnostic(failure));
            return PkiExitCodes.CONFIGURATION_FAILURE;
        }
        phase = "opening local store or audit sink (store " + printable(arguments[5]) + ")";
        try (PkiSession session = PkiSession.openLocal(configuration, PkiSessionRuntimeDependencies.none())) {
            int registered = 0;
            int skipped = 0;
            for (Path profile : profiles) {
                phase = "reading profile " + printable(profile.getFileName().toString());
                byte[] document = PkiCliFiles.readRegularFile(profile.toRealPath(),
                        CertificateProfileDocumentCodec.MAXIMUM_DOCUMENT_BYTES);
                CertificateProfileDefinition definition;
                try {
                    phase = "decoding profile " + printable(profile.getFileName().toString());
                    definition = CertificateProfileDocumentCodec.parse(document);
                } catch (PkiException invalid) {
                    throw new BootstrapInputFailure("Invalid certificate profile document");
                }
                phase = "processing profile " + printable(profile.getFileName().toString());
                byte[] canonical = CertificateProfileDocumentCodec.writeCanonical(definition);
                String incomingShaHex = bootstrapSha256Hex(canonical);
                PkiOperationResult listResult = execute(session, new PkiOperation.ListProfileVersions(definition.profileId()));
                PkiOperationValue activeVersionValue = listResult.fields().get("activeVersion");
                if (activeVersionValue instanceof PkiOperationValue.IntegerValue activeVersionInt) {
                    PkiOperationResult inspectResult = execute(session,
                            new PkiOperation.InspectProfile(definition.profileId(), activeVersionInt.value()));
                    String activeShaHex = ((PkiOperationValue.Text) inspectResult.fields().get("canonicalSha256")).value();
                    if (incomingShaHex.equals(activeShaHex)) {
                        skipped++;
                        continue;
                    }
                }
                execute(session, new PkiOperation.RegisterProfile(document));
                execute(session, new PkiOperation.ActivateProfile(definition.profileId(), definition.profileVersion()));
                registered++;
            }
            phase = "closing local profile bootstrap session";
            diagnostics.printf("Profile bootstrap completed: registered=%d skipped=%d%n", registered, skipped);
        } catch (IOException failure) {
            diagnostics.printf("Profile bootstrap failed while %s: %s%n", phase, diagnostic(failure));
            return classifyInputFailure(failure, diagnostics);
        } catch (IllegalArgumentException failure) {
            diagnostics.printf("Profile bootstrap failed while %s: %s%n", phase, diagnostic(failure));
            diagnostics.println("Profile bootstrap input is invalid; earlier profiles may already be registered");
            return PkiExitCodes.VALIDATION_OR_POLICY;
        } catch (Exception failure) {
            // Provider exceptions and profile contents are deliberately excluded from diagnostics.
            diagnostics.printf("Profile bootstrap failed while %s: %s%n", phase, diagnostic(failure));
            diagnostics.println("Inspect persisted profiles before restarting");
            return PkiExitCodes.RESOURCE_FAILURE;
        }
        return PkiExitCodes.SUCCESS;
    }

    /**
     * Classifies input and translated session-close I/O failures without exposing their details.
     * A timeout alone is not cancellation; the session restores interruption before
     * propagating an interrupted close.
     * @param failure original I/O failure
     * @param diagnostics safe diagnostic output
     * @return cancellation for an interrupted close, otherwise input validation failure
     */
    /* default */ static int classifyInputFailure(IOException failure, PrintStream diagnostics) {
        if (failure instanceof InterruptedIOException
                && Thread.currentThread().isInterrupted()) { // NOPMD DoNotUseThreads - Standalone CLI preserves session cancellation; no J2EE container.
            diagnostics.println("Profile bootstrap interrupted; inspect persisted profiles before restarting");
            return PkiExitCodes.CANCELLED;
        }
        diagnostics.println("Profile bootstrap input is invalid; earlier profiles may already be registered");
        return PkiExitCodes.VALIDATION_OR_POLICY;
    }

    private static PkiOperationResult execute(PkiSession session, PkiOperation operation) {
        PkiOperationOutcome outcome = session.operations().execute(operation, CancellationSignal.NONE);
        if (outcome instanceof PkiOperationOutcome.Completed completed) { return completed.result(); }
        if (outcome instanceof PkiOperationOutcome.Failed failed) {
            throw new BootstrapOperationFailure(operation.name() + " failed: "
                    + failed.classification() + " (" + failed.code() + ")");
        }
        throw new BootstrapOperationFailure(operation.name() + " returned an unexpected pending outcome");
    }

    /** Reports bounded filesystem and detached domain failure details, without raw provider exception text. */
    private static String diagnostic(Throwable failure) {
        Throwable cause = failure;
        for (int depth = 0; depth < MAXIMUM_CAUSE_DEPTH && cause != null; depth++) {
            String reason = safeReason(cause);
            if (reason != null) {
                return reason;
            }
            cause = cause.getCause();
        }
        return failure.getClass().getSimpleName() + "; check the configured paths, permissions and store ownership";
    }

    private static String safeReason(Throwable failure) {
        return switch (failure) {
            case AccessDeniedException denied -> "Permission denied: " + printable(denied.getFile());
            case NoSuchFileException missing -> "File or directory does not exist: " + printable(missing.getFile());
            case NotDirectoryException directory -> "Expected a directory: " + printable(directory.getFile());
            case InvalidPathException ignored -> "Invalid filesystem path syntax";
            case FileSystemException filesystem -> filesystem.getClass().getSimpleName() + ": "
                    + printable(filesystem.getFile());
            case BootstrapInputFailure input -> input.getMessage();
            case BootstrapOperationFailure operation -> operation.getMessage();
            case PkiFailureException domain -> domain.failure().classification() + " (" + domain.failure().code() + ")";
            case PkiException domain -> domain.failureReason().map(reason -> reason.externalSafe()
                    ? reason.classification() + " (" + reason + ")" : reason.classification().toString()).orElse(null);
            default -> knownReason(failure.getMessage());
        };
    }

    // These are fixed diagnostics emitted by the existing filesystem store or bounded CLI reader.
    // Do not surface arbitrary exception messages from providers or profile documents.
    private static String knownReason(String message) {
        if (message == null) {
            return null;
        }
        return switch (message) {
            case "Filesystem store ownership unavailable: code=STORE_ALREADY_OPEN" -> "STORE_ALREADY_OPEN: another process owns the store";
            case "Filesystem store format unsupported: code=STORE_FORMAT_UNSUPPORTED" -> "STORE_FORMAT_UNSUPPORTED: existing store format is incompatible";
            case "CLI input file is invalid" -> "Input must be a regular file within the permitted size limit";
            case "CLI input file is too large" -> "Input exceeds the permitted size limit";
            case "Local CLI configuration fields or version are invalid" -> "Local bootstrap configuration fields or schema version are invalid";
            default -> null;
        };
    }

    private static String printable(String value) {
        if (value == null) {
            return "unknown path";
        }
        String bounded = value.length() > MAXIMUM_DIAGNOSTIC_LENGTH
                ? value.substring(0, MAXIMUM_DIAGNOSTIC_LENGTH) + "..." : value;
        return bounded.replaceAll("[\\p{Cntrl}\\u2028\\u2029]", "?");
    }

    /** Carries an explicitly authored, non-sensitive bootstrap input diagnostic. */
    private static final class BootstrapInputFailure extends IllegalArgumentException {
        private static final long serialVersionUID = 1L;
        private BootstrapInputFailure(String message) { super(message); }
    }

    /** Carries only an operation name and its detached safe failure classification and code. */
    private static final class BootstrapOperationFailure extends IllegalStateException {
        private static final long serialVersionUID = 1L;
        private BootstrapOperationFailure(String message) { super(message); }
    }

    private static String bootstrapSha256Hex(byte[] data) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(data));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }

    private static void requireBootstrapConfiguration(LocalPkiSessionConfiguration configuration, String storeDirectory) {
        if (!"fs".equals(configuration.store().backendId())) {
            throw new BootstrapInputFailure("Bootstrap store.provider must be fs");
        }
        if (configuration.signing().isPresent() || !configuration.publishers().isEmpty()) {
            throw new BootstrapInputFailure("Bootstrap configuration must not enable signing or publishers");
        }
        if (configuration.store().get("root").filter(root -> !root.isBlank()).isEmpty()) {
            throw new BootstrapInputFailure("Bootstrap store.properties.root is required");
        }
        if (!Path.of(configuration.store().require("root")).toAbsolutePath().normalize()
                .equals(Path.of(storeDirectory).toAbsolutePath().normalize())) {
            throw new BootstrapInputFailure("Bootstrap store.properties.root must match --store-dir");
        }
    }
}
