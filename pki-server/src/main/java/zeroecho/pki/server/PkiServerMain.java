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

import zeroecho.core.spi.KeyringUnlockProvider;
import zeroecho.core.storage.KeyringPassword;
import zeroecho.pki.application.PkiSessionConfiguration;
import zeroecho.pki.application.PkiSessionRuntimeDependencies;
import zeroecho.pki.impl.secrets.PublisherSecretResolver;
import zeroecho.pki.impl.secrets.PublisherSecretsStore;
import zeroecho.pki.spi.ProviderConfig;
import zeroecho.sdk.guard.UnlockMaterial;
import tools.jackson.core.JacksonException;

import java.io.IOException;
import java.net.URISyntaxException;
import java.nio.file.AccessDeniedException;
import java.nio.file.FileSystemException;
import java.nio.file.InvalidPathException;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.CountDownLatch;
import java.util.logging.Level;
import java.util.logging.Logger;

/**
 * Production command-line entry point for the administrative HTTPS server.
 */
public final class PkiServerMain {
    private static final String TRANSFER_CONFIG_FLAG = "--backup-transfer-config";
    private static final String ENROLLMENT_CONFIG_FLAG = "--enrollment-config";
    private static final Logger LOG = Logger.getLogger(PkiServerMain.class.getName());
    private static final String DEV_PASSWORD_FLAG = "--publisher-secrets-dev-password";
    private static final int MAXIMUM_DIAGNOSTIC_LENGTH = 512;

    private static final String HELP =
            """
            Usage: zeroecho-pki-server --config <server-config.json> [--backup-transfer-config <transfer.json>]
                   [--enrollment-config <enrollment.json>]
                   zeroecho-pki-server --validate-config --config <server-config.json>
                   zeroecho-pki-server --help
                   zeroecho-pki-server --version

            Optional (development/debug only — MUST NOT be used in production):
                   zeroecho-pki-server --config <...> --publisher-secrets-dev-password <password>

            WARNING: --publisher-secrets-dev-password exposes the secrets store password in the
            process argument list and system logs. It is visible to all users on the system.
            Use publisherSecretsEnvironmentVariable in the server configuration for production.
            """;

    private PkiServerMain() {
    }

    /**
     * Runs configuration validation or starts the long-lived server process.
     *
     * @param arguments exact process arguments
     */
    public static void main(String[] arguments) {
        int result = run(arguments);
        if (result != 0) {
            System.exit(result);
        }
    }

    /**
     * Runs configuration validation or the long-lived HTTPS server and reports classified process
     * status without exiting the JVM.
     *
     * @param arguments exact command-line arguments; no null entries
     * @return zero on success/help, two for refused input/prerequisites, or three for an
     *     unconfirmed runtime failure
     * @throws NullPointerException if the arguments array is null
     */
    // Standalone process owns its shutdown hook and preserves the caller interruption signal.
    @SuppressWarnings({"PMD.DoNotUseThreads", "PMD.AvoidCatchingGenericException"})
    /* default */ static int run(String... arguments) {
        String phase = "command-line options";
        boolean configurationAccepted = false;
        try {
            if (arguments.length == 1 && "--help".equals(arguments[0])) {
                System.out.print(HELP);
                return 0;
            }
            if (arguments.length == 1 && "--version".equals(arguments[0])) {
                String version = Optional.ofNullable(PkiServerMain.class.getPackage().getImplementationVersion())
                        .orElse("development");
                System.out.println("zeroecho-pki-server " + version);
                return 0;
            }
            char[] devPassword = extractDevPassword(arguments).orElse(null);
            String[] remaining = stripDevPasswordFlag(arguments);
            phase = "backup transfer or enrollment configuration";
            StartupArguments startup = startupArguments(remaining);
            Optional<BackupTransferConfiguration> transfer = startup.transfer();
            Optional<zeroecho.pki.server.enrollment.EnrollmentRuntimeConfiguration> enrollment =
                    startup.enrollment();
            remaining = startup.remaining();
            boolean validate = Arrays.asList(remaining).contains("--validate-config");
            phase = "server configuration path";
            Path path = configurationPath(remaining, validate);
            phase = "server configuration file " + printable(path.toString());
            PkiServerConfiguration configuration = PkiServerConfigurationCodec.read(path);
            phase = "listener and companion configuration compatibility";
            zeroecho.pki.server.enrollment.EnrollmentRuntime.validateConfiguration(configuration, enrollment, transfer);
            if (validate) {
                System.out.println("configuration valid");
                return 0;
            }
            configurationAccepted = true;
            phase = "publisher secrets resolution";
            configuration = resolvePublisherSecrets(configuration, devPassword);
            phase = "listener and durable storage startup";
            PkiSessionRuntimeDependencies dependencies = runtimeDependencies(configuration);
            // The process shutdown hook retains ownership of the started server.
            PkiHttpsServer.start(configuration, dependencies, transfer, enrollment)
                    .installShutdownHook();
            new CountDownLatch(1).await();
            return 0;
        } catch (InterruptedException interrupted) {
            Thread.currentThread().interrupt();
            return 0;
        } catch (IOException | IllegalArgumentException | GeneralSecurityException failure) {
            if (configurationAccepted) {
                // Provider and storage failures may carry runtime credentials in their messages.
                System.err.println("Server startup rejected (" + phase + "): " + failure.getClass().getSimpleName());
            } else {
                System.err.println("Server configuration is invalid (" + phase + "): "
                        + configurationDiagnostic(failure));
            }
            return 2;
        } catch (RuntimeException failure) {
            System.err.println("Server startup failed (" + phase + "): " + failure.getClass().getSimpleName());
            return 3;
        }
    }

    /** Reports configuration-only failures without logging parser input or exception stack traces. */
    private static String configurationDiagnostic(Exception failure) {
        return switch (failure) {
            case NoSuchFileException missing -> "Configuration file does not exist: " + printable(missing.getFile());
            case AccessDeniedException denied -> "Permission denied reading configuration file: " + printable(denied.getFile());
            case FileSystemException filesystem -> "Cannot read configuration file " + printable(filesystem.getFile())
                    + ": " + printable(filesystem.getReason());
            case InvalidPathException ignored -> "Invalid filesystem path syntax";
            case NumberFormatException ignored -> "Invalid numeric configuration value";
            default -> configurationMessage(failure);
        };
    }

    /** Retains the schema error reason and safe numeric parser location, never raw parser input. */
    private static String configurationMessage(Exception failure) {
        if (failure.getCause() instanceof JacksonException json && json.getLocation() != null) {
            return "Invalid JSON near line " + json.getLocation().getLineNr()
                    + ", column " + json.getLocation().getColumnNr();
        }
        // JDK syntax exceptions can quote the submitted content. Use the error category only.
        if (failure.getCause() instanceof URISyntaxException) {
            return "Invalid URI configuration value";
        }
        String message = failure.getMessage();
        if (message != null && message.startsWith("No enum constant ")) {
            return "Unsupported configuration enumeration value";
        }
        return message == null || message.isBlank() ? failure.getClass().getSimpleName() : printable(message);
    }

    /** Limits a diagnostic to one bounded line, including paths supplied by the operator. */
    private static String printable(String value) {
        if (value == null) {
            return "unknown reason";
        }
        String bounded = value.length() > MAXIMUM_DIAGNOSTIC_LENGTH
                ? value.substring(0, MAXIMUM_DIAGNOSTIC_LENGTH) + "..." : value;
        return bounded.replaceAll("[\\p{Cntrl}\\u2028\\u2029]", "?");
    }

    /**
     * Parsed optional sidecar configuration; input validation and reads keep command-line order.
     */
    private record StartupArguments(
            String[] remaining,
            Optional<BackupTransferConfiguration> transfer,
            Optional<zeroecho.pki.server.enrollment.EnrollmentRuntimeConfiguration> enrollment) {}

    private static StartupArguments startupArguments(String... remaining) throws IOException {
        Optional<BackupTransferConfiguration> transfer = Optional.empty();
        Optional<zeroecho.pki.server.enrollment.EnrollmentRuntimeConfiguration> enrollment =
                Optional.empty();
        List<String> baseArguments = new ArrayList<>();
        java.util.Iterator<String> arguments = Arrays.asList(remaining).iterator();
        while (arguments.hasNext()) {
            String argument = arguments.next();
            if (TRANSFER_CONFIG_FLAG.equals(argument)) {
                if (transfer.isPresent() || !arguments.hasNext()) {
                    throw new IllegalArgumentException("Invalid transfer option");
                }
                transfer = Optional.of(BackupTransferConfiguration.read(Path.of(arguments.next())));
            } else if (ENROLLMENT_CONFIG_FLAG.equals(argument)) {
                if (enrollment.isPresent() || !arguments.hasNext()) {
                    throw new IllegalArgumentException("Invalid enrollment option");
                }
                enrollment =
                        Optional.of(
                                zeroecho.pki.server.enrollment.EnrollmentRuntimeConfiguration.read(
                                        Path.of(arguments.next())));
            } else {
                baseArguments.add(argument);
            }
        }
        return new StartupArguments(baseArguments.toArray(String[]::new), transfer, enrollment);
    }

    private static Path configurationPath(String[] arguments, boolean validate) {
        int expected = validate ? 3 : 2;
        if (arguments.length != expected) {
            throw new IllegalArgumentException("Invalid invocation");
        }
        int configIndex = validate && "--validate-config".equals(arguments[0]) ? 1 : 0;
        if (!"--config".equals(arguments[configIndex])) {
            throw new IllegalArgumentException("Invalid invocation");
        }
        if (validate
                && !"--validate-config".equals(arguments[2])
                && !"--validate-config".equals(arguments[0])) {
            throw new IllegalArgumentException("Invalid invocation");
        }
        return Path.of(arguments[configIndex + 1]);
    }

    private static PkiSessionRuntimeDependencies runtimeDependencies(PkiServerConfiguration configuration) {
        Optional<String> environment = configuration.runtime().keyUnlockEnvironmentVariable();
        if (environment.isEmpty()) {
            return PkiSessionRuntimeDependencies.none();
        }
        KeyringUnlockProvider provider =
                () -> {
                    String value = System.getenv(environment.orElseThrow());
                    if (value == null || value.isEmpty()) {
                        throw new IOException("Configured unlock source is unavailable");
                    }
                    char[] secret = value.toCharArray();
                    try {
                        return new KeyringPassword(secret);
                    } finally {
                        Arrays.fill(secret, '\0');
                    }
                };
        return PkiSessionRuntimeDependencies.withKeyringUnlockProvider(provider);
    }

    // --- publisher secrets resolution ---

    private static PkiServerConfiguration resolvePublisherSecrets(
            PkiServerConfiguration configuration, char... devPassword)
            throws IOException, GeneralSecurityException {
        List<ProviderConfig> publishers = configuration.realm().pkiSessionConfiguration().publishers();
        Optional<String> storePath = configuration.runtime().publisherSecretsStore();

        boolean hasKeyringRef = publishers.stream()
                .flatMap(p -> p.properties().values().stream())
                .anyMatch(v -> v.startsWith("keyring:"));
        if (hasKeyringRef && storePath.isEmpty()) {
            throw new IllegalArgumentException(
                    "Publisher configuration references 'keyring:' secrets but "
                    + "runtime.publisherSecretsStore is not configured");
        }

        Map<String, String> secrets = Map.of();
        if (storePath.isPresent()) {
            char[] password = resolveStorePassword(configuration, devPassword);
            try {
                secrets = PublisherSecretsStore.open(Path.of(storePath.get()),
                        new UnlockMaterial.Password(password));
            } finally {
                Arrays.fill(password, '\0');
            }
        }

        PublisherSecretResolver resolver = new PublisherSecretResolver(secrets);
        List<ProviderConfig> resolved = new ArrayList<>(publishers.size());
        for (ProviderConfig publisher : publishers) {
            resolved.add(resolver.resolve(publisher));
        }
        return withResolvedPublishers(configuration, List.copyOf(resolved));
    }

    private static char[] resolveStorePassword(
            PkiServerConfiguration configuration, char... devPassword) throws IOException {
        if (devPassword != null) {
            return devPassword.clone();
        }
        String envVar = configuration.runtime().publisherSecretsEnvironmentVariable()
                .orElseThrow(() -> new IllegalArgumentException(
                        "Publisher secrets store is configured but neither "
                        + "publisherSecretsEnvironmentVariable nor "
                        + "--publisher-secrets-dev-password is provided"));
        String value = System.getenv(envVar);
        if (value == null || value.isEmpty()) {
            throw new IOException(
                    "Publisher secrets password environment variable is not set: " + envVar);
        }
        return value.toCharArray();
    }

    private static PkiServerConfiguration withResolvedPublishers(
            PkiServerConfiguration configuration, List<ProviderConfig> resolvedPublishers) {
        PkiSessionConfiguration session = configuration.realm().pkiSessionConfiguration();
        PkiSessionConfiguration newSession = new PkiSessionConfiguration(
                session.version(), session.store(), session.audit(), session.signing(),
                resolvedPublishers, session.bindingProviders());
        ServerRealmConfiguration realm = configuration.realm();
        ServerRealmConfiguration newRealm = new ServerRealmConfiguration(
                realm.realmId(), realm.displayName(), realm.confirmationProofPolicy(),
                newSession, realm.authorityExposure(), realm.authorizationCommitment(),
                realm.approvalCommitment(), realm.extendedApprovalCommitment(),
                realm.disclosureCommitment(), realm.disclosureDefaults(),
                realm.controlLogPath(), realm.controlStoreId(), realm.approvalPolicies(),
                realm.initialAdministratorPrincipalId());
        return new PkiServerConfiguration(
                configuration.version(), configuration.serverName(), newRealm,
                configuration.listener(), configuration.authentication(), configuration.execution(),
                configuration.runtime(), configuration.publicListener(), configuration.acmeListener(),
                configuration.estListener(), configuration.scepListener(), configuration.cmpListener(),
                configuration.auditProjection());
    }

    // --- argument parsing helpers ---

    private static Optional<char[]> extractDevPassword(String... arguments) {
        List<String> list = Arrays.asList(arguments);
        int idx = list.indexOf(DEV_PASSWORD_FLAG);
        if (idx < 0) {
            return Optional.empty();
        }
        if (idx + 1 >= list.size()) {
            throw new IllegalArgumentException("Missing value for " + DEV_PASSWORD_FLAG);
        }
        LOG.log(Level.SEVERE,
                "SECURITY WARNING: --publisher-secrets-dev-password is active. "
                + "The secrets store password is exposed in the process argument list. "
                + "This MUST NOT be used in production environments.");
        return Optional.of(list.get(idx + 1).toCharArray());
    }

    private static String[] stripDevPasswordFlag(String... arguments) {
        List<String> list = new ArrayList<>(Arrays.asList(arguments));
        int idx = list.indexOf(DEV_PASSWORD_FLAG);
        if (idx >= 0) {
            if (idx + 1 < list.size()) {
                list.remove(idx + 1);
            }
            list.remove(idx);
        }
        return list.toArray(String[]::new);
    }
}
