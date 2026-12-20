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
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.LinkOption;
import java.nio.file.Path;
import java.security.GeneralSecurityException;
import java.util.Arrays;

import tools.jackson.core.json.JsonFactory;
import tools.jackson.core.JsonGenerator;
import tools.jackson.core.ObjectWriteContext;
import zeroecho.core.alg.BootstrapAlgorithmIdentities;
import zeroecho.core.storage.KeyringPassword;
import zeroecho.core.storage.KeyringStore;
import zeroecho.pki.application.LocalPkiSessionConfiguration;
import zeroecho.pki.application.LocalSigningConfiguration;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.application.PkiSessionRuntimeDependencies;
import zeroecho.pki.spi.crypto.ManagedKeyGeneration;
import zeroecho.sdk.util.BouncyCastleActivator;

/**
 * Noninteractive managed CA key generation for local PKI automation.
 *
 * <p>The caller owns the durable reservation and must record it before invocation.
 * Generation commits an encrypted key pair using the existing managed key provider.
 * Successful output contains only the public key reference. The same reservation
 * must never be resubmitted as a new generation attempt after an uncertain failure.</p>
 */
public final class LocalCaKeyCli {
    private static final String RESERVATION_PATTERN = "[0-9a-f]{64}";
    private static final int SUCCESS = 0;
    private static final int INVALID_ARGUMENTS = 2;
    private static final int GENERATION_FAILED = 8;
    private static final int ARGUMENT_COUNT = 3;

    private LocalCaKeyCli() { }

    /**
     * Generates one managed key pair and closes its local PKI session before rendering the result.
     *
     * @param arguments configuration file, durable reservation identity, and exact generation parameters;
     *        or {@code --describe PARAMETERS} for the public algorithm descriptor
     */
    public static void main(String... arguments) {
        int status = run(arguments);
        if (status != SUCCESS) {
            System.exit(status);
        }
    }

    // This process boundary intentionally hides exception messages and causes that may contain private provider data.
    @SuppressWarnings("PMD.AvoidCatchingGenericException")
    private static int run(String... arguments) {
        if (arguments.length == 2 && "--describe".equals(arguments[0])) {
            return describe(arguments[1]);
        }
        if (arguments.length != ARGUMENT_COUNT || !arguments[1].matches(RESERVATION_PATTERN)) {
            return invalid();
        }
        ManagedKeyGeneration.Parameters parameters;
        Path config;
        try {
            parameters = ManagedKeyGeneration.Parameters.valueOf(arguments[2]);
            config = Path.of(arguments[0]);
        } catch (IllegalArgumentException failure) {
            return invalid();
        }
        try {
            ManagedKeyGeneration.Result generated = generate(config, arguments[1], parameters);
            print(parameters, generated.keyRef().value());
            return SUCCESS;
        } catch (IOException | GeneralSecurityException | RuntimeException failure) {
            System.err.println("CA key generation failed; inspect the retained reservation and keyring before recovery.");
            return GENERATION_FAILED;
        }
    }

    private static int invalid() {
        System.err.println("Usage: LocalCaKeyCli CONFIG RESERVATION_SHA256 ECDSA_P384|RSA_4096|ML_DSA_87");
        System.err.println("       LocalCaKeyCli --describe PARAMETERS");
        return INVALID_ARGUMENTS;
    }

    private static ManagedKeyGeneration.Result generate(Path config, String reservation,
            ManagedKeyGeneration.Parameters parameters) throws IOException, GeneralSecurityException {
        LocalPkiSessionConfiguration configuration = PkiCliConfiguration.read(config);
        LocalSigningConfiguration signing = configuration.signing().orElseThrow();
        String environment = signing.unlockEnvironmentVariable().orElseThrow();
        String keyringValue = signing.provider().properties().get("keyringPath");
        if (keyringValue == null || keyringValue.isBlank()) {
            throw new IllegalArgumentException("The signing provider keyring path is required");
        }
        Path keyring = Path.of(keyringValue);
        BouncyCastleActivator.init();
        initializeKeyring(keyring, environment);
        PkiSessionRuntimeDependencies dependencies =
                PkiSessionRuntimeDependencies.withKeyringUnlockProvider(() -> password(environment));
        try (PkiSession session = PkiSession.openLocal(configuration, dependencies)) {
            return session.managedKeyGeneration().orElseThrow().generate(reservation, parameters);
        }
    }

    private static void initializeKeyring(Path keyring, String environment)
            throws IOException, GeneralSecurityException {
        try (KeyringPassword password = password(environment)) {
            if (Files.notExists(keyring, LinkOption.NOFOLLOW_LINKS)) {
                // KeyringStore.create performs owner-only, exclusive, durable publication.
                try (KeyringStore store = KeyringStore.create(keyring, password)) {
                    if (!store.aliases().isEmpty()) {
                        throw new IOException("New keyring must be empty");
                    }
                }
            } else if (!Files.isRegularFile(keyring, LinkOption.NOFOLLOW_LINKS)) {
                throw new IOException("Keyring must be a regular file");
            }
        }
    }

    private static KeyringPassword password(String environment) throws IOException {
        String value = System.getenv(environment);
        if (value == null || value.isEmpty()) {
            throw new IOException("Configured unlock source is unavailable");
        }
        char[] secret = value.toCharArray();
        try {
            return new KeyringPassword(secret);
        } finally {
            Arrays.fill(secret, '\0');
        }
    }

    private static int describe(String argument) {
        try {
            print(ManagedKeyGeneration.Parameters.valueOf(argument), null);
            return SUCCESS;
        } catch (IllegalArgumentException failure) {
            return invalid();
        }
    }

    private static void print(ManagedKeyGeneration.Parameters parameters, String keyRef) {
        ByteArrayOutputStream encoded = new ByteArrayOutputStream();
        try (JsonGenerator generator = new JsonFactory().createGenerator(ObjectWriteContext.empty(), encoded)) {
            generator.writeStartObject();
            if (keyRef != null) {
                generator.writeStringProperty("keyRef", keyRef);
            }
            generator.writeStringProperty("keyFamily", switch (parameters) {
                case ECDSA_P384 -> "ECDSA";
                case RSA_4096 -> "RSA";
                case ML_DSA_87 -> "ML-DSA";
            });
            generator.writeStringProperty("signatureAlgorithmId", (switch (parameters) {
                case ECDSA_P384 -> BootstrapAlgorithmIdentities.ECDSA_SHA384;
                case RSA_4096 -> BootstrapAlgorithmIdentities.RSA_PKCS1_SHA384;
                case ML_DSA_87 -> BootstrapAlgorithmIdentities.ML_DSA_87_SIGNATURE;
            }).canonicalForm());
            generator.writeEndObject();
        }
        System.out.println(encoded.toString(StandardCharsets.UTF_8));
    }
}
