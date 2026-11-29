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
package zeroecho.core.storage;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import java.nio.file.Path;
import java.security.Key;
import java.security.KeyPair;
import java.security.PublicKey;
import java.util.Arrays;
import java.util.List;

import javax.crypto.spec.SecretKeySpec;
import javax.security.auth.Destroyable;

import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import zeroecho.core.CryptoAlgorithm;
import zeroecho.core.CryptoAlgorithms;
import zeroecho.core.KeyOperation;
import zeroecho.core.KeyOperationInfo;
import zeroecho.core.spec.AlgorithmKeySpec;
import zeroecho.core.spi.AsymmetricKeyPairGenerator;
import zeroecho.sdk.util.BouncyCastleActivator;

/**
 * Contract and regression tests for keyring import registry.
 */
class KeyringImportRegistryTest {
    /**
     * Initializes the cryptographic providers and shared fixtures used by the tests.
     */
    @BeforeAll
    static void initializeProviders() {
        BouncyCastleActivator.init();
    }

    /**
     * Persistent importer matrix is closed unique and executable.
     *
     * @throws Exception if fixture setup, invocation, or cleanup fails
     */
    @Test
    void persistentImporterMatrixIsClosedUniqueAndExecutable() throws Exception {
        start("persistentImporterMatrixIsClosedUniqueAndExecutable");
        List<KeyringImportRegistry.PersistentMapping> mappings = KeyringImportRegistry.mappings();
        assertEquals(21, count(mappings, KeyringStore.Kind.PUBLIC_KEY));
        assertEquals(21, count(mappings, KeyringStore.Kind.PRIVATE_KEY));
        assertEquals(6, count(mappings, KeyringStore.Kind.SECRET_KEY));
        assertEquals(mappings.size(), mappings.stream().distinct().count());

        for (KeyringImportRegistry.PersistentMapping mapping : mappings) {
            KeyringImportRegistry.validateMapping(mapping.algorithmId(), mapping.kind(), mapping.encoding(),
                    mapping.hmacVariant());
        }
        roundTripAsymmetricMappings(mappings);
        roundTripSecretMappings(mappings);
        assertEquals(KeyringException.Code.KEYRING_IMPORT_MAPPING_INVALID,
                assertThrows(KeyringException.class,
                        () -> KeyringImportRegistry.validateMapping("RSA", KeyringStore.Kind.SECRET_KEY,
                                KeyringStore.Encoding.RAW, KeyringImportRegistry.HmacVariant.NONE))
                        .code());
        System.out.println("...mapping-count=" + mappings.size());
        ok();
    }

    @Test
    void rejectsRetiredClassicMcElieceMapping() {
        assertEquals(KeyringException.Code.KEYRING_IMPORT_MAPPING_INVALID,
                assertThrows(KeyringException.class,
                        () -> KeyringImportRegistry.validateMapping("CMCE", KeyringStore.Kind.PUBLIC_KEY,
                                KeyringStore.Encoding.X509, KeyringImportRegistry.HmacVariant.NONE))
                        .code());
    }

    /**
     * Alternate provider standard encoding uses canonical importer.
     *
     * @param temporaryDirectory fixture value supplied for this test case
     * @throws Exception if fixture setup, invocation, or cleanup fails
     */
    @Test
    void alternateProviderStandardEncodingUsesCanonicalImporter(@TempDir Path temporaryDirectory) throws Exception {
        start("alternateProviderStandardEncodingUsesCanonicalImporter");
        java.security.KeyPairGenerator generator = java.security.KeyPairGenerator.getInstance("RSA", "BC");
        generator.initialize(2048);
        KeyPair pair = generator.generateKeyPair();
        byte[] encoded = pair.getPublic().getEncoded();
        Key imported = null;
        PublicKey reopened = null;
        byte[] importedEncoding = null;
        byte[] reopenedEncoding = null;
        try {
            imported = KeyringImportRegistry.importKey("RSA", KeyringStore.Kind.PUBLIC_KEY, KeyringStore.Encoding.X509,
                    KeyringImportRegistry.HmacVariant.NONE, encoded);
            importedEncoding = imported.getEncoded();
            assertArrayEquals(encoded, importedEncoding);
            assertEquals("RSA", imported.getAlgorithm());
            assertNotEquals(pair.getPublic().getClass(), imported.getClass());
            Path path = temporaryDirectory.resolve("alternate-provider.zek");
            try (KeyringPassword password = password(); KeyringStore store = KeyringStore.create(path, password)) {
                store.putPublic("alternate", "RSA", pair.getPublic());
            }
            try (KeyringPassword password = password(); KeyringStore store = KeyringStore.open(path, password)) {
                reopened = store.getPublic("alternate");
                reopenedEncoding = reopened.getEncoded();
                assertArrayEquals(encoded, reopenedEncoding);
            }
        } finally {
            wipe(encoded);
            wipe(importedEncoding);
            wipe(reopenedEncoding);
            destroy(imported);
            destroy(reopened);
        }
        ok();
    }

    private static long count(List<KeyringImportRegistry.PersistentMapping> mappings, KeyringStore.Kind kind) {
        return mappings.stream().filter(mapping -> mapping.kind() == kind).count();
    }

    private static void roundTripAsymmetricMappings(List<KeyringImportRegistry.PersistentMapping> mappings)
            throws Exception {
        List<String> algorithms = mappings.stream().filter(mapping -> mapping.kind() == KeyringStore.Kind.PUBLIC_KEY)
                .map(KeyringImportRegistry.PersistentMapping::algorithmId).toList();
        for (String algorithmId : algorithms) {
            KeyPair pair = generatePair(algorithmId);
            roundTrip(mapping(mappings, algorithmId, KeyringStore.Kind.PUBLIC_KEY), pair.getPublic());
            roundTrip(mapping(mappings, algorithmId, KeyringStore.Kind.PRIVATE_KEY), pair.getPrivate());
        }
    }

    private static void roundTripSecretMappings(List<KeyringImportRegistry.PersistentMapping> mappings)
            throws Exception {
        for (KeyringImportRegistry.PersistentMapping mapping : mappings) {
            if (mapping.kind() != KeyringStore.Kind.SECRET_KEY) {
                continue;
            }
            String jcaName = switch (mapping.algorithmId()) {
                case "AES" -> "AES";
                case "CHACHA20", "CHACHA20-POLY1305" -> "ChaCha20";
                case "HMAC" -> mapping.hmacVariant().jcaName();
                default -> throw new AssertionError("Unexpected secret mapping");
            };
            byte[] material = new byte[32];
            Arrays.fill(material, (byte) (mapping.hmacVariant().code() + 1));
            try {
                roundTrip(mapping, new SecretKeySpec(material, jcaName));
            } finally {
                wipe(material);
            }
        }
    }

    @SuppressWarnings({ "rawtypes", "unchecked" })
    private static KeyPair generatePair(String algorithmId) throws Exception {
        CryptoAlgorithm algorithm = CryptoAlgorithms.require(algorithmId);
        KeyOperationInfo generation = algorithm.keyOperations().stream()
                .filter(info -> info.operation() == KeyOperation.ASYMMETRIC_KEY_PAIR_GENERATE)
                .filter(info -> info.defaultSpec() != null).findFirst()
                .orElseThrow(() -> new AssertionError("No default key-pair generation mapping for " + algorithmId));
        AsymmetricKeyPairGenerator generator = algorithm.asymmetricKeyPairGenerator(generation.specType());
        return generator.generateKeyPair(generation.defaultSpec());
    }

    private static KeyringImportRegistry.PersistentMapping mapping(
            List<KeyringImportRegistry.PersistentMapping> mappings, String algorithmId, KeyringStore.Kind kind) {
        return mappings.stream()
                .filter(candidate -> candidate.algorithmId().equals(algorithmId) && candidate.kind() == kind)
                .findFirst().orElseThrow();
    }

    private static void roundTrip(KeyringImportRegistry.PersistentMapping mapping, Key source) throws Exception {
        byte[] encoded = source.getEncoded();
        Key imported = null;
        byte[] reconstructed = null;
        try {
            imported = KeyringImportRegistry.importKey(mapping.algorithmId(), mapping.kind(), mapping.encoding(),
                    mapping.hmacVariant(), encoded);
            reconstructed = imported.getEncoded();
            assertArrayEquals(encoded, reconstructed);
        } finally {
            wipe(encoded);
            wipe(reconstructed);
            destroy(imported);
        }
    }

    private static void destroy(Key key) {
        if (key instanceof Destroyable destroyable) {
            try {
                destroyable.destroy();
            } catch (Exception exception) {
                // Provider keys may advertise but not implement destruction.
            }
        }
    }

    private static void wipe(byte[] value) {
        if (value != null) {
            Arrays.fill(value, (byte) 0);
        }
    }

    private static KeyringPassword password() {
        char[] value = "alternate-provider-test".toCharArray();
        try {
            return new KeyringPassword(value);
        } finally {
            Arrays.fill(value, '\0');
        }
    }

    private static void start(String method) {
        System.out.println(method);
    }

    private static void ok() {
        System.out.println("...ok");
    }
}
