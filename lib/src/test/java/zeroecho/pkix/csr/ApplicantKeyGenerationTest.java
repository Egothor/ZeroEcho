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

package zeroecho.pkix.csr;

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringReader;
import java.security.AlgorithmParameters;
import java.security.KeyFactory;
import java.security.SecureRandom;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.PSSParameterSpec;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.bouncycastle.jcajce.interfaces.LMSPrivateKey;
import org.bouncycastle.jcajce.interfaces.XMSSPrivateKey;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.junit.jupiter.api.Test;
import zeroecho.core.alg.EgothorAlgorithmOids;
import zeroecho.pkix.AlgorithmIdentifier;
import zeroecho.pkix.Pkix;

class ApplicantKeyGenerationTest {
    private static final SecureRandom RANDOM = new SecureRandom();
    private static final char[] PASSPHRASE = "test export passphrase".toCharArray();
    private static final X500Principal SUBJECT = new X500Principal("CN=Applicant");

    /** Exercises non-preset modulus size, exact PSS and one-way export. */
    @Test
    void createsExactRsaPssCsrAndClosesBeforeKeyReuse() throws Exception {
        Map<String, Integer> parameters = Map.of("bits", 2304, "publicExponent", 65537);
        try (var key = ApplicantKeyGeneration.generate("RSA", parameters, "SHA384WITHRSAANDMGF1", RANDOM)) {
            RSAPublicKey publicKey = (RSAPublicKey) key.publicKey();
            assertEquals(2304, publicKey.getModulus().bitLength());
            var signer = key.signer();
            assertEquals(AlgorithmIdentifier.ParameterForm.EXACT_DER, signer.algorithm().parameterForm());
            assertThrows(IllegalStateException.class, key::signer);
            assertThrows(IllegalStateException.class, () -> key.export(PASSPHRASE, RANDOM));
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    publicKey, Optional.empty(), signer);
            assertTrue(request.verifySelfSignature());
            assertEquals(signer.algorithm(), request.signatureAlgorithm());
            assertThrows(IllegalStateException.class, signer::signature);
            assertTrue(key.export(PASSPHRASE, RANDOM).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
            assertThrows(IllegalStateException.class, key::signer);
            assertThrows(IllegalStateException.class, () -> key.export(PASSPHRASE, RANDOM));
            assertEquals(publicKey, key.publicKey());
        }
    }

    /** Rejects unsupported parameters, wrong parameter kinds and foreign signature options. */
    @Test
    void validatesCatalogSelectionWithoutFallback() {
        var catalog = ApplicantKeyGeneration.capabilities();
        assertTrue(catalog.stream().anyMatch(value -> "ML-DSA-87".equals(value.id())));
        assertTrue(catalog.stream().anyMatch(value -> "SLH-DSA-SHAKE-256F".equals(value.id())));
        assertThrows(UnsupportedOperationException.class, catalog::clear);
        ApplicantKeyGeneration.validate("RSA", Map.of("bits", 8192, "publicExponent", 65537), "SHA384WITHRSA");
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.validate("RSA",
                Map.of("bits", 8200, "publicExponent", 65537), "SHA384WITHRSA"));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.generate("RSA",
                Map.of("bits", 2311, "publicExponent", 65537), "SHA384WITHRSA", RANDOM));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.generate("RSA",
                Map.of("bits", "2304", "publicExponent", 65537), "SHA384WITHRSA", RANDOM));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.generate("Ed25519",
                Map.of(), "Ed448", RANDOM));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.generate("unknown",
                Map.of(), "Ed448", RANDOM));
    }

    /** Accepts a policy-resolved PSS tuple and preserves its unequal hash and mask digests. */
    @Test
    void acceptsExactParameterizedPssAndRejectsOversizedSaltBeforeGeneration() throws Exception {
        Map<String, Integer> generation = Map.of("bits", 2048, "publicExponent", 65537);
        AlgorithmIdentifier selection = pss(18);
        ApplicantKeyGeneration.validate("RSA", generation, selection);
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.validate("RSA",
                generation, pss(4096)));
        try (var key = ApplicantKeyGeneration.generate("RSA", generation, selection, RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertEquals(selection, request.signatureAlgorithm());
            assertTrue(request.verifySelfSignature());
        }
    }

    /** Discovers independently selected PSS parameters and resolves canonical explicit DER before generation. */
    @Test
    void generatedPssCatalogChoiceUsesTheSubmittedDigestMaskAndSalt() throws Exception {
        var capability = ApplicantKeyGeneration.capabilities().stream().filter(entry -> entry.id().equals("RSA-PSS"))
                .findFirst().orElseThrow();
        assertEquals("RSA", capability.family());
        assertEquals(List.of("bits", "publicExponent", "hash", "mgfHash", "saltLength"),
                capability.parameters().stream().map(ApplicantKeyGeneration.Parameter::name).toList());
        Map<String, ?> parameters = Map.of("bits", 2048, "publicExponent", 65537, "hash", "SHA-384",
                "mgfHash", "SHA-256", "saltLength", 20);
        AlgorithmIdentifier selected = ApplicantKeyGeneration.resolveSignature("RSA-PSS", parameters, "RSA-PSS");
        AlgorithmParameters decoded = AlgorithmParameters.getInstance("RSASSA-PSS");
        decoded.init(selected.parameters());
        PSSParameterSpec exact = decoded.getParameterSpec(PSSParameterSpec.class);
        assertEquals("SHA-384", exact.getDigestAlgorithm());
        assertEquals("SHA-256", ((MGF1ParameterSpec) exact.getMGFParameters()).getDigestAlgorithm());
        assertEquals(20, exact.getSaltLength());
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.resolveSignature("RSA-PSS",
                Map.of("bits", 2048, "publicExponent", 65537, "hash", "SHA-384", "mgfHash", "SHA-256", "saltLength", 207),
                "RSA-PSS"));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.resolveSignature("RSA-PSS",
                parameters, "SHA384WITHRSA"));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.validate("RSA-PSS", parameters, pss(18)));
        try (var key = ApplicantKeyGeneration.generate("RSA-PSS", parameters, "RSA-PSS", RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertEquals(selected, request.signatureAlgorithm());
            assertTrue(request.verifySelfSignature());
        }
    }

    private static AlgorithmIdentifier pss(int saltLength) throws Exception {
        AlgorithmParameters parameters = AlgorithmParameters.getInstance("RSASSA-PSS");
        parameters.init(new PSSParameterSpec("SHA-384", "MGF1", MGF1ParameterSpec.SHA256, saltLength, 1));
        return AlgorithmIdentifier.exact("1.2.840.113549.1.1.10", parameters.getEncoded());
    }

    /** Creates and verifies a CSR using a specific native post-quantum parameter set. */
    @Test
    void verifiesExactMlDsaCsr() throws Exception {
        try (var key = ApplicantKeyGeneration.generate("ML-DSA-65", Map.of(), "ML-DSA-65", RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertEquals(AlgorithmIdentifier.absent("2.16.840.1.101.3.4.3.18"), request.signatureAlgorithm());
            assertArrayEquals(key.publicKey().getEncoded(), request.publicKey().getEncoded());
            assertTrue(request.verifySelfSignature());
        }
    }

    /** Keeps the private SPHINCS+ binding distinct from the native SLH-DSA representation. */
    @Test
    void emitsExactPrivateSphincsPlusAndOnlyItsFrozenParameterSet() throws Exception {
        Map<String, String> parameters = Map.of("parameterSet", "SHAKE-256s");
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.validate("SPHINCS+",
                Map.of("parameterSet", "SHA2-128f"), "SPHINCS+"));
        assertThrows(IllegalArgumentException.class, () -> ApplicantKeyGeneration.validate("SPHINCS+", parameters,
                "SLH-DSA-SHAKE-256S"));
        try (var key = ApplicantKeyGeneration.generate("SPHINCS+", parameters, "SPHINCS+", RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertEquals(AlgorithmIdentifier.absent(EgothorAlgorithmOids.OID_SPHINCS_PLUS_CSR_SIGNATURE),
                    request.signatureAlgorithm());
            assertArrayEquals(key.publicKey().getEncoded(), request.subjectPublicKeyInfo());
            assertEquals(AlgorithmIdentifier.absent(EgothorAlgorithmOids.OID_SPHINCS_PLUS_SPKI),
                    Pkix.subjectPublicKeyAlgorithm(request.subjectPublicKeyInfo()));
            byte[] nativeSpki = Pkix.subjectPublicKeyBytes(request.subjectPublicKeyInfo());
            assertEquals(AlgorithmIdentifier.absent("2.16.840.1.101.3.4.3.30"),
                    Pkix.subjectPublicKeyAlgorithm(nativeSpki));
            assertArrayEquals(nativeSpki, request.publicKey().getEncoded());
            assertTrue(request.verifySelfSignature());
            assertTrue(key.export(PASSPHRASE, RANDOM).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
        }
    }

    /** Round-trips two consumed LMS signing positions into the encrypted export. */
    @Test
    void lmsExportContainsStateAfterCsrAndAdditionalProof() throws Exception {
        Map<String, ?> parameters = Map.of("digest", "SHA256", "nodeBytes", "32", "height", 5, "winternitz", "4");
        try (var key = ApplicantKeyGeneration.generate("LMS", parameters, "LMS", RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertTrue(request.verifySelfSignature());
            var proof = key.signer();
            proof.contentStream().write(new byte[] {1, 2, 3});
            assertTrue(proof.signature().length > 0);
            LMSPrivateKey exported = (LMSPrivateKey) KeyFactory.getInstance("LMS", new BouncyCastleProvider())
                    .generatePrivate(new PKCS8EncodedKeySpec(decrypt(key.export(PASSPHRASE, RANDOM))));
            assertEquals(2, exported.getIndex());
        }
    }

    /** Round-trips the next XMSS signing position after CSR generation. */
    @Test
    void xmssExportContainsPostCsrState() throws Exception {
        try (var key = ApplicantKeyGeneration.generate("XMSS", Map.of("parameterSet", "SHA2_10_256"), "XMSS", RANDOM)) {
            CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                    key.publicKey(), Optional.empty(), key.signer());
            assertTrue(request.verifySelfSignature());
            XMSSPrivateKey exported = (XMSSPrivateKey) KeyFactory.getInstance("XMSS", new BouncyCastleProvider())
                    .generatePrivate(new PKCS8EncodedKeySpec(decrypt(key.export(PASSPHRASE, RANDOM))));
            assertEquals(1, exported.getIndex());
        }
    }

    private static byte[] decrypt(String pem) throws Exception {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            var encrypted = (PKCS8EncryptedPrivateKeyInfo) parser.readObject();
            return encrypted.decryptPrivateKeyInfo(new JceOpenSSLPKCS8DecryptorProviderBuilder()
                    .setProvider(new BouncyCastleProvider()).build(PASSPHRASE)).getEncoded();
        }
    }
}
