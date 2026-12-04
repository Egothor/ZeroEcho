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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.eq;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.charset.StandardCharsets;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;
import zeroecho.core.alg.BootstrapAlgorithmIdentities;
import zeroecho.core.io.CancellationSignal;
import zeroecho.pki.api.PkiException;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.SemanticSigningService;
import zeroecho.pki.api.Validity;
import zeroecho.pki.api.audit.AccessContext;
import zeroecho.pki.api.audit.Principal;
import zeroecho.pki.api.audit.Purpose;
import zeroecho.pki.api.hybrid.sdk.HybridSdkFrame;
import zeroecho.pki.api.hybrid.sdk.HybridSdkProofs;
import zeroecho.pki.api.hybrid.sdk.HybridSdkValue;
import zeroecho.pki.api.hybrid.sdk.ParsedHybridSdkRequest;
import zeroecho.pki.api.hybrid.sdk.SdkIssuancePreview;
import zeroecho.pki.api.issuance.EndEntityIssuanceRequest;
import zeroecho.pki.api.profile.CertificateProfileRef;
import zeroecho.pki.api.request.X509EnrollmentPayload;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.server.enrollment.GeneratedCsrHybridProof;
import zeroecho.pki.server.enrollment.GeneratedCsrPolicy;
import zeroecho.pki.server.spi.PkiServerAuthenticationResult;
import zeroecho.pkix.GeneralName;
import zeroecho.pkix.csr.ApplicantCertificationRequest;
import zeroecho.pkix.csr.ApplicantKeyGeneration;

/** Real dual-role cryptographic proof tests against a controlled issuer-preview boundary. */
class GeneratedCsrHybridProofTest {
    private static final PkiId AUTHORITY = new PkiId("ca-selected");
    private static final PkiId ISSUER = new PkiId("issuer-selected");
    private static final PkiId PATH = new PkiId("path-selected");
    private static final String COMMITMENT = "a".repeat(64);
    private static final CertificateProfileRef PROFILE = new CertificateProfileRef("hybrid-profile", 1, new byte[32]);
    private static final RealmId REALM = new RealmId("example-realm");
    private static final Instant NOW = Instant.parse("2026-09-10T12:00:00Z");
    private static final Validity VALIDITY = new Validity(NOW, NOW.plusSeconds(3_600));
    private static final String ORIGIN = "https://example.invalid:443";
    private static final SecureRandom RANDOM = new SecureRandom();

    /**
     * Verifies both native proofs and reconstructs policy-bound evidence after generated keys are exported.
     *
     * @throws Exception if a fixture cannot sign or encode exact PKCS#10 and SDK frames
     */
    @Test
    void createsRealProofsAndRevalidatesWithoutApplicantPrivateKeys() throws Exception {
        Fixture fixture = fixture(PATH);
        Submitted retained = create(fixture);
        var evidence = retained.evidence();
        var parsed = HybridSdkProofs.parse(retained.csr());
        assertEquals(evidence.commitment(), HybridSdkProofs.verify(parsed, evidence.primary(),
                evidence.primaryProof(), evidence.alternativeProof(), NOW));
        assertEquals("applicant", new String(evidence.target().field(3), StandardCharsets.UTF_8));
        assertArrayEquals(HybridSdkFrame.hash(evidence.target().encode()), evidence.primary().field(17));
        assertEquals(9, HybridSdkFrame.decode(evidence.target().field(9)).kind());

        var approval = evidence.approval(fixture.session(), issuer(), request(retained.csr()), parsed);
        assertEquals(evidence.commitment(), approval.expectedF3());
        assertArrayEquals(evidence.alternativeProof(), approval.alternativeProof());
        verify(fixture.signing()).previewSdk(eq(issuer()), any(EndEntityIssuanceRequest.class),
                any(ParsedHybridSdkRequest.class), eq(Optional.of(VALIDITY)), eq(CancellationSignal.NONE));
    }

    /**
     * Rejects a corrupted alternative proof and a diverging later issuer-path preview.
     *
     * @throws Exception if the valid generated proof fixture cannot be constructed
     */
    @Test
    void rejectsTamperedAlternativeProofAndChangedBinding() throws Exception {
        Fixture fixture = fixture(PATH);
        Submitted retained = create(fixture);
        var evidence = retained.evidence();
        var parsed = HybridSdkProofs.parse(retained.csr());
        byte[] corrupted = evidence.alternativeProof();
        corrupted[corrupted.length - 1] ^= 1;
        var tampered = new GeneratedCsrHybridProof.Evidence(evidence.primary(), evidence.target(),
                evidence.primaryProof(), corrupted, evidence.commitment(), evidence.acceptedAt());
        assertThrows(PkiException.class, () -> tampered.approval(fixture.session(), issuer(), request(retained.csr()), parsed));
        assertThrows(IllegalArgumentException.class, () -> evidence.approval(fixture(new PkiId("other-path")).session(),
                issuer(), request(retained.csr()), parsed));
        assertThrows(IllegalStateException.class, () -> create(fixture(new PkiId("other-path"))));
    }

    private static Submitted create(Fixture fixture) throws Exception {
        try (var primary = ApplicantKeyGeneration.generate("ECDSA", Map.of("curve", "secp384r1"),
                "SHA384WITHECDSA", RANDOM);
                var alternative = ApplicantKeyGeneration.generate("ML-DSA-87", Map.of(), "ML-DSA-87", RANDOM)) {
            byte[] csr = ApplicantCertificationRequest.create(new X500Principal("CN=Applicant"),
                    List.of(new GeneralName.DnsName("service.example.invalid")), primary.publicKey(),
                    Optional.of(alternative.publicKey()), primary.signer()).encoded();
            var target = new GeneratedCsrPolicy.Target(AUTHORITY, PROFILE.profileId(), Optional.empty());
            var binding = new GeneratedCsrPolicy.Binding(target, PROFILE, ISSUER, PATH, COMMITMENT, COMMITMENT,
                    Optional.empty());
            var identity = new CertificateIdentityEvidence(REALM, COMMITMENT, COMMITMENT, Set.of(COMMITMENT), COMMITMENT);
            var actor = new PkiServerAuthenticationResult.Authenticated(AdministrativeAuthenticationMode.DIRECT_MTLS,
                    Optional.empty(), "applicant", Optional.of(identity));
            var proof = GeneratedCsrHybridProof.create(fixture.session(), binding, REALM, ORIGIN,
                    actor, csr, primary, alternative, NOW, RANDOM);
            char[] passphrase = "fixture export passphrase".toCharArray();
            assertTrue(primary.export(passphrase, RANDOM).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
            assertTrue(alternative.export(passphrase, RANDOM).startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----"));
            return new Submitted(csr, proof);
        }
    }

    private static Fixture fixture(PkiId path) {
        PkiSession session = mock(PkiSession.class);
        SemanticSigningService signing = mock(SemanticSigningService.class);
        SdkIssuancePreview preview = mock(SdkIssuancePreview.class);
        when(session.semanticSigning()).thenReturn(Optional.of(signing));
        when(signing.previewSdk(any(AccessContext.class), any(EndEntityIssuanceRequest.class),
                any(ParsedHybridSdkRequest.class), any(), any(CancellationSignal.class))).thenReturn(preview);
        when(preview.issuerCaId()).thenReturn(AUTHORITY);
        when(preview.issuerId()).thenReturn(ISSUER);
        when(preview.chainPathId()).thenReturn(path);
        when(preview.chainPathCommitment()).thenReturn(COMMITMENT);
        when(preview.profile()).thenReturn(PROFILE);
        when(preview.issuerCertificateSha512()).thenReturn("b".repeat(128));
        when(preview.bindingSetCommitment()).thenReturn("sha512:" + "c".repeat(128));
        when(preview.primaryIssuerBindingFrame()).thenReturn(issuerFrame(8,
                BootstrapAlgorithmIdentities.EC_P384_PUBLIC_KEY.canonicalForm(),
                BootstrapAlgorithmIdentities.ECDSA_SHA384.canonicalForm(), HybridSdkFrame.primaryAlgorithm()));
        when(preview.alternativeIssuerBindingFrame()).thenReturn(Optional.of(issuerFrame(9,
                BootstrapAlgorithmIdentities.ML_DSA_87_PUBLIC_KEY.canonicalForm(),
                BootstrapAlgorithmIdentities.ML_DSA_87_SIGNATURE.canonicalForm(), HybridSdkFrame.alternativeAlgorithm())));
        when(preview.effectiveSubjectValue()).thenReturn(HybridSdkValue.object(Map.of(
                "notBefore", HybridSdkValue.text(VALIDITY.notBefore().toString()),
                "notAfter", HybridSdkValue.text(VALIDITY.notAfter().toString()))));
        when(preview.disclosurePolicy()).thenReturn(HybridSdkValue.object(Map.of()));
        when(preview.targetExtensionValue()).thenReturn(HybridSdkValue.object(Map.of()));
        return new Fixture(session, signing);
    }

    private static HybridSdkFrame issuerFrame(int kind, String keyAlgorithm, String signatureAlgorithm, byte[] der) {
        return new HybridSdkFrame(kind, Map.of(
                1, "managed-issuer-key".getBytes(StandardCharsets.UTF_8),
                2, keyAlgorithm.getBytes(StandardCharsets.UTF_8),
                3, signatureAlgorithm.getBytes(StandardCharsets.UTF_8),
                4, der, 5, HexFormat.of().parseHex("b".repeat(128))));
    }

    private static AccessContext issuer() {
        return new AccessContext(new Principal("ADMIN_PRINCIPAL", "issuer-admin"), new Purpose("credential.issue"),
                Optional.empty(), Optional.empty());
    }

    private static EndEntityIssuanceRequest request(byte[] csr) {
        return new EndEntityIssuanceRequest(AUTHORITY, new X509EnrollmentPayload(X509EnrollmentPayload.Kind.PKCS10, csr),
                PROFILE.profileId(), Optional.empty());
    }

    private record Fixture(PkiSession session, SemanticSigningService signing) {
    }

    private record Submitted(byte[] csr, GeneratedCsrHybridProof.Evidence evidence) {
    }
}
