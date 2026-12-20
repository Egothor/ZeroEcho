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
package zeroecho.pki.server.enrollment;

import java.io.OutputStream;
import zeroecho.pki.api.audit.AccessContext;
import zeroecho.pki.api.audit.Principal;
import zeroecho.pki.api.audit.Purpose;
import zeroecho.pki.server.CertificateIdentityEvidence;
import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Instant;
import java.util.HexFormat;
import java.util.Map;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import zeroecho.core.io.CancellationSignal;
import zeroecho.pki.server.RealmId;
import zeroecho.pki.api.Validity;
import zeroecho.pki.api.hybrid.sdk.HybridSdkFrame;
import zeroecho.pki.api.hybrid.sdk.HybridSdkProofs;
import zeroecho.pki.api.hybrid.sdk.HybridSdkValue;
import zeroecho.pki.api.hybrid.sdk.ParsedHybridSdkRequest;
import zeroecho.pki.api.hybrid.sdk.SdkIssuanceApproval;
import zeroecho.pki.api.hybrid.sdk.SdkIssuancePreview;
import zeroecho.pki.api.issuance.EndEntityIssuanceRequest;
import zeroecho.pki.api.request.X509EnrollmentPayload;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.server.AdministrativeAuthenticationMode;
import zeroecho.pki.server.spi.PkiServerAuthenticationResult;
import zeroecho.pkix.csr.ApplicantKeyGeneration;
import zeroecho.pkix.sign.ContentSigner;

/** Creates and reconstructs public SDK proof evidence from one server-generated applicant key set. */
public final class GeneratedCsrHybridProof {
    private static final String CARRIER = "admin-http-v1";

    private GeneratedCsrHybridProof() { }

    /**
     * Public dual proof retained with the accepted request. This evidence does not authorize issuance.
     * @param primary exact signed F1 challenge
     * @param target exact proposed F7 issuance target
     * @param primaryProof signature by the generated primary subject key
     * @param alternativeProof signature by the generated alternative subject key
     * @param commitment verified F3 commitment
     * @param acceptedAt server time at which both signatures were verified
     */
    public record Evidence(HybridSdkFrame primary, HybridSdkFrame target, byte[] primaryProof, byte[] alternativeProof,
            String commitment, Instant acceptedAt) {
        /**
         * Snapshots proof bytes and checks their wire bounds.
         * @param primary exact signed primary challenge
         * @param target exact proposed issuance target
         * @param primaryProof primary signature
         * @param alternativeProof alternative signature
         * @param commitment verified combined proof commitment
         * @param acceptedAt server acceptance instant
         */
        public Evidence {
            Objects.requireNonNull(acceptedAt, "acceptedAt");
            if (primary.kind() != 1 || target.kind() != 7 || primaryProof.length == 0 || primaryProof.length > 104
                    || alternativeProof.length != 4627 || !commitment.matches("sha512:[0-9a-f]{128}")) {
                throw new IllegalArgumentException("Invalid generated CSR hybrid proof");
            }
            primaryProof = primaryProof.clone();
            alternativeProof = alternativeProof.clone();
        }

        /**
         * Copies the primary proof so callers cannot modify the retained evidence.
         * @return an owned copy of the primary proof
         */
        @Override public byte[] primaryProof() { return primaryProof.clone(); }

        /**
         * Copies the alternative proof so callers cannot modify the retained evidence.
         * @return an owned copy of the alternative proof
         */
        @Override public byte[] alternativeProof() { return alternativeProof.clone(); }

        /**
         * Reconstructs the signing proof at the retained absolute validity. The signing service
         * independently verifies the retained proof and exact target before executing an authorized issuance.
         * @param session realm-owned PKI services
         * @param access authenticated issuer execution context
         * @param request exact correlated public issuance request
         * @param parsed verified original dual-subject CSR
         * @return public proof and fresh authoritative preview at the frozen validity
         */
        public SdkIssuanceApproval approval(PkiSession session, AccessContext access,
                EndEntityIssuanceRequest request, ParsedHybridSdkRequest parsed) {
            Map<String, HybridSdkValue> subject = HybridSdkValue.decode(target.field(15)).objectFields();
            Validity validity = new Validity(Instant.parse(subject.get("notBefore").textValue()),
                    Instant.parse(subject.get("notAfter").textValue()));
            SdkIssuancePreview preview = session.semanticSigning().orElseThrow().previewSdk(access, request, parsed,
                    Optional.of(validity), CancellationSignal.NONE);
            String applicant = new String(target.field(3), StandardCharsets.UTF_8);
            String verified = HybridSdkProofs.verify(parsed, primary, primaryProof, alternativeProof, acceptedAt);
            if (!verified.equals(commitment) || !MessageDigest.isEqual(HybridSdkFrame.hash(target.encode()), primary.field(17))
                    || !MessageDigest.isEqual(target.encode(), GeneratedCsrHybridProof.target(applicant, parsed, preview).encode())) {
                throw new IllegalArgumentException("Invalid retained generated CSR proof");
            }
            return new SdkIssuanceApproval(preview, primary, target, primaryProof, alternativeProof, commitment, acceptedAt);
        }
    }

    /**
     * Creates both proofs from transient applicant keys and verifies them before handing over the keys.
     * @param session realm services used for a read-only issuer preview
     * @param binding exact selected receiving CA, profile and issuer path
     * @param realm authenticated realm ID
     * @param origin configured canonical administrative HTTPS origin
     * @param actor actual transport-authenticated submitting actor
     * @param csr exact dual-subject PKCS#10 bytes
     * @param primary generated key handle used as the primary subject key
     * @param alternative generated key handle used as the alternative subject key
     * @param now authoritative server time used to verify the proofs
     * @param random source for ephemeral proof nonces
     * @return public evidence independently verifiable after key export
     * @throws IOException if a proof signer cannot accept the message
     * @throws GeneralSecurityException if the proof signer cannot be initialized
     */
    // The creation boundary receives exact policy, identity, transient key handles and authoritative time explicitly.
    @SuppressWarnings("PMD.ExcessiveParameterList")
    public static Evidence create(PkiSession session, GeneratedCsrPolicy.Binding binding, RealmId realm,
            String origin, PkiServerAuthenticationResult.Authenticated actor, byte[] csr,
            ApplicantKeyGeneration.KeyHandle primary, ApplicantKeyGeneration.KeyHandle alternative,
            Instant now, SecureRandom random) throws IOException, GeneralSecurityException {
        ParsedHybridSdkRequest parsed = HybridSdkProofs.parse(csr);
        EndEntityIssuanceRequest request = new EndEntityIssuanceRequest(binding.target().authorityId(),
                new X509EnrollmentPayload(X509EnrollmentPayload.Kind.PKCS10, csr), binding.profile().profileId(), Optional.empty());
        AccessContext access = new AccessContext(new Principal("ADMIN_PRINCIPAL",
                actor.endClientPrincipalId()), new Purpose("request.generate"), Optional.empty(), Optional.empty());
        SdkIssuancePreview preview = session.semanticSigning().orElseThrow().previewSdk(access, request, parsed,
                Optional.empty(), CancellationSignal.NONE);
        if (!binding.profile().equals(preview.profile()) || !binding.issuerId().equals(preview.issuerId())
                || !binding.pathId().equals(preview.chainPathId()) || !binding.pathCommitment().equals(preview.chainPathCommitment())) {
            throw new IllegalStateException("Generated CSR issuer policy changed");
        }
        HybridSdkFrame target = target(actor.endClientPrincipalId(), parsed, preview);
        HybridSdkFrame authentication = authentication(realm, actor);
        HybridSdkFrame challenge = challenge(realm, origin, csr, parsed, target, authentication, now, random);
        byte[] first = sign(primary.signer(), challenge);
        byte[] second = sign(alternative.signer(), new HybridSdkFrame(2, challenge.fields()));
        String commitment = HybridSdkProofs.verify(parsed, challenge, first, second, now);
        return new Evidence(challenge, target, first, second, commitment, now);
    }

    private static HybridSdkFrame target(String actor, ParsedHybridSdkRequest parsed, SdkIssuancePreview preview) {
        HybridSdkValue arguments = HybridSdkValue.object(Map.of(
                "requestId", HybridSdkValue.text(parsed.primary().requestId().value()),
                "profileId", HybridSdkValue.text(preview.profile().profileId()),
                "issuerCaId", HybridSdkValue.text(preview.issuerCaId().value())));
        Map<Integer, byte[]> fields = new TreeMap<>();
        fields.put(1, bytes("credential.issue"));
        fields.put(2, arguments.encode());
        fields.put(3, bytes(actor));
        fields.put(4, bytes(preview.issuerCaId().value()));
        fields.put(5, bytes(preview.issuerId().value()));
        fields.put(6, bytes(preview.chainPathId().value()));
        fields.put(7, bytes("sha512:" + preview.issuerCertificateSha512()));
        fields.put(8, preview.primaryIssuerBindingFrame().encode());
        fields.put(9, preview.alternativeIssuerBindingFrame().map(HybridSdkFrame::encode).orElseGet(() -> new byte[0]));
        fields.put(10, bytes(preview.profile().profileId()));
        fields.put(11, time(preview.profile().profileVersion()));
        fields.put(12, bytes("sha256:" + HexFormat.of().formatHex(preview.profile().canonicalSha256())));
        fields.put(13, bytes(preview.bindingSetCommitment()));
        // Generation is not an issuer approval. A later signer authorizes the frozen target independently.
        fields.put(14, bytes("sha512:" + HexFormat.of().formatHex(HybridSdkFrame.hash(bytes("generated-csr-unapproved")))));
        fields.put(15, preview.effectiveSubjectValue().encode());
        fields.put(16, preview.disclosurePolicy().encode());
        fields.put(17, preview.targetExtensionValue().encode());
        return new HybridSdkFrame(7, fields);
    }

    private static HybridSdkFrame authentication(RealmId realm, PkiServerAuthenticationResult.Authenticated actor) {
        CertificateIdentityEvidence evidence = actor.credentialEvidence().filter(value -> value.realmId().equals(realm)).orElseThrow(SecurityException::new);
        HybridSdkValue values = HybridSdkValue.object(Map.of(
                "canonicalKeySha256", HybridSdkValue.text(evidence.canonicalKeySha256()),
                "issuerSerialSha256", HybridSdkValue.text(evidence.issuerSerialSha256()),
                "transportPrincipalId", HybridSdkValue.text(actor.transportPrincipalId().orElse(""))));
        String mode = actor.mode() == AdministrativeAuthenticationMode.DIRECT_MTLS ? "direct-mtls-v1" : "trusted-proxy-mtls-v1";
        return new HybridSdkFrame(6, Map.of(1, bytes(actor.endClientPrincipalId()), 2, bytes(mode),
                3, HybridSdkFrame.hash(bytes("sha256:" + evidence.certificateSha256())), 4, bytes(CARRIER), 5, values.encode()));
    }

    private static HybridSdkFrame challenge(RealmId realm, String origin, byte[] csr, ParsedHybridSdkRequest parsed,
            HybridSdkFrame target, HybridSdkFrame auth, Instant now, SecureRandom random) {
        Map<Integer, byte[]> fields = new TreeMap<>();
        fields.put(1, bytes("zeroecho-hybrid-sdk-v1"));
        fields.put(2, bytes(realm.value()));
        for (int tag = 3; tag <= 6; tag++) {
            byte[] nonce = new byte[32]; // NOPMD AvoidInstantiatingObjectsInLoops - Independently owned, random nonce bytes for each challenge field.
            random.nextBytes(nonce);
            fields.put(tag, nonce);
        }
        fields.put(7, time(now.getEpochSecond()));
        fields.put(8, time(Math.addExact(now.getEpochSecond(), 300L)));
        fields.put(9, bytes(origin));
        fields.put(10, bytes(CARRIER));
        fields.put(11, HybridSdkFrame.hash(csr));
        fields.put(12, HybridSdkFrame.hash(auth.encode()));
        fields.put(13, HybridSdkFrame.hash(parsed.primary().publicKeyInfo().bytes()));
        fields.put(14, HybridSdkFrame.hash(parsed.alternativeSubjectPublicKeyInfo().bytes()));
        fields.put(15, HybridSdkFrame.primaryAlgorithm());
        fields.put(16, HybridSdkFrame.alternativeAlgorithm());
        fields.put(17, HybridSdkFrame.hash(target.encode()));
        return new HybridSdkFrame(1, fields);
    }

    private static byte[] sign(ContentSigner signer, HybridSdkFrame frame) throws IOException {
        try (OutputStream stream = signer.contentStream()) { stream.write(frame.encode()); }
        return signer.signature();
    }

    private static byte[] bytes(String text) { return text.getBytes(StandardCharsets.UTF_8); }
    private static byte[] time(long value) { return ByteBuffer.allocate(Long.BYTES).putLong(value).array(); }
}
