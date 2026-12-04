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

import java.util.Objects;
import java.util.Optional;

import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.ca.CaRecord;
import zeroecho.pki.api.ca.CaState;
import zeroecho.pki.api.ca.IssuerChainPath;
import zeroecho.pki.api.ca.IssuerGeneration;
import zeroecho.pki.api.ca.IssuerGenerationState;
import zeroecho.pki.api.profile.ActiveCertificateProfile;
import zeroecho.pki.api.profile.CertificateProfileKind;
import zeroecho.pki.api.profile.CertificateProfileRef;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.server.ServerControlStore;

/**
 * Resolves the exact receiving authority and current certificate policy for a
 * generated X.509 CSR. Callers authorize the requester against the target before
 * exposing or retaining the result.
 *
 * <p>Resolution is a read operation. A durable submission and the signing path
 * must retain and enforce the binding at their own commit boundaries.</p>
 */
public final class GeneratedCsrPolicy {
    private static final String UNAVAILABLE = "Generated CSR policy unavailable";
    private static final String CHANGED = "Generated CSR policy changed";
    private final PkiSession session;
    private final ServerControlStore control;

    /**
     * Creates a resolver over the borrowed realm-owned session and control store.
     * @param session realm PKI session
     * @param control control store of the same realm
     */
    public GeneratedCsrPolicy(PkiSession session, ServerControlStore control) {
        this.session = Objects.requireNonNull(session, "session");
        this.control = Objects.requireNonNull(control, "control");
    }

    /**
     * Applicant-selected logical target.
     * @param authorityId receiving CA identity
     * @param certificateProfileId requested certificate policy identity
     * @param enrollmentProfileId optional additional enrollment policy
     */
    public record Target(PkiId authorityId, String certificateProfileId, Optional<String> enrollmentProfileId) {
        /**
         * Validates mandatory selections.
         * @param authorityId receiving CA identity
         * @param certificateProfileId nonblank requested certificate policy identity
         * @param enrollmentProfileId optional nonblank enrollment policy identity
         * @throws IllegalArgumentException if a supplied policy identity is blank
         * @throws NullPointerException if a component is null
         */
        public Target {
            Objects.requireNonNull(authorityId, "authorityId");
            Objects.requireNonNull(certificateProfileId, "certificateProfileId");
            Objects.requireNonNull(enrollmentProfileId, "enrollmentProfileId");
            if (certificateProfileId.isBlank() || enrollmentProfileId.filter(String::isBlank).isPresent()) {
                throw new IllegalArgumentException("Generated CSR policy identifiers must not be blank");
            }
        }
    }

    /**
     * Non-secret selections to retain alongside the authenticated submission.
     * @param target original logical selection
     * @param profile exact active certificate profile, including version and canonical digest
     * @param issuerId selected active issuer generation
     * @param pathId exact selected issuer path
     * @param pathCommitment digest of the ordered issuer chain
     * @param algorithmBindingsCommitment digest of the installed X.509 algorithm bindings
     * @param enrollmentRecordCommitment optional durable enrollment policy revision commitment
     */
    public record Binding(Target target, CertificateProfileRef profile, PkiId issuerId, PkiId pathId,
            String pathCommitment, String algorithmBindingsCommitment, Optional<String> enrollmentRecordCommitment) {
        /**
         * Validates the consistency and presence of retained coordinates.
         * @param target original logical selection
         * @param profile exact active certificate profile
         * @param issuerId selected active issuer generation
         * @param pathId exact selected issuer path
         * @param pathCommitment digest of the ordered issuer chain
         * @param algorithmBindingsCommitment digest of the installed X.509 algorithm bindings
         * @param enrollmentRecordCommitment optional durable enrollment policy revision commitment
         * @throws IllegalArgumentException if profile, enrollment presence or digests are inconsistent
         * @throws NullPointerException if a component is null
         */
        public Binding {
            Objects.requireNonNull(target, "target");
            Objects.requireNonNull(profile, "profile");
            Objects.requireNonNull(issuerId, "issuerId");
            Objects.requireNonNull(pathId, "pathId");
            Objects.requireNonNull(enrollmentRecordCommitment, "enrollmentRecordCommitment");
            requireDigest(pathCommitment);
            requireDigest(algorithmBindingsCommitment);
            enrollmentRecordCommitment.ifPresent(GeneratedCsrPolicy::requireDigest);
            if (!target.certificateProfileId().equals(profile.profileId())
                    || target.enrollmentProfileId().isPresent() != enrollmentRecordCommitment.isPresent()) {
                throw new IllegalArgumentException("Generated CSR binding identifiers differ from the target");
            }
        }
    }

    /**
     * Authoritative current policy material for a caller to validate subject and generation choices.
     * @param binding immutable retained selection
     * @param certificateProfile exact active certificate profile definition and reference
     * @param enrollmentProfile optional current additional enrollment policy
     */
    public record Resolved(Binding binding, ActiveCertificateProfile certificateProfile,
            Optional<EnrollmentProfile> enrollmentProfile) {
    }

    private record Enrollment(EnrollmentProfile profile, String recordCommitment) {
    }

    /**
     * Resolves the current receiving CA, issuer path and active X.509 end-entity profile.
     * @param target authorized logical target
     * @return exact coordinates with corresponding policy material
     * @throws IllegalStateException if the CA, issuer, path or selected enrollment policy is unavailable
     * @throws IllegalArgumentException if the target has no usable X.509 end-entity certificate profile
     */
    public Resolved resolve(Target target) {
        Objects.requireNonNull(target, "target");
        CaRecord authority = session.repository().authority(target.authorityId())
                .filter(value -> value.caId().equals(target.authorityId()) && value.state() == CaState.ACTIVE)
                .orElseThrow(GeneratedCsrPolicy::unavailable);
        IssuerGeneration issuer = currentIssuer(authority);
        IssuerChainPath path = currentPath(authority, issuer);
        ActiveCertificateProfile profile = session.profiles().requireActiveProfile(target.certificateProfileId());
        if (!profile.reference().profileId().equals(target.certificateProfileId())
                || profile.definition().certificateType() != CertificateProfileKind.END_ENTITY
                || !"x509".equals(profile.definition().formatId().value())) {
            throw new IllegalArgumentException(UNAVAILABLE);
        }
        Optional<Enrollment> enrollment = target.enrollmentProfileId().map(id -> enrollment(target, id));
        Binding binding = new Binding(target, profile.reference(), issuer.issuerId(), path.pathId(), path.pathCommitment(),
                session.algorithmBindings().commitment(), enrollment.map(Enrollment::recordCommitment));
        return new Resolved(binding, profile, enrollment.map(Enrollment::profile));
    }

    /**
     * Rejects stale snapshots before admission or use of the retained request.
     * @param expected previously resolved and retained binding
     * @return exact current policy when every bound coordinate still matches
     * @throws IllegalStateException if an authoritative selection is unavailable or has changed
     * @throws IllegalArgumentException if the active certificate profile is unavailable or unusable
     */
    public Resolved requireCurrent(Binding expected) {
        Resolved current = resolve(Objects.requireNonNull(expected, "expected").target());
        if (!expected.equals(current.binding())) {
            throw new IllegalStateException(CHANGED);
        }
        return current;
    }

    private IssuerGeneration currentIssuer(CaRecord authority) {
        return session.repository().issuer(authority.currentIssuanceIssuerId())
                .filter(value -> value.issuerId().equals(authority.currentIssuanceIssuerId())
                        && value.authorityId().equals(authority.caId()) && value.state() == IssuerGenerationState.ACTIVE
                        && value.signingKeyRef().equals(authority.issuerKeyRef()))
                .orElseThrow(GeneratedCsrPolicy::unavailable);
    }

    private IssuerChainPath currentPath(CaRecord authority, IssuerGeneration issuer) {
        return session.repository().chainPath(authority.issuanceChainPathId())
                .filter(value -> value.pathId().equals(authority.issuanceChainPathId())
                        && value.authorityId().equals(authority.caId()) && value.issuerId().equals(issuer.issuerId())
                        && value.orderedCredentialIds().getFirst().equals(issuer.credentialId()))
                .orElseThrow(GeneratedCsrPolicy::unavailable);
    }

    private Enrollment enrollment(Target target, String id) {
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - Policy and revision share the control store monitor.
            EnrollmentProfile profile = EnrollmentProfileService.requireBinding(control, id,
                    target.certificateProfileId(), target.authorityId().value(), true);
            return new Enrollment(profile, control.protocolRecord(ServerControlStore.ENROLLMENT_PROFILE, id)
                    .orElseThrow(GeneratedCsrPolicy::unavailable).commitment());
        }
    }

    private static IllegalStateException unavailable() {
        return new IllegalStateException(UNAVAILABLE);
    }

    private static void requireDigest(String digest) {
        if (digest == null || !digest.matches("[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Generated CSR policy requires a canonical SHA-256 digest");
        }
    }
}
