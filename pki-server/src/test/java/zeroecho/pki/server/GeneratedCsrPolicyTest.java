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

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

import java.nio.file.Path;
import java.util.List;
import java.util.Optional;
import java.util.Set;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import zeroecho.pki.api.KeyRef;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.ProfileService;
import zeroecho.pki.api.SubjectRef;
import zeroecho.pki.api.algorithm.X509AlgorithmBindingRegistry;
import zeroecho.pki.api.ca.CaKind;
import zeroecho.pki.api.ca.CaRecord;
import zeroecho.pki.api.ca.CaState;
import zeroecho.pki.api.ca.IssuerChainPath;
import zeroecho.pki.api.ca.IssuerGeneration;
import zeroecho.pki.api.ca.IssuerGenerationState;
import zeroecho.pki.api.profile.ActiveCertificateProfile;
import zeroecho.pki.api.profile.BuiltInCertificateProfileCatalog;
import zeroecho.pki.api.profile.BuiltInCertificateProfileTemplate;
import zeroecho.pki.api.profile.CertificateProfileRef;
import zeroecho.pki.application.PkiRepository;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.server.enrollment.EnrollmentProfile;
import zeroecho.pki.server.enrollment.EnrollmentProfileService;
import zeroecho.pki.server.enrollment.EnrollmentProfileState;
import zeroecho.pki.server.enrollment.GeneratedCsrPolicy;

/** Authoritative CA, profile and additional enrollment-policy binding tests. */
class GeneratedCsrPolicyTest {
    private static final PkiId AUTHORITY = new PkiId("ca-a");
    private static final PkiId CREDENTIAL = new PkiId("credential-a");
    private static final KeyRef SIGNING_KEY = new KeyRef("issuer-key");
    private static final String COMMITMENT = "a".repeat(64);
    private static final String CERTIFICATE_PROFILE = "server-tls";
    private static final String ENROLLMENT_PROFILE = "generated-requests";

    /** Isolated durable control log directory. */
    @TempDir Path directory;

    /**
     * Checks the exact active certificate digest, issuer and current path without an enrollment endpoint.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void resolvesCertificatePolicyWithoutAnEnrollmentProfile() throws Exception {
        try (ServerTestSupport.OpenedStore store = ServerTestSupport.open(directory)) {
            Fixture fixture = fixture(store.store());
            GeneratedCsrPolicy.Resolved result = fixture.policy().resolve(target(Optional.empty()));
            assertEquals(activeProfile(CERTIFICATE_PROFILE).reference(), result.binding().profile());
            assertEquals(fixture.authority().currentIssuanceIssuerId(), result.binding().issuerId());
            assertEquals(fixture.path().pathCommitment(), result.binding().pathCommitment());
            assertEquals(COMMITMENT, result.binding().algorithmBindingsCommitment());
            assertEquals(Optional.empty(), result.enrollmentProfile());
            assertEquals(result.binding(), fixture.policy().requireCurrent(result.binding()).binding());
        }
    }

    /**
     * Checks stale snapshots fail after the exact CA chain or algorithm bindings change.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void rejectsChangedPathAndBindings() throws Exception {
        try (ServerTestSupport.OpenedStore store = ServerTestSupport.open(directory)) {
            Fixture fixture = fixture(store.store());
            GeneratedCsrPolicy.Binding old = fixture.policy().resolve(target(Optional.empty())).binding();
            IssuerChainPath replacement = IssuerChainPath.create(AUTHORITY, old.issuerId(),
                    List.of(CREDENTIAL, new PkiId("credential-anchor")));
            when(fixture.repository().chainPath(replacement.pathId())).thenReturn(Optional.of(replacement));
            when(fixture.repository().authority(AUTHORITY)).thenReturn(Optional.of(authority(old.issuerId(), replacement.pathId())));
            assertThrows(IllegalStateException.class, () -> fixture.policy().requireCurrent(old));
            GeneratedCsrPolicy.Binding current = fixture.policy().resolve(target(Optional.empty())).binding();
            when(fixture.algorithmBindings().commitment()).thenReturn("b".repeat(64));
            assertThrows(IllegalStateException.class, () -> fixture.policy().requireCurrent(current));
        }
    }

    /**
     * Checks unavailable authority and a non-leaf profile fail without creating a binding.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void rejectsUnavailableAuthorityAndWrongCertificateKind() throws Exception {
        try (ServerTestSupport.OpenedStore store = ServerTestSupport.open(directory)) {
            Fixture fixture = fixture(store.store());
            GeneratedCsrPolicy.Target root = new GeneratedCsrPolicy.Target(AUTHORITY, "root-ca", Optional.empty());
            assertThrows(IllegalArgumentException.class, () -> fixture.policy().resolve(root));
            when(fixture.repository().authority(AUTHORITY)).thenReturn(Optional.empty());
            assertThrows(IllegalStateException.class, () -> fixture.policy().resolve(target(Optional.empty())));
        }
    }

    /**
     * Checks a suspend/reactivate cycle invalidates an earlier exact policy revision.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void rejectsEnrollmentPolicyThatChangedAndReturnedToEquivalentContent() throws Exception {
        try (ServerTestSupport.OpenedStore store = ServerTestSupport.open(directory)) {
            Fixture fixture = fixture(store.store());
            EnrollmentProfileService profiles = new EnrollmentProfileService(store.store());
            EnrollmentProfile profile = new EnrollmentProfile(ENROLLMENT_PROFILE, "Generated requests",
                    EnrollmentProfileState.ACTIVE, CERTIFICATE_PROFILE, Set.of(AUTHORITY.value()), Optional.empty(), List.of(), false);
            GeneratedCsrPolicy.Target target = target(Optional.of(ENROLLMENT_PROFILE));
            assertThrows(IllegalStateException.class, () -> fixture.policy().resolve(target));
            profiles.register(profile);
            GeneratedCsrPolicy.Resolved old = fixture.policy().resolve(target);
            assertEquals(Optional.of(profile), old.enrollmentProfile());
            profiles.setState(ENROLLMENT_PROFILE, EnrollmentProfileState.SUSPENDED);
            assertThrows(IllegalStateException.class, () -> fixture.policy().requireCurrent(old.binding()));
            profiles.setState(ENROLLMENT_PROFILE, EnrollmentProfileState.ACTIVE);
            assertEquals(Optional.of(profile), profiles.find(ENROLLMENT_PROFILE));
            assertThrows(IllegalStateException.class, () -> fixture.policy().requireCurrent(old.binding()));
        }
    }

    private static GeneratedCsrPolicy.Target target(Optional<String> enrollment) {
        return new GeneratedCsrPolicy.Target(AUTHORITY, CERTIFICATE_PROFILE, enrollment);
    }

    static Fixture fixture(ServerControlStore control) {
        PkiSession session = mock(PkiSession.class);
        PkiRepository repository = mock(PkiRepository.class);
        ProfileService profiles = mock(ProfileService.class);
        X509AlgorithmBindingRegistry algorithmBindings = mock(X509AlgorithmBindingRegistry.class);
        when(session.repository()).thenReturn(repository);
        when(session.profiles()).thenReturn(profiles);
        when(session.algorithmBindings()).thenReturn(algorithmBindings);
        when(algorithmBindings.commitment()).thenReturn(COMMITMENT);
        when(profiles.requireActiveProfile(CERTIFICATE_PROFILE)).thenReturn(activeProfile(CERTIFICATE_PROFILE));
        when(profiles.requireActiveProfile("root-ca")).thenReturn(activeProfile("root-ca"));
        PkiId issuerId = IssuerGeneration.idFor(AUTHORITY, CREDENTIAL);
        IssuerGeneration issuer = new IssuerGeneration(issuerId, AUTHORITY, CREDENTIAL, SIGNING_KEY,
                IssuerGenerationState.ACTIVE, COMMITMENT, COMMITMENT);
        IssuerChainPath path = IssuerChainPath.create(AUTHORITY, issuerId, List.of(CREDENTIAL));
        CaRecord authority = authority(issuerId, path.pathId());
        when(repository.authority(AUTHORITY)).thenReturn(Optional.of(authority));
        when(repository.issuer(issuerId)).thenReturn(Optional.of(issuer));
        when(repository.chainPath(path.pathId())).thenReturn(Optional.of(path));
        return new Fixture(new GeneratedCsrPolicy(session, control), session, repository, algorithmBindings, authority, path);
    }

    private static CaRecord authority(PkiId issuer, PkiId path) {
        return new CaRecord(AUTHORITY, CaKind.ROOT, CaState.ACTIVE, SIGNING_KEY, new SubjectRef("CN=Test CA"),
                List.of(issuer), issuer, path);
    }

    private static ActiveCertificateProfile activeProfile(String id) {
        BuiltInCertificateProfileTemplate template = BuiltInCertificateProfileCatalog
                .load(GeneratedCsrPolicyTest.class.getClassLoader()).stream()
                .filter(value -> value.definition().profileId().equals(id)).findFirst().orElseThrow();
        return new ActiveCertificateProfile(new CertificateProfileRef(id, template.definition().profileVersion(),
                template.canonicalSha256()), template.definition());
    }

    record Fixture(GeneratedCsrPolicy policy, PkiSession session, PkiRepository repository,
            X509AlgorithmBindingRegistry algorithmBindings, CaRecord authority, IssuerChainPath path) {
    }
}
