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
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doThrow;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.verify;
import static org.mockito.Mockito.when;

import java.nio.file.Path;
import java.time.Clock;
import java.time.Duration;
import java.util.List;
import java.util.Optional;
import java.util.OptionalLong;

import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

import zeroecho.pki.api.CertificationRequestService;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.request.ParsedCertificationRequest;
import zeroecho.pki.impl.fs.DurableTransactionalMetadataStore;
import zeroecho.pki.server.enrollment.GeneratedCsrPolicy;
import zeroecho.pki.server.enrollment.GeneratedCsrSubmissions;

/** Durable generated-request owner, replay and exact issuance-binding tests. */
class GeneratedCsrSubmissionsTest {
    private static final PkiId AUTHORITY = new PkiId("ca-a");
    private static final String PROFILE = "server-tls";
    private static final byte[] PUBLIC_REQUEST = {1, 2, 3};
    private static final GeneratedCsrSubmissions.Limits LIMITS = new GeneratedCsrSubmissions.Limits(256, 2, 4, 1024 * 1024,
            new GeneratedCsrSubmissions.AdmissionRate(Duration.ofMinutes(1), 2, 4));

    /** Isolated durable control log directory. */
    @TempDir Path directory;

    /**
     * Checks separate owners cannot observe each other's requests, even for the same CSR and attempt ID.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void bindsOrdinaryIssuanceToDistinctAuthenticatedSubmissions() throws Exception {
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            CertificationRequestService requests = mock(CertificationRequestService.class);
            ParsedCertificationRequest parsed = mock(ParsedCertificationRequest.class);
            when(fixture.session().requests()).thenReturn(Optional.of(requests));
            when(requests.parseX509(any())).thenReturn(parsed);
            GeneratedCsrSubmissions service = service(opened.store(), fixture);
            GeneratedCsrPolicy.Binding expected = expected(service);
            GeneratedCsrSubmissions.Reservation reservation = service.reserve("alice", "attempt", expected);
            GeneratedCsrSubmissions.Submission first = service.submit(reservation, PUBLIC_REQUEST);
            GeneratedCsrSubmissions.Submission second = service.submit(service.reserve("bob", "attempt", expected), PUBLIC_REQUEST);
            assertNotEquals(first.id(), second.id());
            assertEquals(first.requestSha256(), second.requestSha256());
            assertEquals(Optional.empty(), service.findOwned("bob", first.id()));
            assertEquals(Optional.of(first), service.findOwnedByRequestId("alice", "attempt"));
            var owned = service.listOwned("alice", Optional.empty(), 1);
            assertEquals(List.of(new GeneratedCsrSubmissions.OwnedRequest("attempt", first)), owned.items());
            assertEquals(Optional.empty(), owned.next());
            assertEquals(List.of(), service.listOwned("alice", Optional.of(first.id()), 1).items());
            assertThrows(IllegalArgumentException.class, () -> service.listOwned("alice", Optional.empty(), 0));
            service.abort(reservation);
            assertEquals(Optional.of(first), service.findOwnedByRequestId("alice", "attempt"));
            var filtered = service.listByAuthority(AUTHORITY, Optional.empty(), 1, value -> value.equals(second));
            assertEquals(List.of(second), filtered.items());
            assertEquals(List.of(second), service.listForReview(Optional.empty(), 1, second::equals).items());
            assertEquals(List.of(), service.listForReview(Optional.of(second.id()), 1, second::equals).items());
            assertThrows(IllegalArgumentException.class, () -> service.listForReview(Optional.empty(), 0, second::equals));
            assertEquals(Optional.empty(), filtered.next());
            var page = service.listByAuthority(AUTHORITY, Optional.empty(), 1, value -> true);
            assertEquals(1, page.items().size());
            var last = service.listByAuthority(AUTHORITY, page.next(), 1, value -> true);
            assertEquals(1, last.items().size());
            assertNotEquals(page.items().getFirst(), last.items().getFirst());
            assertEquals(Optional.empty(), last.next());
            assertEquals(first, service.submit(reservation, PUBLIC_REQUEST));
            assertThrows(IllegalStateException.class, () -> service.submit(reservation, new byte[] {4}));
            var issuance = service.requireIssuance(first.id(), AUTHORITY, PROFILE);
            assertEquals(first.id(), issuance.intent().issuanceId());
            assertEquals(expected.profile(), issuance.intent().expectedProfile());
            assertEquals(expected.pathId(), issuance.intent().expectedChainPathId());
            assertArrayEquals(PUBLIC_REQUEST, issuance.request().payload().der());
            assertThrows(IllegalStateException.class, () -> service.requireIssuance(first.id(), AUTHORITY, "different"));
            when(fixture.algorithmBindings().commitment()).thenReturn("b".repeat(64));
            assertThrows(IllegalStateException.class, () -> service.requireIssuance(first.id(), AUTHORITY, PROFILE));
        }
    }

    /**
     * Checks failed proof leaves a restart-safe attempted tombstone rather than an issuable CSR.
     * @throws Exception if the test store cannot be created or reopened
     */
    @Test
    void preventsRegenerationAfterRejectedProofAndRestart() throws Exception {
        Path log;
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            log = opened.log();
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            CertificationRequestService requests = mock(CertificationRequestService.class);
            ParsedCertificationRequest parsed = mock(ParsedCertificationRequest.class);
            when(fixture.session().requests()).thenReturn(Optional.of(requests));
            when(requests.parseX509(any())).thenReturn(parsed);
            GeneratedCsrSubmissions service = service(opened.store(), fixture);
            GeneratedCsrPolicy.Binding expected = expected(service);
            doThrow(new IllegalArgumentException("Invalid proof")).when(requests).requireProfileProof(parsed, expected.profile());
            var reservation = service.reserve("alice", "attempt", expected);
            assertThrows(IllegalArgumentException.class, () -> service.submit(reservation, PUBLIC_REQUEST));
            verify(requests).requireProfileProof(parsed, expected.profile());
            assertTrue(service.hasAttempt("alice", "attempt"));
            assertFalse(service.findOwnedByRequestId("alice", "attempt").isPresent());
            assertThrows(IllegalStateException.class, () -> service.reserve("alice", "attempt", expected));
        }
        try (ServerControlStore reopened = new ServerControlStore(DurableTransactionalMetadataStore.open(log,
                OptionalLong.of(1_048_576)))) {
            GeneratedCsrSubmissions service = service(reopened, GeneratedCsrPolicyTest.fixture(reopened));
            service.validateRetained();
            assertTrue(service.hasAttempt("alice", "attempt"));
            assertThrows(IllegalStateException.class, () -> service.reserve("alice", "attempt", expected(service)));
        }
    }

    /**
     * Checks reservations consume per-owner and realm quota before generating any keys.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void enforcesOwnerAndRealmLimitsAtReservation() throws Exception {
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            GeneratedCsrSubmissions service = service(opened.store(), GeneratedCsrPolicyTest.fixture(opened.store()));
            GeneratedCsrPolicy.Binding expected = expected(service);
            service.reserve("alice", "attempt-1", expected);
            service.reserve("alice", "attempt-2", expected);
            assertThrows(IllegalStateException.class, () -> service.reserve("alice", "attempt-3", expected));
            service.reserve("bob", "attempt-1", expected);
            service.reserve("bob", "attempt-2", expected);
            assertThrows(IllegalStateException.class, () -> service.reserve("carol", "attempt-1", expected));
        }
    }

    /**
     * Checks owner loss and signing claim can never both win, including after reload.
     * @throws Exception if the test store cannot be created or reopened
     */
    @Test
    void serializesLossReportAgainstSigningClaim() throws Exception {
        Path log;
        String id;
        String inFlight;
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            log = opened.log();
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            CertificationRequestService requests = mock(CertificationRequestService.class);
            ParsedCertificationRequest parsed = mock(ParsedCertificationRequest.class);
            when(fixture.session().requests()).thenReturn(Optional.of(requests));
            when(requests.parseX509(any())).thenReturn(parsed);
            GeneratedCsrSubmissions service = service(opened.store(), fixture);
            var expected = expected(service);
            id = service.submit(service.reserve("alice", "attempt", expected), PUBLIC_REQUEST).id();
            assertThrows(IllegalStateException.class, () -> service.blockOwned("bob", id));
            assertEquals(GeneratedCsrSubmissions.BlockResult.BLOCKED, service.blockOwned("alice", id));
            assertThrows(IllegalStateException.class, () -> service.markIssuanceStarted(id, "issue-1"));
            assertThrows(IllegalStateException.class, () -> service.requireIssuance(id, AUTHORITY, PROFILE));

            inFlight = service.submit(service.reserve("alice", "attempt-2", expected), PUBLIC_REQUEST).id();
            service.markIssuanceStarted(inFlight, "issue-2");
            assertEquals(GeneratedCsrSubmissions.BlockResult.ISSUANCE_STARTED, service.blockOwned("alice", inFlight));
            assertThrows(IllegalStateException.class, () -> service.markIssuanceStarted(inFlight, "issue-3"));
        }
        try (ServerControlStore reopened = new ServerControlStore(DurableTransactionalMetadataStore.open(log,
                OptionalLong.of(1_048_576)))) {
            GeneratedCsrSubmissions service = service(reopened, GeneratedCsrPolicyTest.fixture(reopened));
            service.validateRetained();
            assertTrue(service.isBlockedOwned("alice", id));
            assertFalse(service.isBlockedOwned("alice", inFlight));
            assertTrue(service.lossReportedOwned("alice", inFlight));
            assertFalse(service.lossReportedOwned("bob", inFlight));
            assertThrows(IllegalStateException.class, () -> service.requireIssuance(inFlight, AUTHORITY, PROFILE));
            assertEquals(GeneratedCsrSubmissions.BlockResult.ALREADY_BLOCKED, service.blockOwned("alice", id));
            assertEquals(GeneratedCsrSubmissions.BlockResult.ISSUANCE_STARTED, service.blockOwned("alice", inFlight));
        }
    }

    /**
     * Checks owner and realm rate limits remain in effect after restart, then expire exactly at the window boundary.
     * @throws Exception if the test store cannot be created or reopened
     */
    @Test
    void enforcesDurableAdmissionRateUntilTheWindowExpires() throws Exception {
        Path log;
        var rate = new GeneratedCsrSubmissions.AdmissionRate(Duration.ofMinutes(1), 1, 2);
        var limits = new GeneratedCsrSubmissions.Limits(256, 4, 8, 4 * 1024 * 1024, rate);
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            log = opened.log();
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            var service = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), opened.store(),
                    limits, ServerTestSupport.CLOCK);
            var expected = expected(service);
            service.reserve("alice", "attempt-1", expected);
            assertThrows(GeneratedCsrSubmissions.Capacity.class, () -> service.reserve("alice", "attempt-2", expected));
            service.reserve("bob", "attempt-1", expected);
            assertThrows(GeneratedCsrSubmissions.Capacity.class, () -> service.reserve("carol", "attempt-1", expected));
        }
        try (ServerControlStore reopened = new ServerControlStore(DurableTransactionalMetadataStore.open(log,
                OptionalLong.of(1_048_576)))) {
            var fixture = GeneratedCsrPolicyTest.fixture(reopened);
            Clock before = Clock.offset(ServerTestSupport.CLOCK, rate.window().minusMillis(1));
            var recent = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), reopened, limits, before);
            assertThrows(GeneratedCsrSubmissions.Capacity.class, () -> recent.reserve("carol", "attempt-1", expected(recent)));
            Clock boundary = Clock.offset(ServerTestSupport.CLOCK, rate.window());
            var elapsed = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), reopened, limits, boundary);
            elapsed.reserve("alice", "attempt-2", expected(elapsed));
            assertTrue(elapsed.hasAttempt("alice", "attempt-2"));
        }
    }

    /**
     * A known failure releases payload headroom without authorizing the same attempt again.
     * @throws Exception if the test store cannot be created
     */
    @Test
    void abortedReservationsOnlyRetainTheirBoundedReplayEvidence() throws Exception {
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            var limits = new GeneratedCsrSubmissions.Limits(256, 4, 8, 256 * 1024,
                    new GeneratedCsrSubmissions.AdmissionRate(Duration.ofMinutes(1), 4, 8));
            var service = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), opened.store(),
                    limits, ServerTestSupport.CLOCK);
            var expected = expected(service);
            var first = service.reserve("alice", "attempt-1", expected);
            assertThrows(GeneratedCsrSubmissions.Capacity.class, () -> service.reserve("bob", "attempt-1", expected));
            service.abort(first);
            service.abort(first);
            assertTrue(service.hasAttempt("alice", "attempt-1"));
            assertThrows(IllegalStateException.class, () -> service.submit(first, PUBLIC_REQUEST));
            assertThrows(IllegalStateException.class, () -> service.reserve("alice", "attempt-1", expected));
            var second = service.reserve("bob", "attempt-1", expected);
            assertNotEquals(first.id(), second.id());
        }
    }

    /**
     * Startup converts only unfinished attempts to bounded replay tombstones.
     * @throws Exception if the test store cannot be created or reopened
     */
    @Test
    void startupRecoversUnfinishedAttemptWithoutPermittingRegeneration() throws Exception {
        Path log;
        var limits = new GeneratedCsrSubmissions.Limits(256, 4, 8, 256 * 1024,
                new GeneratedCsrSubmissions.AdmissionRate(Duration.ofMinutes(1), 4, 8));
        try (ServerTestSupport.OpenedStore opened = ServerTestSupport.open(directory)) {
            log = opened.log();
            var fixture = GeneratedCsrPolicyTest.fixture(opened.store());
            var service = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), opened.store(),
                    limits, ServerTestSupport.CLOCK);
            service.reserve("alice", "attempt", expected(service));
        }
        try (ServerControlStore reopened = new ServerControlStore(DurableTransactionalMetadataStore.open(log,
                OptionalLong.of(1_048_576)))) {
            var fixture = GeneratedCsrPolicyTest.fixture(reopened);
            var service = new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), reopened,
                    limits, ServerTestSupport.CLOCK);
            service.recoverUnfinished();
            service.recoverUnfinished();
            assertTrue(service.hasAttempt("alice", "attempt"));
            assertThrows(IllegalStateException.class, () -> service.reserve("alice", "attempt", expected(service)));
            service.reserve("bob", "attempt", expected(service));
            assertTrue(service.hasAttempt("bob", "attempt"));
        }
    }

    private static GeneratedCsrSubmissions service(ServerControlStore control, GeneratedCsrPolicyTest.Fixture fixture) {
        return new GeneratedCsrSubmissions(ServerTestSupport.REALM, fixture.session(), control, LIMITS, ServerTestSupport.CLOCK);
    }

    private static GeneratedCsrPolicy.Binding expected(GeneratedCsrSubmissions service) {
        return service.resolve(new GeneratedCsrPolicy.Target(AUTHORITY, PROFILE, Optional.empty())).binding();
    }
}
