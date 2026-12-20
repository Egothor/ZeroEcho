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

import zeroecho.pki.api.credential.Credential;
import zeroecho.pki.api.hybrid.sdk.ParsedHybridSdkRequest;
import java.io.ByteArrayInputStream;
import java.io.ByteArrayOutputStream;
import java.io.DataInputStream;
import java.io.DataOutputStream;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.NavigableMap;
import java.util.Objects;
import java.util.Optional;
import java.util.TreeMap;
import java.util.function.Predicate;

import zeroecho.pki.api.CertificationRequestService;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.hybrid.HybridCertificateMode;
import zeroecho.pki.api.hybrid.sdk.HybridSdkFrame;
import zeroecho.pki.api.hybrid.sdk.HybridSdkProofs;
import zeroecho.pki.api.audit.AccessContext;
import zeroecho.pki.api.audit.Principal;
import zeroecho.pki.api.audit.Purpose;
import zeroecho.pki.api.credential.EndEntityProfileBinding;
import zeroecho.pki.api.issuance.CorrelatedEndEntityIssuanceRequest;
import zeroecho.pki.api.issuance.EndEntityIssuanceRequest;
import zeroecho.pki.api.issuance.IssuanceIntent;
import zeroecho.pki.api.profile.CertificateProfileRef;
import zeroecho.pki.api.request.ParsedCertificationRequest;
import zeroecho.pki.api.request.X509EnrollmentPayload;
import zeroecho.pki.api.signing.SemanticSigningOperation;
import zeroecho.pki.api.signing.SemanticSigningState;
import zeroecho.pki.application.PkiSession;
import zeroecho.pki.server.RealmId;
import zeroecho.pki.server.ServerControlStore;

/**
 * Durable generated-request custody for public CSR bytes and the exact receiving policy.
 *
 * <p>Request identity includes realm, authenticated submitter and their attempt ID.
 * Callers enforce authentication, scoped submit rights and issuance approval before
 * invoking this service. This service never accepts or stores key exports.</p>
 */
public final class GeneratedCsrSubmissions { // NOPMD CyclomaticComplexity - One durable custody service owns admission, quotas, fences and recovery; individual methods remain checked.
    private static final String NAMESPACE = ServerControlStore.GENERATED_CSR_SUBMISSION;
    private static final String FENCE_NAMESPACE = ServerControlStore.GENERATED_CSR_ISSUANCE_FENCE;
    private static final String BLOCKED_FENCE = "blocked";
    private static final String ISSUANCE_FENCE_PREFIX = "issuing:";
    private static final String LOSS_FENCE_PREFIX = "lost-after-claim:";
    private static final String ID_PREFIX = "gcsr:";
    private static final String UNAVAILABLE = "Generated CSR submission unavailable";
    private static final int RECORD_VERSION = 1;
    private static final int MAX_DER_BYTES = 192 * 1024;
    private static final int DIGEST_BYTES = 32;
    private static final int MAX_PROOF_BYTES = 192 * 1024;
    private final RealmId realm;
    private final PkiSession session;
    private final ServerControlStore control;
    private final GeneratedCsrPolicy policy;
    private final Limits limits;
    private final Clock clock;

    /**
     * Configured retained-state bounds for the owning realm.
     * @param maximumRequestBytes maximum public CSR DER length
     * @param maximumPrincipalCount maximum retained owner submissions
     * @param maximumRealmCount maximum retained realm submissions
     * @param maximumRetainedBytes maximum total retained domain-payload bytes in the realm
     * @param admissionRate durable attempt limits over a sliding time window
     */
    public record Limits(int maximumRequestBytes, int maximumPrincipalCount, int maximumRealmCount,
            long maximumRetainedBytes, AdmissionRate admissionRate) {
        /**
         * Validates positive coherent limits.
         * @param maximumRequestBytes maximum DER length, at most 192 KiB
         * @param maximumPrincipalCount maximum retained owner submissions
         * @param maximumRealmCount maximum retained realm submissions
         * @param maximumRetainedBytes maximum retained domain-payload bytes
         * @param admissionRate durable attempt limits over a sliding time window
         * @throws IllegalArgumentException if the bounds are invalid or inconsistent
         */
        public Limits {
            Objects.requireNonNull(admissionRate, "admissionRate");
            if (maximumRequestBytes <= 0 || maximumRequestBytes > MAX_DER_BYTES || maximumPrincipalCount <= 0
                    || maximumRealmCount < maximumPrincipalCount || maximumRetainedBytes < maximumRequestBytes) {
                throw new IllegalArgumentException("Invalid generated CSR submission limits");
            }
        }
    }

    /**
     * Durable sliding-window reservation rate. Completion and idempotent retry
     * reuse the original timestamp and do not start a new attempt.
     * @param window finite lookback from 1 second to 24 hours
     * @param maximumPrincipalAttempts per-principal reservations permitted in the window
     * @param maximumRealmAttempts realm-wide reservations permitted in the window
     */
    public record AdmissionRate(Duration window, int maximumPrincipalAttempts, int maximumRealmAttempts) {
        /**
         * Validates coherent finite rate parameters.
         * @param window finite lookback from 1 second to 24 hours
         * @param maximumPrincipalAttempts per-principal maximum
         * @param maximumRealmAttempts realm-wide maximum
         * @throws IllegalArgumentException if the time window or maxima are invalid
         * @throws NullPointerException if the time window is null
         */
        public AdmissionRate {
            Objects.requireNonNull(window, "window");
            if (window.compareTo(Duration.ofSeconds(1)) < 0 || window.compareTo(Duration.ofDays(1)) > 0
                    || maximumPrincipalAttempts <= 0 || maximumRealmAttempts < maximumPrincipalAttempts) {
                throw new IllegalArgumentException("Invalid generated CSR admission rate");
            }
        }
    }

    /** Retained capacity or reservation-rate limit reached. */
    public static final class Capacity extends IllegalStateException {
        private static final long serialVersionUID = 1L;

        private Capacity(String message) {
            super(message);
        }
    }

    /**
     * Read-only metadata about a submitted and proved ordinary generated request.
     * @param id unique scoped submission identity
     * @param requestSha256 exact public CSR DER digest
     * @param binding immutable receiving CA and policy selection
     * @param createdAt trusted attempt reservation time
     */
    public record Submission(String id, String requestSha256, GeneratedCsrPolicy.Binding binding, Instant createdAt) {
    }

    /**
     * Exact public correlated issuance command and optional fresh alternative-key proof.
     * @param command frozen public command
     * @param hybridProof exact retained proof, empty for an ordinary request
     */
    public record Issuance(CorrelatedEndEntityIssuanceRequest command,
            Optional<GeneratedCsrHybridProof.Evidence> hybridProof) {
    }

    /**
     * Finite authorized generated-CSR results in submission-ID order.
     * @param items visible submissions in ascending identity order
     * @param next exclusive continuation identity when more visible results exist
     */
    public record Page(List<Submission> items, Optional<String> next) {
        /**
         * Snapshots bounded results.
         * @param items visible ordered results
         * @param next optional exclusive continuation identity
         */
        public Page {
            items = List.copyOf(items);
            Objects.requireNonNull(next, "next");
        }
    }

    /** Outcome of an authenticated owner's request to stop future signing. */
    public enum BlockResult {
        /** A durable block prevents future signing acceptance. */
        BLOCKED,
        /** This submission was already durably blocked. */
        ALREADY_BLOCKED,
        /** Signing dispatch was already claimed, so cancellation cannot be promised. */
        ISSUANCE_STARTED
    }

    private record Stored(String owner, String attempt, Submission submission, Optional<X509EnrollmentPayload> payload,
            Optional<GeneratedCsrHybridProof.Evidence> hybridProof, boolean aborted) {
    }

    /** Opaque right to complete one locally reserved generation attempt. */
    public static final class Reservation {
        private final Stored stored;
        private final String commitment;

        private Reservation(Stored stored, String commitment) {
            this.stored = stored;
            this.commitment = commitment;
        }

        /**
         * Returns the preallocated submission identity for preparing a response.
         * @return the stable opaque submission identifier
         */
        public String id() {
            return stored.submission().id();
        }
    }

    /**
     * Opens a service over borrowed realm authorities.
     * @param realm exact owning realm
     * @param session realm PKI session
     * @param control control store for the same realm
     * @param limits strictly positive persisted resource bounds
     * @param clock trusted owning realm clock
     */
    public GeneratedCsrSubmissions(RealmId realm, PkiSession session, ServerControlStore control, Limits limits, Clock clock) {
        this.realm = Objects.requireNonNull(realm, "realm");
        this.session = Objects.requireNonNull(session, "session");
        this.control = Objects.requireNonNull(control, "control");
        this.policy = new GeneratedCsrPolicy(session, control);
        this.limits = Objects.requireNonNull(limits, "limits");
        this.clock = Objects.requireNonNull(clock, "clock");
    }

    /**
     * Resolves the current authorized target, before generation begins.
     * @param target caller-authorized receiving authority and profile selection
     * @return exact active binding and policy material
     */
    public GeneratedCsrPolicy.Resolved resolve(GeneratedCsrPolicy.Target target) {
        return policy.resolve(target);
    }

    /** Checks retained encoding, realm, identity and digest before exposing the service. */
    public void validateRetained() {
        try (ServerControlStore.ProtocolCursor cursor = control.protocolSnapshot(NAMESPACE)) {
            Optional<ServerControlStore.ProtocolRecord> next;
            while ((next = cursor.next()).isPresent()) {
                decode(next.orElseThrow());
            }
        }
        try (ServerControlStore.ProtocolCursor cursor = control.protocolSnapshot(FENCE_NAMESPACE)) {
            Optional<ServerControlStore.ProtocolRecord> next;
            while ((next = cursor.next()).isPresent()) {
                ServerControlStore.ProtocolRecord fence = next.orElseThrow();
                decodeFence(fence);
                lookup(fence.recordId()).filter(value -> value.payload().isPresent())
                        .orElseThrow(GeneratedCsrSubmissions::unavailable);
            }
        }
    }

    /**
     * Releases abandoned payload reservations during realm startup.
     * The realm must own the store exclusively and must not accept generation
     * calls while this recovery is running.
     */
    public void recoverUnfinished() {
        try (ServerControlStore.ProtocolCursor cursor = control.protocolSnapshot(NAMESPACE)) {
            Optional<ServerControlStore.ProtocolRecord> next;
            while ((next = cursor.next()).isPresent()) {
                ServerControlStore.ProtocolRecord record = next.orElseThrow();
                Stored stored = decode(record);
                if (stored.payload().isEmpty() && !stored.aborted()) {
                    abort(new Reservation(stored, record.commitment())); // NOPMD AvoidInstantiatingObjectsInLoops - Each reservation binds a distinct record and CAS commitment.
                }
            }
        }
    }

    /**
     * Reserves a single generation attempt before any applicant keys are created.
     * @param authenticatedPrincipalId already authenticated and authorized submitting principal
     * @param requestId stable client attempt identifier belonging to that principal
     * @param expected exact authoritative policy selection shown at generation
     * @return opaque original reservation that can finish only once
     * @throws IllegalStateException if the attempt exists, policy is stale or resource limits are exhausted
     */
    public Reservation reserve(String authenticatedPrincipalId, String requestId, GeneratedCsrPolicy.Binding expected) {
        requireIdentifier(authenticatedPrincipalId);
        requireIdentifier(requestId);
        Objects.requireNonNull(expected, "expected");
        Submission proposed = new Submission(submissionId(authenticatedPrincipalId, requestId), "", expected, clock.instant());
        Stored stored = new Stored(authenticatedPrincipalId, requestId, proposed, Optional.empty(), Optional.empty(), false);
        byte[] bytes = encode(stored);
        ServerControlStore.ProtocolRecord record = new ServerControlStore.ProtocolRecord(
                NAMESPACE, proposed.id(), sha256(bytes), bytes);
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - Serializes budget accounting and immutable creation.
            if (lookup(proposed.id()).isPresent()) {
                throw new IllegalStateException("Generated CSR attempt has already been reserved");
            }
            policy.requireCurrent(expected);
            requireQuota(authenticatedPrincipalId, reserveCharge(bytes.length), Optional.empty(), proposed.createdAt());
            control.mutateProtocol(List.of(new ServerControlStore.ProtocolMutation(record, Optional.empty())));
        }
        return new Reservation(stored, record.commitment());
    }

    /**
     * Commits ordinary public CSR bytes to their original attempt after cryptographic validation.
     * @param reservation opaque reservation returned to the original generation call
     * @param publicDer untrusted public PKCS#10 DER bytes
     * @return owner-scoped durable metadata about the proved request
     */
    public Submission submit(Reservation reservation, byte[] publicDer) {
        return submit(reservation, publicDer, Optional.empty());
    }

    /**
     * Commits public CSR bytes and any required alternative-key proof to their original attempt.
     * @param reservation opaque reservation returned to the original generation call
     * @param publicDer untrusted public PKCS#10 DER bytes, copied and validated at admission
     * @param hybridProof exact public proof and context, absent for ordinary requests
     * @return owner-scoped durable metadata about the proved request
     * @throws IllegalArgumentException if the payload or policy is invalid
     * @throws IllegalStateException if the request conflicts or its policy is stale
     */
    public Submission submit(Reservation reservation, byte[] publicDer,
            Optional<GeneratedCsrHybridProof.Evidence> hybridProof) {
        Objects.requireNonNull(hybridProof, "hybridProof");
        Objects.requireNonNull(reservation, "reservation");
        Objects.requireNonNull(publicDer, "publicDer");
        if (publicDer.length == 0 || publicDer.length > limits.maximumRequestBytes()) {
            throw new IllegalArgumentException("Generated CSR exceeds the request budget");
        }
        Stored prior = reservation.stored;
        Submission reserved = prior.submission();
        if (!submissionId(prior.owner(), prior.attempt()).equals(reserved.id())) {
            throw unavailable();
        }
        X509EnrollmentPayload payload = new X509EnrollmentPayload(X509EnrollmentPayload.Kind.PKCS10, publicDer);
        Submission proposed = new Submission(reserved.id(), sha256(payload.der()), reserved.binding(), reserved.createdAt());
        Stored stored = new Stored(prior.owner(), prior.attempt(), proposed, Optional.of(payload), hybridProof, false);
        byte[] bytes = encode(stored);
        Optional<Stored> existing = lookup(proposed.id());
        if (existing.isPresent() && existing.orElseThrow().payload().isPresent()) {
            return requireReplay(existing.orElseThrow(), bytes);
        }
        if (existing.isEmpty() || existing.orElseThrow().aborted()) {
            throw unavailable();
        }
        validateProof(policy.requireCurrent(reserved.binding()), stored);
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - Serializes exact completion against the original reservation.
            existing = lookup(proposed.id()).filter(value -> value.payload().isPresent());
            if (existing.isPresent()) {
                return requireReplay(existing.orElseThrow(), bytes);
            }
            policy.requireCurrent(reserved.binding());
            requireQuota(prior.owner(), bytes.length, Optional.of(proposed.id()), proposed.createdAt());
            control.mutateProtocol(List.of(new ServerControlStore.ProtocolMutation(
                    new ServerControlStore.ProtocolRecord(NAMESPACE, proposed.id(), sha256(bytes), bytes),
                    Optional.of(reservation.commitment))));
        }
        return proposed;
    }

    /**
     * Releases a known unsuccessful reservation's public payload budget while
     * retaining its original identity and time. A concurrently accepted CSR
     * is preserved, including when its mutation acknowledgement was lost.
     * @param reservation opaque reservation returned to the original generation call
     */
    public void abort(Reservation reservation) {
        Objects.requireNonNull(reservation, "reservation");
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - The tombstone competes with exact completion by CAS.
            ServerControlStore.ProtocolRecord record = control.protocolRecord(NAMESPACE, reservation.id()).orElseThrow(GeneratedCsrSubmissions::unavailable);
            if (!record.commitment().equals(reservation.commitment)) {
                return;
            }
            Stored value = decode(record);
            byte[] tombstone = encode(new Stored(value.owner(), value.attempt(), value.submission(),
                    Optional.empty(), Optional.empty(), true));
            control.mutateProtocol(List.of(new ServerControlStore.ProtocolMutation(
                    new ServerControlStore.ProtocolRecord(NAMESPACE, reservation.id(), sha256(tombstone), tombstone),
                    Optional.of(reservation.commitment))));
        }
    }

    /**
     * Looks up a submission owned by the authenticated principal.
     * @param authenticatedPrincipalId already authenticated principal
     * @param submissionId exact generated submission identity
     * @return owned receipt, or empty for missing or another principal's record
     */
    public Optional<Submission> findOwned(String authenticatedPrincipalId, String submissionId) {
        requireIdentifier(authenticatedPrincipalId);
        return lookup(submissionId).filter(value -> value.owner().equals(authenticatedPrincipalId) && value.payload().isPresent())
                .map(Stored::submission);
    }

    /**
     * Finds the completed public CSR admission for a client attempt.
     * @param authenticatedPrincipalId already authenticated principal
     * @param requestId that principal's stable client attempt identifier
     * @return owned completed receipt, or empty
     */
    public Optional<Submission> findOwnedByRequestId(String authenticatedPrincipalId, String requestId) {
        requireIdentifier(authenticatedPrincipalId);
        requireIdentifier(requestId);
        return findOwned(authenticatedPrincipalId, submissionId(authenticatedPrincipalId, requestId));
    }

    /**
     * Reports whether this owner already attempted generation.
     * @param authenticatedPrincipalId already authenticated principal
     * @param requestId that principal's stable client attempt identifier
     * @return whether the attempt was reserved, including interrupted attempts
     */
    public boolean hasAttempt(String authenticatedPrincipalId, String requestId) {
        requireIdentifier(authenticatedPrincipalId);
        requireIdentifier(requestId);
        return lookup(submissionId(authenticatedPrincipalId, requestId)).isPresent();
    }

    /**
     * Lists only public submission metadata the caller authorizes for the exact authority.
     * The predicate is evaluated before pagination, outside the control-store monitor.
     * @param authorityId exact receiving authority identity
     * @param after optional exclusive submission identity cursor
     * @param limit positive maximum result count, up to 100
     * @param visible caller authorization for each retained issuer and profile binding
     * @return finite page ordered by submission identity
     */
    public Page listByAuthority(PkiId authorityId, Optional<String> after, int limit, Predicate<Submission> visible) {
        Objects.requireNonNull(authorityId, "authorityId");
        Objects.requireNonNull(visible, "visible");
        return listForReview(after, limit, submission -> submission.binding().target().authorityId().equals(authorityId)
                && visible.test(submission));
    }

    /** Lists accepted requests across CAs under a required per-submission visibility predicate.
     * @param after optional exclusive submission cursor
     * @param limit positive maximum result count, up to 100
     * @param visible operator authorization and queue eligibility for the submission
     * @return bounded page of visible requests
     */
    public Page listForReview(Optional<String> after, int limit, Predicate<Submission> visible) {
        Objects.requireNonNull(visible, "visible");
        StoredPage page = listAccepted(after, limit, record -> visible.test(record.submission()));
        return new Page(page.items().stream().map(Stored::submission).toList(), page.next());
    }

    /** A requester's accepted submission.
     * @param requestId original navigation identifier
     * @param submission accepted request metadata
     */
    public record OwnedRequest(String requestId, Submission submission) { }

    /** A bounded page of accepted requests belonging to the authenticated requester.
     * @param items retained owner requests
     * @param next exclusive continuation cursor, when more records exist
     */
    public record OwnedPage(List<OwnedRequest> items, Optional<String> next) { }

    /** Lists accepted requests for the exact authenticated owner.
     * @param principal authenticated owner
     * @param after optional exclusive submission cursor
     * @param limit positive maximum result count, up to 100
     * @return bounded page of accepted owner requests
     */
    public OwnedPage listOwned(String principal, Optional<String> after, int limit) {
        requireIdentifier(principal);
        StoredPage page = listAccepted(after, limit, record -> record.owner().equals(principal));
        return new OwnedPage(page.items().stream().map(record -> new OwnedRequest(record.attempt(), record.submission())).toList(),
                page.next());
    }

    private record StoredPage(List<Stored> items, Optional<String> next) { }

    private StoredPage listAccepted(Optional<String> after, int limit, Predicate<Stored> visible) {
        Objects.requireNonNull(after, "after").ifPresent(GeneratedCsrSubmissions::requireSubmissionId);
        if (limit < 1 || limit > 100) {
            throw new IllegalArgumentException("Invalid generated CSR result page bound");
        }
        // Control keys are hashed independently of record IDs. Retain the smallest visible IDs only.
        NavigableMap<String, Stored> page = new TreeMap<>();
        try (ServerControlStore.ProtocolCursor cursor = control.protocolSnapshot(NAMESPACE)) {
            Optional<ServerControlStore.ProtocolRecord> next;
            while ((next = cursor.next()).isPresent()) {
                Stored record = decode(next.orElseThrow());
                Submission result = record.submission();
                if (record.payload().isEmpty()
                        || after.filter(previous -> result.id().compareTo(previous) <= 0).isPresent()
                        || !visible.test(record)) {
                    continue;
                }
                page.put(result.id(), record);
                if (page.size() > limit + 1) {
                    page.pollLastEntry();
                }
            }
        }
        Optional<String> next = Optional.empty();
        if (page.size() > limit) {
            page.pollLastEntry();
            next = Optional.of(page.lastKey());
        }
        return new StoredPage(List.copyOf(page.values()), next);
    }

    /**
     * Durably blocks a generated request before signing dispatch has been claimed.
     * @param authenticatedPrincipalId already authenticated and authorized requesting owner
     * @param submissionId exact generated submission identity
     * @return whether the block won the dispatch race
     * @throws IllegalStateException if the accepted submission is unavailable to this owner
     */
    public BlockResult blockOwned(String authenticatedPrincipalId, String submissionId) {
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - Serializes owner refusal and signing dispatch.
            findOwned(authenticatedPrincipalId, submissionId).orElseThrow(GeneratedCsrSubmissions::unavailable);
            Optional<String> current = fence(submissionId);
            if (current.isPresent()) {
                String value = current.orElseThrow();
                if (BLOCKED_FENCE.equals(value)) {
                    return BlockResult.ALREADY_BLOCKED;
                }
                if (value.startsWith(ISSUANCE_FENCE_PREFIX)) {
                    writeFence(submissionId, LOSS_FENCE_PREFIX + value.substring(ISSUANCE_FENCE_PREFIX.length()), current);
                }
                return BlockResult.ISSUANCE_STARTED;
            }
            writeFence(submissionId, BLOCKED_FENCE, Optional.empty());
            return BlockResult.BLOCKED;
        }
    }

    /**
     * Reports whether this owner's exact accepted request is durably blocked.
     * @param authenticatedPrincipalId already authenticated principal
     * @param submissionId exact generated submission identity
     * @return true only for the owning principal and an existing block
     */
    public boolean isBlockedOwned(String authenticatedPrincipalId, String submissionId) {
        return findOwned(authenticatedPrincipalId, submissionId).isPresent()
                && fence(submissionId).filter(BLOCKED_FENCE::equals).isPresent();
    }

    /**
     * Reports whether this owner durably reported loss, including after signing was claimed.
     * @param authenticatedPrincipalId already authenticated principal
     * @param submissionId exact generated submission identity
     * @return true only for the owning principal and an existing loss report
     */
    public boolean lossReportedOwned(String authenticatedPrincipalId, String submissionId) {
        return findOwned(authenticatedPrincipalId, submissionId).isPresent()
                && fence(submissionId).filter(GeneratedCsrSubmissions::lossReported).isPresent();
    }

    /**
     * Reads loss metadata for one generated submission already authorized for operator review.
     * @param submission exact accepted submission obtained from the caller's authorized page
     * @return whether that exact submission has a durable owner loss report
     */
    public boolean lossReportedForAuthorizedReview(Submission submission) {
        Objects.requireNonNull(submission, "submission");
        return lookup(submission.id()).filter(value -> value.payload().isPresent() && value.submission().equals(submission))
                .isPresent() && fence(submission.id()).filter(GeneratedCsrSubmissions::lossReported).isPresent();
    }

    /**
     * Fences owner loss reports immediately before the administrative signing receipt can be
     * durably claimed. A failed or uncertain claim remains fenced and must be reconciled.
     * @param submissionId exact generated submission identity
     * @param administrativeRequestId exact authorized administrative issuance request
     * @throws IllegalStateException if this submission was blocked or another issuance claimed it
     */
    public void markIssuanceStarted(String submissionId, String administrativeRequestId) {
        requireIdentifier(administrativeRequestId);
        String expected = ISSUANCE_FENCE_PREFIX + administrativeRequestId;
        synchronized (control) { // NOPMD AvoidSynchronizedStatement - This is the owner-loss and signing-acceptance fence.
            lookup(submissionId).filter(value -> value.payload().isPresent())
                    .orElseThrow(GeneratedCsrSubmissions::unavailable);
            Optional<String> current = fence(submissionId);
            if (current.isEmpty()) {
                writeFence(submissionId, expected, Optional.empty());
            } else if (!current.orElseThrow().equals(expected)) {
                throw new IllegalStateException("Generated CSR cannot claim signing dispatch");
            }
        }
    }

    /**
     * Resolves the exact ordinary correlated issuance command after issuance authorization.
     * Pass the returned command unchanged to the correlated signing service,
     * which independently checks issuer generation, chain and profile.
     *
     * @param submissionId exact server-owned submission identity
     * @param expectedAuthority authority authorized for issuance by the caller
     * @param expectedProfileId certificate profile authorized for issuance by the caller
     * @return public CSR with an immutable correlated signing intent
     * @throws IllegalStateException if the submission or active binding is unavailable
     */
    public CorrelatedEndEntityIssuanceRequest requireIssuance(String submissionId, PkiId expectedAuthority,
            String expectedProfileId) {
        return requireSigningInput(submissionId, expectedAuthority, expectedProfileId).command();
    }

    /**
     * Resolves the frozen signing command and exact retained proof after authorization.
     * @param submissionId exact server-owned submission identity
     * @param expectedAuthority authority authorized by the caller
     * @param expectedProfileId certificate profile authorized by the caller
     * @return immutable signing input and optional hybrid proof
     */
    public Issuance requireSigningInput(String submissionId, PkiId expectedAuthority, String expectedProfileId) {
        Stored stored = lookup(submissionId).filter(value -> value.payload().isPresent()).orElseThrow(GeneratedCsrSubmissions::unavailable);
        if (fence(submissionId).filter(GeneratedCsrSubmissions::lossReported).isPresent()) {
            throw new IllegalStateException("Generated CSR issuance is blocked by its owner");
        }
        GeneratedCsrPolicy.Binding binding = stored.submission().binding();
        if (!binding.target().authorityId().equals(expectedAuthority)
                || !binding.profile().profileId().equals(expectedProfileId)) {
            throw unavailable();
        }
        GeneratedCsrPolicy.Resolved current = policy.requireCurrent(binding);
        if (current.enrollmentProfile().filter(EnrollmentProfile::requireApproval).isPresent()
                && !current.certificateProfile().definition().approvalRequirement().requiresApproval()) {
            throw new IllegalStateException("Generated CSR enrollment approval is unavailable");
        }
        return new Issuance(issuance(stored), stored.hybridProof());
    }

    /**
     * Finds the exact accepted signing operation for an owner without reselecting a rotated authority.
     * @param authenticatedPrincipalId already authenticated principal
     * @param submissionId exact generated submission identity
     * @return public credential identifier once issuance completed
     */
    public Optional<PkiId> findIssuedOwned(String authenticatedPrincipalId, String submissionId) {
        requireIdentifier(authenticatedPrincipalId);
        return lookup(submissionId).filter(stored -> stored.owner().equals(authenticatedPrincipalId) && stored.payload().isPresent())
                .flatMap(this::findIssued);
    }

    /**
     * Finds the issued public certificate for a submission already authorized for operator review.
     * @param submission exact accepted submission obtained from the caller's authorized page
     * @return bound issued certificate ID or empty if issuance has not completed
     */
    public Optional<PkiId> findIssuedForAuthorizedReview(Submission submission) {
        Objects.requireNonNull(submission, "submission");
        return lookup(submission.id()).filter(stored -> stored.payload().isPresent() && stored.submission().equals(submission))
                .flatMap(this::findIssued);
    }

    /**
     * Observes a retained signing operation through the exact owner and frozen issuance identity.
     * @param authenticatedPrincipalId already authenticated principal
     * @param submissionId exact generated submission identity
     * @return safe signing lifecycle state, empty before acceptance or for another owner
     */
    public Optional<SemanticSigningState> findSigningStateOwned(String authenticatedPrincipalId, String submissionId) {
        requireIdentifier(authenticatedPrincipalId);
        return lookup(submissionId).filter(stored -> stored.owner().equals(authenticatedPrincipalId) && stored.payload().isPresent())
                .flatMap(this::findSigning).map(SemanticSigningOperation::state);
    }

    private Optional<SemanticSigningOperation> findSigning(Stored stored) {
        return session.semanticSigning().orElseThrow(GeneratedCsrSubmissions::unavailable).findIssuance(issuance(stored));
    }

    private Optional<PkiId> findIssued(Stored stored) {
        GeneratedCsrPolicy.Binding binding = stored.submission().binding();
        return findSigning(stored)
                .flatMap(SemanticSigningOperation::completedCredentialId)
                .map(credentialId -> {
                    Credential credential = session.repository().credential(credentialId).orElseThrow(GeneratedCsrSubmissions::unavailable);
                    if (!credential.issuerRef().caId().equals(binding.target().authorityId())
                            || !credential.issuerRef().issuerId().equals(binding.issuerId())
                            || !credential.issuerRef().chainPathId().equals(binding.pathId())
                            || !(credential.profileBinding() instanceof EndEntityProfileBinding profile)
                            || !profile.reference().equals(binding.profile())) {
                        throw unavailable();
                    }
                    return credentialId;
                });
    }

    private CorrelatedEndEntityIssuanceRequest issuance(Stored stored) {
        GeneratedCsrPolicy.Binding binding = stored.submission().binding();
        IssuanceIntent intent = new IssuanceIntent(stored.submission().id(), sha256(encode(stored)), binding.profile(),
                binding.issuerId(), binding.pathId(), binding.pathCommitment());
        return new CorrelatedEndEntityIssuanceRequest(new EndEntityIssuanceRequest(binding.target().authorityId(),
                stored.payload().orElseThrow(GeneratedCsrSubmissions::unavailable), binding.profile().profileId(), Optional.empty()), intent);
    }

    private void validateProof(GeneratedCsrPolicy.Resolved resolved, Stored stored) {
        X509EnrollmentPayload payload = stored.payload().orElseThrow(GeneratedCsrSubmissions::unavailable);
        boolean hybrid = resolved.certificateProfile().definition().hybridMode() instanceof HybridCertificateMode.AltSignature;
        if (hybrid != stored.hybridProof().isPresent()) {
            throw new IllegalArgumentException("Generated CSR proof roles do not match the selected profile");
        }
        ParsedCertificationRequest parsed;
        if (stored.hybridProof().isPresent()) {
            ParsedHybridSdkRequest sdk = HybridSdkProofs.parse(payload);
            AccessContext access = new AccessContext(new Principal("ADMIN_PRINCIPAL", stored.owner()),
                    new Purpose("request.generate"), Optional.empty(), Optional.empty());
            GeneratedCsrHybridProof.Evidence retainedProof = stored.hybridProof().orElseThrow();
            if (!MessageDigest.isEqual(retainedProof.primary().field(2), realm.value().getBytes(StandardCharsets.UTF_8))
                    || !MessageDigest.isEqual(retainedProof.target().field(3), stored.owner().getBytes(StandardCharsets.UTF_8))) {
                throw new IllegalArgumentException("Generated CSR hybrid proof is outside the retained request");
            }
            retainedProof.approval(session, access, issuance(stored).request(), sdk);
            parsed = sdk.primary();
        } else {
            CertificationRequestService requests = session.requests().orElseThrow(GeneratedCsrSubmissions::unavailable);
            parsed = requests.parseX509(payload);
            requests.requireProfileProof(parsed, resolved.binding().profile());
        }
        resolved.enrollmentProfile().ifPresent(profile -> EnrollmentCoordinator.validateIdentity(profile, parsed));
    }

    private Optional<Stored> lookup(String id) {
        requireSubmissionId(id);
        return control.protocolRecord(NAMESPACE, id).map(this::decode);
    }

    private static void requireSubmissionId(String id) {
        if (id == null || !id.matches("gcsr:[0-9a-f]{64}")) {
            throw new IllegalArgumentException("Invalid generated CSR submission identity");
        }
    }

    private void requireQuota(String principal, int incoming, Optional<String> replacing, Instant observedAt) {
        AdmissionRate rate = limits.admissionRate();
        Instant cutoff = observedAt.minus(rate.window());
        boolean checkRate = replacing.isEmpty();
        int principalRecent = 1;
        int realmRecent = 1;
        long retainedBytes = incoming;
        int realmCount = 1;
        int principalCount = 1;
        try (ServerControlStore.ProtocolCursor cursor = control.protocolSnapshot(NAMESPACE)) {
            Optional<ServerControlStore.ProtocolRecord> next;
            while ((next = cursor.next()).isPresent()) {
                ServerControlStore.ProtocolRecord record = next.orElseThrow();
                if (replacing.filter(record.recordId()::equals).isPresent()) {
                    continue;
                }
                Stored retained = decode(record);
                int encodedLength = record.payload().length;
                retainedBytes = Math.addExact(retainedBytes, retained.payload().isEmpty() && !retained.aborted()
                        ? reserveCharge(encodedLength) : encodedLength);
                realmCount++;
                boolean owned = retained.owner().equals(principal);
                if (owned) {
                    principalCount++;
                }
                if (checkRate && retained.submission().createdAt().isAfter(cutoff)) {
                    realmRecent++;
                    if (owned) {
                        principalRecent++;
                    }
                    requireAdmissionRate(rate, realmRecent, principalRecent);
                }
                if (retainedBytes > limits.maximumRetainedBytes() || realmCount > limits.maximumRealmCount()
                        || principalCount > limits.maximumPrincipalCount()) {
                    throw quotaExceeded();
                }
            }
        }
        if (retainedBytes > limits.maximumRetainedBytes()) {
            throw quotaExceeded();
        }
    }

    private static void requireAdmissionRate(AdmissionRate rate, int realmRecent, int principalRecent) {
        if (realmRecent > rate.maximumRealmAttempts() || principalRecent > rate.maximumPrincipalAttempts()) {
            throw new Capacity("Generated CSR admission rate exhausted");
        }
    }

    private Optional<String> fence(String id) {
        return control.protocolRecord(FENCE_NAMESPACE, id).map(GeneratedCsrSubmissions::decodeFence);
    }

    private void writeFence(String id, String value, Optional<String> expected) {
        byte[] bytes = value.getBytes(StandardCharsets.US_ASCII);
        ServerControlStore.ProtocolRecord record = new ServerControlStore.ProtocolRecord(FENCE_NAMESPACE, id, sha256(bytes), bytes);
        control.mutateProtocol(List.of(new ServerControlStore.ProtocolMutation(record,
                expected.map(prior -> sha256(prior.getBytes(StandardCharsets.US_ASCII))))));
    }

    private static boolean lossReported(String value) {
        return BLOCKED_FENCE.equals(value) || value.startsWith(LOSS_FENCE_PREFIX);
    }

    private static String decodeFence(ServerControlStore.ProtocolRecord record) {
        byte[] bytes = record.payload();
        String value = new String(bytes, StandardCharsets.US_ASCII);
        if (!FENCE_NAMESPACE.equals(record.namespace()) || !sha256(bytes).equals(record.commitment())
                || !lossReported(value) && !value.startsWith(ISSUANCE_FENCE_PREFIX)) {
            throw unavailable();
        }
        if (value.startsWith(ISSUANCE_FENCE_PREFIX)) {
            requireIdentifier(value.substring(ISSUANCE_FENCE_PREFIX.length()));
        } else if (value.startsWith(LOSS_FENCE_PREFIX)) {
            requireIdentifier(value.substring(LOSS_FENCE_PREFIX.length()));
        }
        return value;
    }

    private int reserveCharge(int metadataBytes) {
        return Math.addExact(metadataBytes, Math.addExact(limits.maximumRequestBytes(), MAX_PROOF_BYTES));
    }

    private String submissionId(String owner, String attempt) {
        return ID_PREFIX + sha256((realm.value() + "\n" + owner + "\n" + attempt).getBytes(StandardCharsets.UTF_8));
    }

    private Submission requireReplay(Stored existing, byte[] proposed) {
        if (!MessageDigest.isEqual(encode(existing), proposed)) {
            throw new IllegalStateException("Generated CSR attempt conflicts with the original submission");
        }
        return existing.submission();
    }

    private byte[] encode(Stored value) {
        try (ByteArrayOutputStream bytes = new ByteArrayOutputStream(); DataOutputStream output = new DataOutputStream(bytes)) {
            output.writeInt(RECORD_VERSION);
            output.writeUTF(realm.value());
            output.writeUTF(value.owner());
            output.writeUTF(value.attempt());
            output.writeLong(value.submission().createdAt().getEpochSecond());
            output.writeInt(value.submission().createdAt().getNano());
            output.writeBoolean(value.aborted());
            writeBinding(output, value.submission().binding());
            byte[] der = value.payload().map(X509EnrollmentPayload::der).orElseGet(() -> new byte[0]);
            output.writeInt(der.length);
            output.write(der);
            output.writeBoolean(value.hybridProof().isPresent());
            if (value.hybridProof().isPresent()) {
                writeProof(output, value.hybridProof().orElseThrow());
            }
            output.flush();
            return bytes.toByteArray();
        } catch (IOException failure) {
            throw new IllegalStateException("Generated CSR record encoding failed", failure);
        }
    }

    private static void writeBinding(DataOutputStream output, GeneratedCsrPolicy.Binding binding) throws IOException {
        output.writeUTF(binding.target().authorityId().value());
        output.writeUTF(binding.profile().profileId());
        output.writeLong(binding.profile().profileVersion());
        output.write(binding.profile().canonicalSha256());
        output.writeUTF(binding.issuerId().value());
        output.writeUTF(binding.pathId().value());
        output.writeUTF(binding.pathCommitment());
        output.writeUTF(binding.algorithmBindingsCommitment());
        output.writeBoolean(binding.target().enrollmentProfileId().isPresent());
        if (binding.target().enrollmentProfileId().isPresent()) {
            output.writeUTF(binding.target().enrollmentProfileId().orElseThrow());
            output.writeUTF(binding.enrollmentRecordCommitment().orElseThrow());
        }
    }

    private Stored decode(ServerControlStore.ProtocolRecord record) {
        byte[] bytes = record.payload();
        if (!NAMESPACE.equals(record.namespace()) || !sha256(bytes).equals(record.commitment())) {
            throw unavailable();
        }
        try (DataInputStream input = new DataInputStream(new ByteArrayInputStream(bytes))) {
            if (input.readInt() != RECORD_VERSION || !realm.value().equals(input.readUTF())) {
                throw unavailable();
            }
            String owner = input.readUTF();
            String attempt = input.readUTF();
            requireIdentifier(owner);
            requireIdentifier(attempt);
            if (!submissionId(owner, attempt).equals(record.recordId())) {
                throw unavailable();
            }
            Instant createdAt = Instant.ofEpochSecond(input.readLong(), input.readInt());
            boolean aborted = input.readBoolean();
            GeneratedCsrPolicy.Binding binding = readBinding(input);
            int length = input.readInt();
            requireDerLength(length, input.available());
            byte[] der = input.readNBytes(length);
            Optional<GeneratedCsrHybridProof.Evidence> proof = input.readBoolean()
                    ? Optional.of(readProof(input)) : Optional.empty();
            requirePayloadState(input.available(), length, proof.isPresent(), aborted);
            return new Stored(owner, attempt, new Submission(record.recordId(), length == 0 ? "" : sha256(der), binding, createdAt),
                    length == 0 ? Optional.empty() : Optional.of(new X509EnrollmentPayload(X509EnrollmentPayload.Kind.PKCS10, der)), proof, aborted);
        } catch (IOException | IllegalArgumentException invalid) {
            throw new IllegalStateException(UNAVAILABLE, invalid);
        }
    }

    private static void requireDerLength(int length, int remaining) {
        if (length < 0 || length > MAX_DER_BYTES || length >= remaining) {
            throw unavailable();
        }
    }

    private static void requirePayloadState(int remaining, int length, boolean proofPresent, boolean aborted) {
        if (remaining != 0 || length == 0 && proofPresent || length > 0 && aborted) {
            throw unavailable();
        }
    }

    private static void writeProof(DataOutputStream output, GeneratedCsrHybridProof.Evidence proof) throws IOException {
        byte[][] fields = {proof.primary().encode(), proof.target().encode(), proof.primaryProof(), proof.alternativeProof()};
        int bytes = Integer.BYTES * fields.length + proof.commitment().length() + 16;
        for (byte[] field : fields) {
            bytes = Math.addExact(bytes, field.length);
            if (bytes > MAX_PROOF_BYTES) {
                throw new IllegalArgumentException("Generated CSR hybrid proof exceeds the request budget");
            }
            output.writeInt(field.length);
            output.write(field);
        }
        output.writeUTF(proof.commitment());
        output.writeLong(proof.acceptedAt().getEpochSecond());
        output.writeInt(proof.acceptedAt().getNano());
    }

    private static GeneratedCsrHybridProof.Evidence readProof(DataInputStream input) throws IOException {
        int initial = input.available();
        if (initial > MAX_PROOF_BYTES) {
            throw unavailable();
        }
        HybridSdkFrame primary = HybridSdkFrame.decode(readProofField(input));
        HybridSdkFrame target = HybridSdkFrame.decode(readProofField(input));
        byte[] primaryProof = readProofField(input);
        byte[] alternativeProof = readProofField(input);
        String commitment = input.readUTF();
        Instant acceptedAt = Instant.ofEpochSecond(input.readLong(), input.readInt());
        return new GeneratedCsrHybridProof.Evidence(primary, target, primaryProof, alternativeProof, commitment, acceptedAt);
    }

    private static byte[] readProofField(DataInputStream input) throws IOException {
        int length = input.readInt();
        if (length <= 0 || length > input.available() || length > MAX_PROOF_BYTES) {
            throw unavailable();
        }
        return input.readNBytes(length);
    }

    private static GeneratedCsrPolicy.Binding readBinding(DataInputStream input) throws IOException {
        PkiId authority = new PkiId(input.readUTF());
        String profileId = input.readUTF();
        CertificateProfileRef profile = new CertificateProfileRef(profileId, input.readLong(), input.readNBytes(DIGEST_BYTES));
        PkiId issuer = new PkiId(input.readUTF());
        PkiId path = new PkiId(input.readUTF());
        String chain = input.readUTF();
        String registry = input.readUTF();
        Optional<String> enrollmentProfile = Optional.empty();
        Optional<String> enrollmentCommitment = Optional.empty();
        if (input.readBoolean()) {
            enrollmentProfile = Optional.of(input.readUTF());
            enrollmentCommitment = Optional.of(input.readUTF());
        }
        return new GeneratedCsrPolicy.Binding(new GeneratedCsrPolicy.Target(authority, profileId, enrollmentProfile),
                profile, issuer, path, chain, registry, enrollmentCommitment);
    }

    private static IllegalStateException unavailable() {
        return new IllegalStateException(UNAVAILABLE);
    }

    private static Capacity quotaExceeded() {
        return new Capacity("Generated CSR retained request budget exhausted");
    }

    private static void requireIdentifier(String value) {
        if (value == null || !value.matches("[a-zA-Z0-9][a-zA-Z0-9._:-]{0,255}")) {
            throw new IllegalArgumentException("Invalid generated CSR actor or attempt identity");
        }
    }

    private static String sha256(byte[] input) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(input));
        } catch (NoSuchAlgorithmException impossible) {
            throw new IllegalStateException("SHA-256 unavailable", impossible);
        }
    }
}
