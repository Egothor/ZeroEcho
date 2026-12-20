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
package zeroecho.pki.server.http;

import zeroecho.pki.api.audit.AccessContext;
import zeroecho.pki.api.hybrid.HybridCertificateMode;
import zeroecho.pki.api.issuance.EndEntityIssuanceRequest;
import zeroecho.pki.api.request.X509EnrollmentPayload;
import com.sun.net.httpserver.HttpsExchange;
import java.io.IOException;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.MessageDigest;
import java.security.SecureRandom;
import java.time.Clock;
import java.util.ArrayList;
import java.util.Arrays;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.concurrent.Semaphore;
import zeroecho.core.io.CancellationSignal;
import zeroecho.pki.api.PkiId;
import zeroecho.pki.api.ca.CaRecord;
import zeroecho.pki.api.ca.CaState;
import zeroecho.pki.api.profile.ActiveCertificateProfile;
import zeroecho.pki.api.profile.CertificateProfileKind;
import zeroecho.pki.application.PkiOperation;
import zeroecho.pki.application.PkiOperationOutcome;
import zeroecho.pki.application.PkiOperationValue;
import zeroecho.pki.server.Permission;
import zeroecho.pki.server.PkiServerConfiguration;
import zeroecho.pki.server.ServerRealmContext;
import zeroecho.pki.server.enrollment.GeneratedCsrPolicy;
import zeroecho.pki.server.enrollment.GeneratedCsrHybridProof;
import zeroecho.pki.server.enrollment.GeneratedCsrSubmissions;
import zeroecho.pki.server.spi.PkiServerAuthenticationResult;
import zeroecho.pkix.CertificationRequestException;
import zeroecho.pkix.csr.ApplicantCertificationRequest;
import zeroecho.pkix.csr.ApplicantKeyGeneration;

import static zeroecho.pki.server.http.GeneratedCsrOptions.list;
import static zeroecho.pki.server.http.GeneratedCsrOptions.object;
import static zeroecho.pki.server.http.GeneratedCsrOptions.text;

/** Authenticated discovery and bounded immediate generation for the console CSR workflow. */
// Independent HTTP endpoints share one authentication and request-generation custody boundary.
@SuppressWarnings("PMD.CyclomaticComplexity")
final class GeneratedCsrRoute {
    /* default */ static final String PATH = "/admin/v1/generated-csr";
    private static final String OPERATION = "request.generate";
    private static final String GET = "GET";
    private static final String POST = "POST";
    private static final String AUTHORITY_ID = "authorityId";
    private static final String PROFILE_ID = "profileId";
    private static final int MAXIMUM_QUERY_LENGTH = 1024;
    private static final int CATALOG_LIMIT = 40;
    private static final int MAXIMUM_BODY_BYTES = 48_000;
    private final ServerRealmContext realm;
    private final PkiServerConfiguration configuration;
    private final Clock clock;
    private final Semaphore generationSlots = new Semaphore(1);
    private final SecureRandom random = new SecureRandom();

    /* default */ GeneratedCsrRoute(ServerRealmContext realm, PkiServerConfiguration configuration, Clock clock) {
        this.realm = realm;
        this.configuration = configuration;
        this.clock = clock;
    }

    /* default */ HttpResponses.Response respond(HttpsExchange exchange, String path, String trace,
            PkiServerAuthenticationResult.Authenticated actor) throws IOException {
        try {
            return dispatch(exchange, path, trace, actor);
        } catch (GeneratedCsrSubmissions.Capacity full) {
            return failure(429, trace, "GENERATED_CSR_CAPACITY");
        } catch (SecurityException unavailable) {
            return failure(404, trace, "GENERATED_CSR_NOT_FOUND");
        } catch (GeneratedCsrHttpCodec.InvalidSubject invalid) {
            return failure(400, trace, "GENERATED_CSR_SUBJECT_INVALID");
        } catch (GeneratedCsrHttpCodec.InvalidSan invalid) {
            return failure(400, trace, "GENERATED_CSR_SAN_INVALID");
        } catch (GeneratedCsrHttpCodec.InvalidPassphrase invalid) {
            return failure(400, trace, "GENERATED_CSR_PASSPHRASE_INVALID");
        } catch (zeroecho.pki.api.PkiException invalid) {
            return failure(400, trace, "GENERATED_CSR_PROFILE_REJECTED");
        } catch (IllegalArgumentException invalid) {
            return failure(400, trace, "GENERATED_CSR_INVALID");
        } catch (GeneralSecurityException | CertificationRequestException | IllegalStateException unavailable) {
            return failure(503, trace, "GENERATED_CSR_PROVIDER_UNAVAILABLE");
        }
    }

    private HttpResponses.Response dispatch(HttpsExchange exchange, String path, String trace,
            PkiServerAuthenticationResult.Authenticated actor)
            throws IOException, GeneralSecurityException, CertificationRequestException {
        String principal = actor.endClientPrincipalId();
        String method = exchange.getRequestMethod();
        if (GET.equals(method)) {
            return get(exchange, path, trace, principal);
        }
        if (POST.equals(method)) {
            if (PATH.equals(path)) {
                return submit(exchange, trace, actor);
            }
            if (path.startsWith(PATH + "/") && path.endsWith("/key-loss")
                    && exchange.getRequestURI().getRawQuery() == null) {
                String id = path.substring(PATH.length() + 1, path.length() - "/key-loss".length());
                return keyLoss(exchange, trace, principal, id);
            }
        }
        return failure(404, trace, "GENERATED_CSR_NOT_FOUND");
    }

    private HttpResponses.Response get(HttpsExchange exchange, String path, String trace, String principal) {
        String query = exchange.getRequestURI().getRawQuery();
        return switch (path) {
            case PATH -> discovery(query, trace, principal);
            case PATH + "/intake" -> intake(query, trace, principal, false);
            case PATH + "/pending" -> intake(query, trace, principal, true);
            case PATH + "/mine" -> ownedRequests(query, trace, principal);
            default -> requestStatus(path, trace, principal, query);
        };
    }

    private HttpResponses.Response requestStatus(String path, String trace, String principal, String query) {
        if (path.startsWith(PATH + "/") && query == null) {
            String id = path.substring(PATH.length() + 1);
            Optional<GeneratedCsrSubmissions.Submission> result = realm.generatedCsrSubmissions().findOwnedByRequestId(principal, id);
            if (result.isPresent()) {
                return status(trace, principal, id, result.orElseThrow());
            }
        }
        return failure(404, trace, "GENERATED_CSR_NOT_FOUND");
    }

    private record ProfilePage(List<ActiveCertificateProfile> items, Optional<String> next) { }

    private HttpResponses.Response discovery(String query, String trace, String principal) {
        Map<String, String> selection = query == null ? Map.of() : query(query);
        if (selection.keySet().equals(java.util.Set.of(AUTHORITY_ID, PROFILE_ID))) {
            GeneratedCsrPolicy.Resolved policy = requireTarget(principal, new PkiId(selection.get(AUTHORITY_ID)), selection.get(PROFILE_ID), trace);
            if (!supported(policy.certificateProfile())) {
                return failure(422, trace, "GENERATED_CSR_POLICY_UNAVAILABLE");
            }
            return HttpResponses.success(trace, OPERATION, GeneratedCsrOptions.selection(policy, realm.session().algorithmBindings()));
        }
        if (selection.keySet().equals(java.util.Set.of(AUTHORITY_ID, "afterProfileId"))) {
            CaRecord authority = realm.session().repository().authority(new PkiId(selection.get(AUTHORITY_ID)))
                    .filter(value -> value.state() == CaState.ACTIVE).orElseThrow(SecurityException::new);
            Optional<PkiOperationValue.ObjectValue> row = authorityRow(authority, principal, trace, Optional.of(selection.get("afterProfileId")));
            return HttpResponses.success(trace, OPERATION, object(Map.of("authorities", list(row.stream().toList()))));
        }
        if (!selection.isEmpty() && !selection.keySet().equals(java.util.Set.of("afterAuthorityId"))) {
            throw new IllegalArgumentException("Invalid generated CSR selection");
        }
        Optional<PkiId> after = Optional.ofNullable(selection.get("afterAuthorityId")).map(PkiId::new);
        List<CaRecord> page = realm.session().repository().authorities(after, CATALOG_LIMIT + 1);
        boolean more = page.size() > CATALOG_LIMIT;
        List<PkiOperationValue.ObjectValue> authorities = new ArrayList<>();
        ProfilePage first = profiles(Optional.empty());
        for (CaRecord authority : page.subList(0, Math.min(page.size(), CATALOG_LIMIT))) {
            if (authority.state() == CaState.ACTIVE) {
                authorityRow(authority, principal, trace, first).ifPresent(authorities::add);
            }
        }
        Map<String, PkiOperationValue> result = new LinkedHashMap<>();
        result.put("authorities", list(authorities));
        if (more) { result.put("nextAuthorityId", text(page.get(CATALOG_LIMIT - 1).caId().value())); }
        return HttpResponses.success(trace, OPERATION, object(result));
    }

    private Optional<PkiOperationValue.ObjectValue> authorityRow(CaRecord authority, String principal, String trace,
            Optional<String> after) {
        return authorityRow(authority, principal, trace, profiles(after));
    }

    private Optional<PkiOperationValue.ObjectValue> authorityRow(CaRecord authority, String principal, String trace,
            ProfilePage page) {
        ProfilePage currentPage = page;
        List<PkiOperationValue.ObjectValue> available = new ArrayList<>();
        while (true) {
            for (ActiveCertificateProfile profile : currentPage.items()) {
                if (!supported(profile) || !allowed(principal, authority, profile.reference().profileId(), trace)) { continue; }
                available.add(object(Map.of(PROFILE_ID, text(profile.reference().profileId()),
                        "displayName", text(profile.definition().displayName()))));
            }
            if (!available.isEmpty()) {
                return Optional.of(authorityResult(authority, currentPage, available));
            }
            if (currentPage.next().isEmpty()) { return Optional.empty(); }
            currentPage = profiles(currentPage.next());
        }
    }

    private static PkiOperationValue.ObjectValue authorityResult(CaRecord authority, ProfilePage page,
            List<PkiOperationValue.ObjectValue> available) {
        Map<String, PkiOperationValue> row = new LinkedHashMap<>();
        row.put(AUTHORITY_ID, text(authority.caId().value()));
        row.put("displayName", text(authority.subjectRef().value()));
        row.put("profiles", list(available));
        page.next().ifPresent(after -> row.put("nextProfileId", text(after)));
        return object(row);
    }

    private ProfilePage profiles(Optional<String> after) {
        PkiOperationOutcome outcome = realm.session().operations().execute(
                new PkiOperation.ListProfiles(CATALOG_LIMIT, after), CancellationSignal.NONE);
        if (!(outcome instanceof PkiOperationOutcome.Completed completed)
                || !(completed.result().fields().get("profiles") instanceof PkiOperationValue.ListValue rows)) {
            return new ProfilePage(List.of(), Optional.empty());
        }
        List<ActiveCertificateProfile> profiles = new ArrayList<>();
        for (PkiOperationValue row : rows.values()) {
            if (!(row instanceof PkiOperationValue.ObjectValue object)
                    || !(object.fields().get(PROFILE_ID) instanceof PkiOperationValue.Text id)
                    || !object.fields().containsKey("activeVersion")) { continue; }
            ActiveCertificateProfile profile = realm.session().profiles().requireActiveProfile(id.value());
            if (profile.definition().certificateType() == CertificateProfileKind.END_ENTITY
                    && "x509".equals(profile.definition().formatId().value())) {
                profiles.add(profile);
            }
        }
        PkiOperationValue cursor = completed.result().fields().get("nextCursor");
        return new ProfilePage(List.copyOf(profiles), cursor instanceof PkiOperationValue.Text value
                ? Optional.of(value.value()) : Optional.empty());
    }

    private GeneratedCsrPolicy.Resolved requireTarget(String principal, PkiId authorityId, String profileId, String trace) {
        CaRecord authority = realm.session().repository().authority(authorityId)
                .filter(value -> value.state() == CaState.ACTIVE).orElseThrow(SecurityException::new);
        if (!allowed(principal, authority, profileId, trace)) { throw new SecurityException(); }
        return realm.generatedCsrPolicy().resolve(new GeneratedCsrPolicy.Target(authorityId, profileId, Optional.empty()));
    }

    private boolean allowed(String principal, CaRecord authority, String profile, String trace) {
        Permission.Scope scope = new Permission.Scope(configuration.realm().realmId(), Optional.of(authority.caId()),
                Optional.of(authority.currentIssuanceIssuerId()), Optional.of(profile));
        Permission.Resource resource = new Permission.Resource(Permission.ResourceType.REQUEST, scope,
                Optional.empty(), Optional.of(principal));
        return realm.gateway().authorizeControl(principal, Permission.Action.REQUEST_SUBMIT, resource,
                new Permission.Context(Optional.empty(), false, true, Map.of()), trace).allowed();
    }

    private HttpResponses.Response intake(String rawQuery, String trace, String principal, boolean pending) {
        Map<String, String> selection = rawQuery == null ? Map.of() : query(rawQuery);
        if (selection.containsKey(AUTHORITY_ID) == pending
                || !java.util.Set.of(AUTHORITY_ID, "after").containsAll(selection.keySet())) {
            throw new IllegalArgumentException("Invalid generated CSR intake scope");
        }
        Optional<PkiId> authority = Optional.ofNullable(selection.get(AUTHORITY_ID)).map(PkiId::new);
        GeneratedCsrSubmissions submissions = realm.generatedCsrSubmissions();
        GeneratedCsrSubmissions.Page page = submissions.listForReview(
                Optional.ofNullable(selection.get("after")), CATALOG_LIMIT, submission -> {
                    GeneratedCsrPolicy.Binding binding = submission.binding();
                    PkiId authorityId = binding.target().authorityId();
                    if (authority.filter(selected -> !selected.equals(authorityId)).isPresent()) { return false; }
                    Permission.Scope scope = new Permission.Scope(configuration.realm().realmId(), Optional.of(authorityId),
                            Optional.of(binding.issuerId()), Optional.of(binding.profile().profileId()));
                    Permission.Resource resource = new Permission.Resource(Permission.ResourceType.REQUEST, scope,
                            Optional.of(new PkiId(submission.id())), Optional.empty());
                    if (!realm.gateway().authorizeControl(principal, Permission.Action.REQUEST_READ_ANY, resource,
                            Permission.Context.empty(), trace).allowed()) { return false; }
                    if (!pending) { return true; }
                    Permission.Resource certificate = new Permission.Resource(Permission.ResourceType.CERTIFICATE, scope,
                            Optional.empty(), Optional.empty());
                    return realm.gateway().authorizeControl(principal, Permission.Action.CERTIFICATE_ISSUE, certificate,
                            Permission.Context.empty(), trace).allowed()
                            && !submissions.lossReportedForAuthorizedReview(submission)
                            && realm.administrativeRequests().generatedCsrOperatorReviewState(submission).isEmpty()
                            && submissions.findIssuedForAuthorizedReview(submission).isEmpty();
                });
        Map<String, PkiOperationValue> result = new LinkedHashMap<>();
        result.put("submissions", list(page.items().stream().map(this::intakeRow).toList()));
        page.next().ifPresent(after -> result.put("next", text(after)));
        return HttpResponses.success(trace, OPERATION, object(result));
    }

    private HttpResponses.Response ownedRequests(String rawQuery, String trace, String principal) {
        Map<String, String> selection = rawQuery == null ? Map.of() : query(rawQuery);
        if (!java.util.Set.of("after").containsAll(selection.keySet())) {
            throw new IllegalArgumentException("Invalid generated CSR history query");
        }
        GeneratedCsrSubmissions.OwnedPage page = realm.generatedCsrSubmissions().listOwned(principal, Optional.ofNullable(selection.get("after")), CATALOG_LIMIT);
        Map<String, PkiOperationValue> result = new LinkedHashMap<>();
        result.put("requests", list(page.items().stream().map(item -> object(Map.of(
                "requestId", text(item.requestId()), PROFILE_ID, text(item.submission().binding().profile().profileId()),
                "createdAt", text(item.submission().createdAt().toString())))).toList()));
        page.next().ifPresent(after -> result.put("next", text(after)));
        return HttpResponses.success(trace, OPERATION, object(result));
    }

    private PkiOperationValue.ObjectValue intakeRow(GeneratedCsrSubmissions.Submission submission) {
        GeneratedCsrSubmissions submissions = realm.generatedCsrSubmissions();
        Map<String, PkiOperationValue> row = new LinkedHashMap<>();
        row.put("submissionId", text(submission.id()));
        row.put(AUTHORITY_ID, text(submission.binding().target().authorityId().value()));
        row.put(PROFILE_ID, text(submission.binding().profile().profileId()));
        row.put("createdAt", text(submission.createdAt().toString()));
        row.put("lossReported", new PkiOperationValue.BooleanValue(submissions.lossReportedForAuthorizedReview(submission)));
        submissions.findIssuedForAuthorizedReview(submission).ifPresent(id -> row.put("credentialId", text(id.value())));
        return object(row);
    }

    private boolean supported(ActiveCertificateProfile profile) {
        HybridCertificateMode mode = profile.definition().hybridMode();
        if (mode instanceof HybridCertificateMode.AltSignature hybrid
                && (configuration.listener().hybridSdk().isEmpty()
                    || hybrid.subjectKeySource() != HybridCertificateMode.AlternativeSubjectKeySource.REQUEST)) {
            return false;
        }
        return GeneratedCsrOptions.roles(profile.definition(), realm.session().algorithmBindings()).stream()
                .allMatch(role -> role.algorithms().stream().anyMatch(algorithm -> !algorithm.signatures().isEmpty()));
    }

    private HttpResponses.Response keyLoss(HttpsExchange exchange, String trace, String principal, String requestId)
            throws IOException {
        if (!"application/json".equalsIgnoreCase(exchange.getRequestHeaders().getFirst("Content-Type"))) {
            return failure(415, trace, "GENERATED_CSR_JSON_REQUIRED");
        }
        byte[] body = exchange.getRequestBody().readNBytes(65);
        if (!object(Map.of("version", GeneratedCsrOptions.integer(1))).equals(StrictJson.parse(body, 64))) {
            return failure(400, trace, "GENERATED_CSR_INVALID");
        }
        GeneratedCsrSubmissions submissions = realm.generatedCsrSubmissions();
        Optional<GeneratedCsrSubmissions.Submission> owned = submissions.findOwnedByRequestId(principal, requestId);
        if (owned.isEmpty()) { return failure(404, trace, "GENERATED_CSR_NOT_FOUND"); }
        GeneratedCsrSubmissions.BlockResult outcome = submissions.blockOwned(principal, owned.orElseThrow().id());
        return HttpResponses.success(trace, OPERATION, object(Map.of("outcome", text(outcome.name()))));
    }

    private HttpResponses.Response submit(HttpsExchange exchange, String trace,
            PkiServerAuthenticationResult.Authenticated actor)
            throws IOException, GeneralSecurityException, CertificationRequestException {
        if (exchange.getRequestURI().getRawQuery() != null
                || !"application/json".equalsIgnoreCase(exchange.getRequestHeaders().getFirst("Content-Type"))) {
            return failure(415, trace, "GENERATED_CSR_JSON_REQUIRED");
        }
        if (!generationSlots.tryAcquire()) { return failure(429, trace, "GENERATED_CSR_BUSY"); }
        byte[] body = null;
        try {
            int maximum = Math.min(MAXIMUM_BODY_BYTES, configuration.listener().maximumBodyBytes());
            body = exchange.getRequestBody().readNBytes(maximum + 1);
            try (GeneratedCsrHttpCodec.Submission submission = GeneratedCsrHttpCodec.decode(body, maximum)) {
                return generate(actor, trace, submission);
            }
        } finally {
            if (body != null) { Arrays.fill(body, (byte) 0); }
            generationSlots.release();
        }
    }

    private HttpResponses.Response generate(PkiServerAuthenticationResult.Authenticated actor, String trace,
            GeneratedCsrHttpCodec.Submission command)
            throws GeneralSecurityException, CertificationRequestException, IOException {
        String principal = actor.endClientPrincipalId();
        GeneratedCsrPolicy.Resolved policy = requireTarget(principal, command.authorityId(), command.profileId(), trace);
        if (!GeneratedCsrOptions.commitment(policy.binding()).equals(command.policyCommitment())) {
            return failure(409, trace, "GENERATED_CSR_POLICY_CHANGED");
        }
        if (!supported(policy.certificateProfile())) {
            return failure(422, trace, "GENERATED_CSR_POLICY_UNAVAILABLE");
        }
        try {
            GeneratedCsrOptions.validateChoices(policy.certificateProfile().definition(), command.keys(), command.sans(),
                    realm.session().algorithmBindings());
        } catch (IllegalArgumentException invalid) {
            return failure(400, trace, "GENERATED_CSR_PROFILE_REJECTED");
        }
        if (command.keys().size() == 2 && actor.credentialEvidence().isEmpty()) {
            return failure(403, trace, "GENERATED_CSR_AUTHENTICATION_EVIDENCE_REQUIRED");
        }
        GeneratedCsrSubmissions submissions = realm.generatedCsrSubmissions();
        if (submissions.hasAttempt(principal, command.requestId())) {
            return failure(409, trace, "GENERATED_CSR_ALREADY_ATTEMPTED");
        }
        GeneratedCsrSubmissions.Reservation reservation = submissions.reserve(principal, command.requestId(), policy.binding());
        Map<String, ApplicantKeyGeneration.KeyHandle> keys = new LinkedHashMap<>();
        boolean accepted = false;
        try {
            for (GeneratedCsrHttpCodec.Key selection : command.keys()) {
                keys.put(selection.role(), ApplicantKeyGeneration.generate(selection.algorithm(), selection.parameters(),
                        selection.signature(), random));
            }
            ApplicantKeyGeneration.KeyHandle primary = keys.get("primary"); // NOPMD CloseResource - Borrowed from keys; the finally block closes every owned handle.
            Optional<ApplicantKeyGeneration.KeyHandle> alternative = Optional.ofNullable(keys.get("alternative"));
            byte[] csr = ApplicantCertificationRequest.create(command.subject(), command.sans(), primary.publicKey(),
                    alternative.map(ApplicantKeyGeneration.KeyHandle::publicKey), primary.signer()).encoded();
            Optional<GeneratedCsrHybridProof.Evidence> proof = Optional.empty();
            if (alternative.isPresent()) {
                String origin = configuration.listener().hybridSdk().orElseThrow().canonicalOrigin();
                proof = Optional.of(GeneratedCsrHybridProof.create(realm.session(), policy.binding(),
                        configuration.realm().realmId(), origin, actor, csr, primary, alternative.orElseThrow(),
                        clock.instant(), random));
            } else {
                AccessContext access = new AccessContext(
                        new zeroecho.pki.api.audit.Principal("ADMIN_PRINCIPAL", principal),
                        new zeroecho.pki.api.audit.Purpose(OPERATION), Optional.empty(), Optional.empty());
                X509EnrollmentPayload payload = new X509EnrollmentPayload(
                        X509EnrollmentPayload.Kind.PKCS10, csr);
                EndEntityIssuanceRequest request = new EndEntityIssuanceRequest(command.authorityId(),
                        payload, command.profileId(), Optional.empty());
                realm.session().semanticSigning().orElseThrow().validateEndEntity(access, request,
                        Optional.empty(), CancellationSignal.NONE);
            }
            List<PkiOperationValue.ObjectValue> exports = new ArrayList<>();
            for (GeneratedCsrHttpCodec.Key selection : command.keys()) {
                exports.add(keyExport(selection, keys.get(selection.role()), command.passphrase()));
            }
            byte[] encoded = StrictJson.encode(object(Map.of("requestId", text(command.requestId()),
                    "submissionId", text(reservation.id()), AUTHORITY_ID, text(command.authorityId().value()),
                    PROFILE_ID, text(command.profileId()), "policyCommitment", text(command.policyCommitment()),
                    "keyExports", list(exports))));
            HttpResponses.Response response = new HttpResponses.Response(201, encoded, true, Optional.empty(), Optional.empty());
            try {
                submissions.submit(reservation, csr, proof);
                accepted = true;
                return response;
            } finally {
                if (!accepted) { response.clearSensitiveBody(); }
                Arrays.fill(encoded, (byte) 0);
            }
        } finally {
            keys.values().forEach(ApplicantKeyGeneration.KeyHandle::close);
            if (!accepted) { submissions.abort(reservation); }
        }
    }

    private PkiOperationValue.ObjectValue keyExport(GeneratedCsrHttpCodec.Key selection,
            ApplicantKeyGeneration.KeyHandle key, char... passphrase) throws GeneralSecurityException {
        byte[] fingerprint = MessageDigest.getInstance("SHA-256").digest(key.publicKey().getEncoded());
        String pem = key.export(passphrase, random);
        Map<String, PkiOperationValue> parameters = new java.util.TreeMap<>();
        selection.parameters().forEach((name, value) -> parameters.put(name, parameter(value)));
        return object(Map.of("role", text(selection.role()), "encryptedText", text(pem),
                "algorithm", text(selection.algorithm()), "signature", text(selection.signature()),
                "parameters", object(parameters), "publicKeySha256", text(HexFormat.of().formatHex(fingerprint))));
    }

    private static PkiOperationValue parameter(Object value) {
        return switch (value) {
            case String choice -> text(choice);
            case Number number -> GeneratedCsrOptions.integer(number.longValue());
            case Boolean flag -> new PkiOperationValue.BooleanValue(flag);
            default -> throw new IllegalArgumentException("Invalid generated CSR key parameter");
        };
    }

    private HttpResponses.Response status(String trace, String principal, String requestId,
            GeneratedCsrSubmissions.Submission submission) {
        Map<String, PkiOperationValue> result = new LinkedHashMap<>();
        result.put("requestId", text(requestId));
        result.put("submissionId", text(submission.id()));
        result.put(AUTHORITY_ID, text(submission.binding().target().authorityId().value()));
        result.put(PROFILE_ID, text(submission.binding().profile().profileId()));
        result.put("issuerId", text(submission.binding().issuerId().value()));
        result.put("pathId", text(submission.binding().pathId().value()));
        result.put("state", text(realm.generatedCsrSubmissions().isBlockedOwned(principal, submission.id())
                ? "BLOCKED" : "ACCEPTED"));
        result.put("lossReported", new PkiOperationValue.BooleanValue(
                realm.generatedCsrSubmissions().lossReportedOwned(principal, submission.id())));
        realm.generatedCsrSubmissions().findSigningStateOwned(principal, submission.id())
                .ifPresent(state -> result.put("signingState", text(state.name())));
        realm.administrativeRequests().generatedCsrReviewState(principal, submission.id())
                .ifPresent(state -> result.put("issuanceRequestState", text(state.name())));
        Optional<PkiId> issued = realm.generatedCsrSubmissions().findIssuedOwned(principal, submission.id());
        issued.ifPresent(credential -> {
            result.put("state", text("ISSUED"));
            result.put("credentialId", text(credential.value()));
        });
        return HttpResponses.success(trace, OPERATION, object(result));
    }

    private static Map<String, String> query(String raw) {
        if (raw.length() > MAXIMUM_QUERY_LENGTH) { throw new IllegalArgumentException("Invalid generated CSR selection"); }
        Map<String, String> result = new LinkedHashMap<>();
        for (String part : raw.split("&", -1)) {
            String[] pair = part.split("=", 2);
            if (pair.length != 2 || !List.of(AUTHORITY_ID, PROFILE_ID, "afterAuthorityId", "afterProfileId", "after").contains(pair[0])) {
                throw new IllegalArgumentException("Invalid generated CSR selection");
            }
            String value = URLDecoder.decode(pair[1], StandardCharsets.UTF_8);
            if (value.isBlank() || value.length() > 128 || result.putIfAbsent(pair[0], value) != null) {
                throw new IllegalArgumentException("Invalid generated CSR selection");
            }
        }
        return result;
    }

    private static HttpResponses.Response failure(int status, String trace, String code) {
        return HttpResponses.failure(status, trace, OPERATION, "VALIDATION_FAILURE", code, code, false, false);
    }
}
