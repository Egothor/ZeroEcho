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

import java.util.Optional;
import java.util.Set;
import zeroecho.pki.api.profile.SubjectAlternativeNamePolicy;
import zeroecho.pki.api.profile.X509AlgorithmBindingPolicy;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.Objects;
import zeroecho.pki.api.algorithm.X509AlgorithmBinding;
import zeroecho.pki.api.algorithm.X509AlgorithmBindingRegistry;
import zeroecho.pki.api.hybrid.HybridCertificateMode;
import zeroecho.pki.api.profile.CertificateProfileDefinition;
import zeroecho.pki.application.PkiOperationValue;
import zeroecho.pki.server.enrollment.GeneratedCsrPolicy;
import zeroecho.pkix.GeneralName;
import zeroecho.pkix.csr.ApplicantKeyGeneration;

/** Projects the exact provider choices for a frozen receiving CA and certificate policy. */
final class GeneratedCsrOptions {
    private static final String PRIMARY = "primary";
    private static final String ALTERNATIVE = "alternative";
    private static final String SPHINCS_PLUS = "SPHINCS+";

    private GeneratedCsrOptions() { }

    /* default */ record Role(String name, List<ApplicantKeyGeneration.Capability> algorithms) { }

    /* default */ static String commitment(GeneratedCsrPolicy.Binding binding) {
        PkiOperationValue.ObjectValue identity = object(new java.util.TreeMap<>(Map.of(
                "authorityId", text(binding.target().authorityId().value()),
                "profileId", text(binding.profile().profileId()),
                "profileVersion", integer(binding.profile().profileVersion()),
                "profileSha256", text(HexFormat.of().formatHex(binding.profile().canonicalSha256())),
                "issuerId", text(binding.issuerId().value()), "pathId", text(binding.pathId().value()),
                "pathCommitment", text(binding.pathCommitment()),
                "bindings", text(binding.algorithmBindingsCommitment()),
                "enrollment", text(binding.enrollmentRecordCommitment().orElse("")))));
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256").digest(StrictJson.encode(identity)));
        } catch (NoSuchAlgorithmException failure) {
            throw new IllegalStateException("SHA-256 unavailable", failure);
        }
    }

    /* default */ static List<Role> roles(CertificateProfileDefinition definition, X509AlgorithmBindingRegistry registry) {
        Set<String> permitted = definition.leafPolicy().allowedSubjectKeyAlgorithmIds();
        List<ApplicantKeyGeneration.Capability> primary = ApplicantKeyGeneration.capabilities().stream()
                .filter(capability -> permitted.contains(capability.family()))
                .filter(capability -> hasPublicKeyBinding(capability, definition, registry))
                .map(capability -> new ApplicantKeyGeneration.Capability(capability.id(), capability.family(),
                        capability.parameters(), capability.signatures().stream()
                                .filter(signature -> hasSignatureBinding(signature, definition, registry)).toList()))
                .filter(capability -> !capability.signatures().isEmpty()).toList();
        List<Role> roles = new ArrayList<>();
        roles.add(new Role(PRIMARY, primary));
        if (definition.hybridMode() instanceof HybridCertificateMode.AltSignature hybrid
                && hybrid.subjectKeySource() == HybridCertificateMode.AlternativeSubjectKeySource.REQUEST) {
            // The installed SDK proof verifier defines this applicant proof suite independently
            // from the issuer's outgoing primary and alternative signatures.
            roles.set(0, new Role(PRIMARY, primary.stream().filter(value -> "ECDSA".equals(value.id()))
                    .map(value -> new ApplicantKeyGeneration.Capability(value.id(), value.family(),
                            List.of(new ApplicantKeyGeneration.Parameter("curve", "choice",
                                    List.of("secp384r1"), null, null, null)),
                            value.signatures().stream().filter(signature -> "SHA384WITHECDSA".equals(signature.id())).toList()))
                    .toList()));
            roles.add(new Role(ALTERNATIVE, ApplicantKeyGeneration.capabilities().stream()
                    .filter(value -> "ML-DSA-87".equals(value.id())).toList()));
        }
        return List.copyOf(roles);
    }

    /* default */ static PkiOperationValue.ObjectValue selection(GeneratedCsrPolicy.Resolved policy, X509AlgorithmBindingRegistry registry) {
        CertificateProfileDefinition definition = policy.certificateProfile().definition();
        SubjectAlternativeNamePolicy sanPolicy = definition.leafPolicy().subjectAlternativeNamePolicy();
        return object(Map.of(
                "policyCommitment", text(commitment(policy.binding())),
                "roles", list(roles(definition, registry).stream().map(GeneratedCsrOptions::role).toList()),
                "minimumSans", integer(sanPolicy.minimumTotal()),
                "maximumSans", integer(sanPolicy.maximumTotal()),
                "sanTypes", list(sanPolicy.rules().stream()
                        .filter(rule -> rule.maximum() > 0)
                        .map(rule -> object(Map.of("type", text(rule.type().name())))).toList())));
    }

    /* default */ static void validateChoices(CertificateProfileDefinition definition, List<GeneratedCsrHttpCodec.Key> requested,
            List<GeneralName> names, X509AlgorithmBindingRegistry registry) {
        List<Role> roles = roles(definition, registry);
        if (roles.size() != requested.size()) { throw new IllegalArgumentException("Invalid applicant key roles"); }
        for (Role role : roles) {
            GeneratedCsrHttpCodec.Key key = requested.stream().filter(candidate -> role.name().equals(candidate.role()))
                    .findFirst().orElseThrow(() -> new IllegalArgumentException("Missing applicant key role")); // NOPMD AvoidInstantiatingObjectsInLoops - Failure allocation happens only for an invalid role.
            boolean allowed = role.algorithms().stream().filter(algorithm -> algorithm.id().equals(key.algorithm()))
                    .anyMatch(algorithm -> algorithm.signatures().stream().anyMatch(signature -> signature.id().equals(key.signature()))
                            && algorithm.parameters().stream().allMatch(parameter -> parameter.choices().isEmpty()
                                    || parameter.choices().contains(key.parameters().get(parameter.name()))));
            if (!allowed) { throw new IllegalArgumentException("Applicant key choice is unavailable"); }
            ApplicantKeyGeneration.validate(key.algorithm(), key.parameters(), key.signature());
        }
        SubjectAlternativeNamePolicy sanPolicy = definition.leafPolicy().subjectAlternativeNamePolicy();
        if (names.size() < sanPolicy.minimumTotal() || names.size() > sanPolicy.maximumTotal()) {
            throw new IllegalArgumentException("Invalid number of subject alternative names");
        }
        for (GeneralName name : names) {
            if (sanPolicy.rules().stream().noneMatch(rule -> rule.maximum() > 0 && rule.type().name().equals(sanType(name)))) {
                throw new IllegalArgumentException("Subject alternative name type is unavailable");
            }
        }
    }

    private static boolean hasPublicKeyBinding(ApplicantKeyGeneration.Capability capability,
            CertificateProfileDefinition definition, X509AlgorithmBindingRegistry registry) {
        String oid = switch (capability.family()) {
            case "RSA" -> "1.2.840.113549.1.1.1";
            case "ECDSA" -> "1.2.840.10045.2.1";
            case SPHINCS_PLUS -> "1.3.6.1.4.1.31424.1.1.1";
            default -> capability.signatures().getFirst().algorithm().oid();
        };
        Optional<X509AlgorithmBindingPolicy.BindingReference> explicit = definition.algorithmBindingPolicy().subjectPublicKey();
        if (explicit.isPresent()) {
            X509AlgorithmBindingPolicy.BindingReference reference = explicit.orElseThrow();
            X509AlgorithmBinding binding = registry.require(reference.bindingId(), reference.semanticCommitment());
            if (SPHINCS_PLUS.equals(capability.family())) {
                return binding.role() == X509AlgorithmBinding.Role.SUBJECT_PUBLIC_KEY && binding.oid().equals(oid)
                        && binding.origin() == X509AlgorithmBinding.Origin.ZEROECHO_PRIVATE
                        && binding.publicKeyEncoding() == X509AlgorithmBinding.PublicKeyEncoding.NESTED_SPKI_DER;
            }
            return binding.role() == X509AlgorithmBinding.Role.SUBJECT_PUBLIC_KEY && binding.oid().equals(oid)
                    && binding.publicKeyEncoding() != X509AlgorithmBinding.PublicKeyEncoding.NESTED_SPKI_DER;
        }
        return registry.bindings().stream().anyMatch(binding -> binding.role() == X509AlgorithmBinding.Role.SUBJECT_PUBLIC_KEY
                && binding.origin() == X509AlgorithmBinding.Origin.STANDARD && binding.oid().equals(oid));
    }

    private static boolean hasSignatureBinding(ApplicantKeyGeneration.SignatureOption signature,
            CertificateProfileDefinition definition, X509AlgorithmBindingRegistry registry) {
        Optional<X509AlgorithmBindingPolicy.BindingReference> explicit = definition.algorithmBindingPolicy().csrSignature();
        if (explicit.isPresent()) {
            X509AlgorithmBindingPolicy.BindingReference reference = explicit.orElseThrow();
            X509AlgorithmBinding binding = registry.require(reference.bindingId(), reference.semanticCommitment());
            return matchesSignature(binding, signature);
        }
        return registry.bindings().stream().filter(binding -> binding.origin() == X509AlgorithmBinding.Origin.STANDARD)
                .anyMatch(binding -> matchesSignature(binding, signature));
    }

    private static boolean matchesSignature(X509AlgorithmBinding binding, ApplicantKeyGeneration.SignatureOption signature) {
        return binding.role() == X509AlgorithmBinding.Role.CSR_SIGNATURE
                && binding.oid().equals(signature.algorithm().oid())
                && ("RSA-PSS".equals(signature.id())
                    ? binding.parameterRule() == X509AlgorithmBinding.ParameterRule.STRUCTURED_DER
                    : switch (signature.algorithm().parameterForm()) {
                    case ABSENT -> binding.parameterRule() == X509AlgorithmBinding.ParameterRule.ABSENT;
                    case DER_NULL -> binding.parameterRule() == X509AlgorithmBinding.ParameterRule.DER_NULL;
                    case EXACT_DER -> binding.parameterRule() == X509AlgorithmBinding.ParameterRule.STRUCTURED_DER;
                    });
    }

    private static String sanType(GeneralName name) {
        if (name instanceof GeneralName.DnsName) { return "DNS_NAME"; }
        if (name instanceof GeneralName.IpAddress) { return "IP_ADDRESS"; }
        if (name instanceof GeneralName.Rfc822Name) { return "RFC822_NAME"; }
        if (name instanceof GeneralName.UniformResourceIdentifier) { return "URI"; }
        throw new IllegalArgumentException("Invalid subject alternative name type");
    }

    private static PkiOperationValue.ObjectValue role(Role role) {
        return object(Map.of("role", text(role.name()), "algorithms",
                list(role.algorithms().stream().map(GeneratedCsrOptions::algorithm).toList())));
    }

    private static PkiOperationValue.ObjectValue algorithm(ApplicantKeyGeneration.Capability capability) {
        return object(Map.of("algorithm", text(capability.id()), "displayName", text(capability.id()),
                "parameters", list(capability.parameters().stream().map(GeneratedCsrOptions::parameter).toList()),
                "signatures", list(capability.signatures().stream().map(signature ->
                        object(Map.of("id", text(signature.id()), "displayName", text(signature.id())))).toList())));
    }

    private static PkiOperationValue.ObjectValue parameter(ApplicantKeyGeneration.Parameter parameter) {
        Map<String, PkiOperationValue> fields = new java.util.LinkedHashMap<>();
        fields.put("name", text(parameter.name()));
        fields.put("type", text("choice".equals(parameter.kind()) ? "select" : parameter.kind()));
        fields.put("required", new PkiOperationValue.BooleanValue(true));
        if (!parameter.choices().isEmpty()) {
            fields.put("choices", list(parameter.choices().stream().map(GeneratedCsrOptions::text).toList()));
        }
        if (parameter.minimum() != null) { fields.put("minimum", integer(parameter.minimum())); }
        if (parameter.maximum() != null) { fields.put("maximum", integer(parameter.maximum())); }
        if (parameter.step() != null) { fields.put("step", integer(parameter.step())); }
        return object(fields);
    }

    /* default */ static PkiOperationValue.Text text(String value) { return new PkiOperationValue.Text(value); }
    /* default */ static PkiOperationValue.IntegerValue integer(long value) { return new PkiOperationValue.IntegerValue(value); }
    /* default */ static PkiOperationValue.ObjectValue object(Map<String, PkiOperationValue> value) {
        return new PkiOperationValue.ObjectValue(value);
    }
    /* default */ static PkiOperationValue.ListValue list(List<? extends PkiOperationValue> value) {
        return new PkiOperationValue.ListValue(new ArrayList<>(Objects.requireNonNull(value, "value")));
    }
}
