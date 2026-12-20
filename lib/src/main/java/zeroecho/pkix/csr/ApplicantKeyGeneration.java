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

import org.bouncycastle.asn1.ASN1Encodable;
import java.io.IOException;
import java.io.OutputStream;
import java.math.BigInteger;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.PublicKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.SignatureException;
import java.security.spec.AlgorithmParameterSpec;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.MGF1ParameterSpec;
import java.security.spec.NamedParameterSpec;
import java.security.spec.PSSParameterSpec;
import java.security.spec.RSAKeyGenParameterSpec;
import java.util.ArrayList;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Objects;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1Integer;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.DERSequence;
import org.bouncycastle.asn1.DERTaggedObject;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.jcajce.interfaces.LMSPrivateKey;
import org.bouncycastle.jcajce.interfaces.XMSSPrivateKey;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jcajce.spec.XMSSParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.operator.DefaultSignatureAlgorithmIdentifierFinder;
import zeroecho.core.alg.EgothorAlgorithmOids;
import zeroecho.pkix.AlgorithmIdentifier;
import zeroecho.pkix.Pkcs8Export;
import zeroecho.pkix.Pkix;
import zeroecho.pkix.sign.ContentSigner;

/**
 * Native generation and transient signing for applicant-owned CSR keys.
 * The catalog describes implemented provider capabilities. The caller must
 * intersect them with the effective certificate profile and issuance policy.
 */
public final class ApplicantKeyGeneration {
    private static final Provider PROVIDER = new BouncyCastleProvider();
    private static final String RSA = "RSA";
    private static final String CHOICE = "choice";
    private static final String PARAMETERIZED_PSS = "RSA-PSS";
    private static final String PRIVATE_SPHINCS_PLUS = "SPHINCS+";
    private static final String PRIVATE_SPHINCS_SET = "SHAKE-256s";
    private static final List<Entry> ENTRIES = entries();

    private ApplicantKeyGeneration() {
    }

    /**
     * Describes one required generation parameter.
     *
     * @param name exact request field name
     * @param kind wire field kind, either `integer` or `choice`
     * @param choices immutable choices for choice fields, empty for integer fields
     * @param minimum inclusive integer minimum, or null for a choice
     * @param maximum inclusive integer maximum, or null for a choice
     * @param step integer stride from the minimum, or null for a choice
     */
    public record Parameter(String name, String kind, List<String> choices, Integer minimum,
            Integer maximum, Integer step) {

        /**
         * Takes an immutable snapshot of the parameter choices.
         *
         * @param name exact request field name
         * @param kind wire field kind
         * @param choices permitted choice values
         * @param minimum inclusive integer minimum, or null
         * @param maximum inclusive integer maximum, or null
         * @param step integer stride from the minimum, or null
         * @throws NullPointerException if choices or an element is null
         */
        public Parameter {
            choices = List.copyOf(choices);
        }

        private boolean accepts(Object value) {
            if (CHOICE.equals(kind)) {
                return value instanceof String choice && choices.contains(choice);
            }
            if (!(value instanceof Integer || value instanceof Long)) {
                return false;
            }
            long number = ((Number) value).longValue();
            return number >= minimum && number <= maximum && (number - minimum) % step == 0;
        }
    }

    /**
     * Describes an exact signature selection.
     *
     * @param id stable wire identifier
     * @param algorithm exact identifier for fixed choices, or its OID without
     *        parameters for the RSA-PSS capability resolved with {@link #resolveSignature}
     */
    public record SignatureOption(String id, AlgorithmIdentifier algorithm) {
    }

    /**
     * Describes one generation capability.
     *
     * @param id stable wire identifier for submission
     * @param family profile subject-key family
     * @param parameters immutable required parameter descriptors
     * @param signatures immutable exact signature selections
     */
    public record Capability(String id, String family, List<Parameter> parameters, List<SignatureOption> signatures) {
        /**
         * Takes immutable snapshots of the capability lists.
         *
         * @param id stable wire identifier
         * @param family profile subject-key family
         * @param parameters required parameter descriptors
         * @param signatures exact signature selections
         * @throws NullPointerException if a list or element is null
         */
        public Capability {
            parameters = List.copyOf(parameters);
            signatures = List.copyOf(signatures);
        }
    }

    /**
     * Lists the qualified native generation recipes independently of deployment policy.
     *
     * @return the generation capability descriptors in stable order
     */
    public static List<Capability> capabilities() {
        return ENTRIES.stream().map(Entry::capability).toList();
    }

    /**
     * Generates exactly the requested key and binds its transient signer to the selected signature.
     *
     * @param capabilityId exact catalog generation choice
     * @param parameters complete map of that choice's validated parameter values
     * @param signatureId exact allowed signature choice for the selected capability
     * @param random randomness used for generation and signing
     * @return request-scoped handle that owns the generated private key
     * @throws IllegalArgumentException if the choice, signature or parameters are invalid
     * @throws GeneralSecurityException if the provider cannot generate the exact request
     * @throws NullPointerException if a required argument or parameter map entry is null
     */
    public static KeyHandle generate(String capabilityId, Map<String, ?> parameters, String signatureId,
            SecureRandom random) throws GeneralSecurityException {
        Entry entry = requireEntry(capabilityId);
        return generate(entry, parameters, select(entry, parameters, signatureId), random);
    }

    /**
     * Generates a key for an exact policy-resolved signature identifier.
     * This overload also accepts explicit RSA-PSS digest, MGF1 digest and salt
     * combinations from the caller's validated X.509 policy.
     *
     * @param capabilityId exact catalog generation choice
     * @param parameters complete map of that choice's validated parameter values
     * @param algorithm exact selected signature identifier with its DER parameters
     * @param random randomness used for generation and signing
     * @return request-scoped handle that owns the generated private key
     * @throws IllegalArgumentException if the choice, signature or parameters are invalid
     * @throws GeneralSecurityException if the provider cannot generate the exact request
     * @throws NullPointerException if a required argument or parameter map entry is null
     */
    public static KeyHandle generate(String capabilityId, Map<String, ?> parameters, AlgorithmIdentifier algorithm,
            SecureRandom random) throws GeneralSecurityException {
        Entry entry = requireEntry(capabilityId);
        return generate(entry, parameters, select(entry, parameters, algorithm), random);
    }

    /**
     * Validates catalog request fields before reserving the submission or generating a key.
     *
     * @param capabilityId exact catalog generation choice
     * @param parameters complete map of that choice's parameter values
     * @param signatureId exact allowed signature choice for the selected capability
     * @throws IllegalArgumentException if the choice, signature or parameters are invalid
     * @throws NullPointerException if a required argument or parameter map entry is null
     */
    public static void validate(String capabilityId, Map<String, ?> parameters, String signatureId) {
        resolveSignature(capabilityId, parameters, signatureId);
    }

    /**
     * Resolves the exact wire-selected signature while validating the complete request.
     * The caller may apply profile binding rules to the result before key generation.
     *
     * @param capabilityId exact catalog generation choice
     * @param parameters complete map of that choice's parameter values
     * @param signatureId exact allowed signature choice for the selected capability
     * @return the exact signature identifier with any parameter DER
     * @throws IllegalArgumentException if the choice, signature or parameters are invalid
     * @throws NullPointerException if a required argument or parameter map entry is null
     */
    public static AlgorithmIdentifier resolveSignature(String capabilityId, Map<String, ?> parameters,
            String signatureId) {
        Entry entry = requireEntry(capabilityId);
        Signing signing = select(entry, parameters, signatureId);
        validate(entry, parameters, signing);
        return signing.option().algorithm();
    }

    /**
     * Validates a policy-resolved signature and generation request without creating key material.
     *
     * @param capabilityId exact catalog generation choice
     * @param parameters complete map of that choice's parameter values
     * @param algorithm exact selected signature identifier with its DER parameters
     * @throws IllegalArgumentException if the choice, signature or parameters are invalid
     * @throws GeneralSecurityException if the runtime cannot resolve RSA-PSS parameters
     * @throws NullPointerException if a required argument or parameter map entry is null
     */
    public static void validate(String capabilityId, Map<String, ?> parameters, AlgorithmIdentifier algorithm)
            throws GeneralSecurityException {
        Entry entry = requireEntry(capabilityId);
        validate(entry, parameters, select(entry, parameters, algorithm));
    }

    private static Entry requireEntry(String capabilityId) {
        Objects.requireNonNull(capabilityId, "capabilityId");
        return ENTRIES.stream().filter(value -> value.capability().id().equals(capabilityId)).findFirst()
                .orElseThrow(() -> new IllegalArgumentException("Unknown key generation capability"));
    }

    private static KeyHandle generate(Entry entry, Map<String, ?> parameters, Signing signing, SecureRandom random)
            throws GeneralSecurityException {
        Objects.requireNonNull(random, "random");
        AlgorithmParameterSpec keyParameters = validate(entry, parameters, signing);
        KeyPairGenerator generator = KeyPairGenerator.getInstance(entry.generator(), PROVIDER);
        generator.initialize(keyParameters, random);
        KeyPair pair = generator.generateKeyPair();
        if (PRIVATE_SPHINCS_PLUS.equals(entry.capability().id())) {
            pair = new KeyPair(new SphincsPlusPublicKey(pair.getPublic()), pair.getPrivate());
        }
        return new KeyHandle(pair, signing, random);
    }

    private static Signing select(Entry entry, Map<String, ?> parameters, String signatureId) {
        Objects.requireNonNull(signatureId, "signatureId");
        Signing option = entry.signing().stream().filter(value -> value.option().id().equals(signatureId))
                .findFirst().orElseThrow(() -> new IllegalArgumentException("Invalid signature for key generation capability"));
        if (PARAMETERIZED_PSS.equals(entry.capability().id())) {
            try {
                return pss(parameterizedPss(entry, parameters));
            } catch (GeneralSecurityException failure) {
                throw new IllegalArgumentException("Unsupported RSA-PSS parameters", failure);
            }
        }
        return option;
    }

    private static Signing select(Entry entry, Map<String, ?> parameters, AlgorithmIdentifier algorithm)
            throws GeneralSecurityException {
        Objects.requireNonNull(algorithm, "algorithm");
        if (PARAMETERIZED_PSS.equals(entry.capability().id())) {
            if (!parameterizedPss(entry, parameters).equals(algorithm)) {
                throw new IllegalArgumentException("RSA-PSS signature parameters do not match the selection");
            }
            return pss(algorithm);
        }
        if (RSA.equals(entry.capability().id()) && PKCSObjectIdentifiers.id_RSASSA_PSS.getId().equals(algorithm.oid())) {
            return pss(algorithm);
        }
        return entry.signing().stream().filter(value -> value.option().algorithm().equals(algorithm))
                .findFirst().orElseThrow(() -> new IllegalArgumentException("Invalid signature for key generation capability"));
    }

    private static AlgorithmParameterSpec validate(Entry entry, Map<String, ?> parameters, Signing signing) {
        Map<String, ?> values = checkedParameters(entry, parameters);
        if (signing.pssParameters() != null) {
            int modulusBits = ((Number) values.get("bits")).intValue();
            int maxSalt = (modulusBits - 1 + 7) / 8 - digestBytes(signing.pssParameters().getDigestAlgorithm()) - 2;
            if (signing.pssParameters().getSaltLength() > maxSalt) {
                throw new IllegalArgumentException("RSA-PSS salt does not fit the selected modulus");
            }
        }
        return entry.parameters().create(values);
    }

    private static Map<String, ?> checkedParameters(Entry entry, Map<String, ?> parameters) {
        Map<String, ?> values = Map.copyOf(parameters);
        List<Parameter> expected = entry.capability().parameters();
        if (values.size() != expected.size()
                || expected.stream().anyMatch(parameter -> !parameter.accepts(values.get(parameter.name())))) {
            throw new IllegalArgumentException("Key generation parameters do not match the selected capability");
        }
        return values;
    }

    /**
     * Owns one transient private key. Signatures are serialized and the private key
     * is released on export or close. Stateful signatures consume a provider shard
     * before signing, so export contains the parent state after all completed uses.
     */
    public static final class KeyHandle implements AutoCloseable {
        private final PublicKey publicKey;
        private final Signing signing;
        private final SecureRandom signingRandom;
        private PrivateKey privateKey;
        private SigningLease active;
        private boolean signed;

        private KeyHandle(KeyPair pair, Signing signing, SecureRandom signingRandom) {
            this.publicKey = pair.getPublic();
            this.privateKey = pair.getPrivate();
            this.signing = signing;
            this.signingRandom = signingRandom;
        }

        /**
         * Returns the public half of this generated key.
         *
         * @return generated public key, available after export or close
         */
        public PublicKey publicKey() {
            return publicKey;
        }

        /**
         * Reserves a single-use signing lease for one CSR or protocol proof.
         * Close the handle to discard an abandoned lease.
         *
         * @return signer for the exact selected signature identifier
         * @throws IllegalStateException if another lease is active or the handle is closed
         * @throws GeneralSecurityException if signature initialization or state advancement fails
         */
        public synchronized ContentSigner signer() throws GeneralSecurityException { // NOPMD AvoidSynchronizedAtMethodLevel - One monitor protects the private key and signing lease.
            requireIdle();
            Signature engine = signing.pssParameters() == null
                    ? Signature.getInstance(signing.jcaName(), PROVIDER)
                    : Signature.getInstance(signing.jcaName());
            try {
                if (signing.pssParameters() != null) {
                    engine.setParameter(signing.pssParameters());
                }
                engine.initSign(reserve(privateKey), signingRandom);
            } catch (GeneralSecurityException | RuntimeException failure) { // NOPMD AvoidCatchingGenericException - Discard the private key on unchecked provider failure.
                close();
                throw failure;
            }
            active = new SigningLease(engine);
            return active;
        }

        /**
         * Exports the current private-key state and permanently closes the handle,
         * including when encryption fails. No signature can follow the export.
         *
         * @param passphrase nonempty export passphrase owned by the caller
         * @param random source for encryption salt and initialization vector
         * @return encrypted PKCS#8 PEM for copying or immediate delivery
         * @throws IllegalStateException if signing is unfinished, no signature has been made, or the handle is closed
         * @throws IllegalArgumentException if the passphrase is empty
         * @throws GeneralSecurityException if encryption fails or the provider's key cannot be exported
         * @throws NullPointerException if an argument is null
         */
        public synchronized String export(char[] passphrase, SecureRandom random) throws GeneralSecurityException { // NOPMD AvoidSynchronizedAtMethodLevel - Export and signing share the same monitor.
            requireIdle();
            if (!signed) {
                throw new IllegalStateException("The generated key has no completed proof");
            }
            try {
                return Pkcs8Export.encrypt(privateKey, passphrase, random);
            } finally {
                close();
            }
        }

        /**
         * Releases the private key and invalidates any active signing lease.
         * Repeated calls are safe.
         */
        @Override
        public synchronized void close() { // NOPMD AvoidSynchronizedAtMethodLevel - Invalidation must be atomic with lease use.
            privateKey = null;
            if (active != null) {
                active.engine = null;
                active = null;
            }
        }

        private void requireIdle() {
            if (privateKey == null || active != null) {
                throw new IllegalStateException("The generated key is closed or already signing");
            }
        }

        /** A single-use signing lease sharing its owner’s key-state monitor. */
        private final class SigningLease implements ContentSigner {
            private Signature engine;

            private SigningLease(Signature engine) {
                this.engine = engine;
            }

            @Override
            public AlgorithmIdentifier algorithm() {
                return signing.option().algorithm();
            }

            @Override
            public OutputStream contentStream() {
                return new OutputStream() {
                    @Override
                    public void write(int value) throws IOException {
                        byte[] one = {(byte) value};
                        write(one, 0, 1);
                    }

                    @Override
                    public void write(byte[] bytes, int offset, int length) throws IOException {
                        Objects.checkFromIndexSize(offset, length, bytes.length);
                        synchronized (KeyHandle.this) { // NOPMD AvoidSynchronizedStatement - Shares the owner monitor with signing and export.
                            Signature current = requireActive();
                            try {
                                current.update(bytes, offset, length);
                            } catch (SignatureException | RuntimeException failure) { // NOPMD AvoidCatchingGenericException - Invalidate the handle on provider failure.
                                closeHandle();
                                throw new IOException("Applicant signature input failed", failure);
                            }
                        }
                    }
                };
            }

            @Override
            public byte[] signature() {
                synchronized (KeyHandle.this) { // NOPMD AvoidSynchronizedStatement - Shares the owner monitor with signing and export.
                    Signature current = requireActive();
                    try {
                        byte[] result = current.sign();
                        signed = true;
                        engine = null;
                        active = null;
                        return result;
                    } catch (SignatureException | RuntimeException failure) { // NOPMD AvoidCatchingGenericException - Invalidate the handle on provider failure.
                        closeHandle();
                        throw new IllegalStateException("Applicant signature failed", failure);
                    }
                }
            }

            private Signature requireActive() {
                if (active != this || engine == null) { // NOPMD CompareObjectsWithEquals - Only the identical active lease may sign.
                    throw new IllegalStateException("Applicant signature lease is no longer active");
                }
                return engine;
            }

            private void closeHandle() {
                KeyHandle.this.close();
            }
        }
    }

    private static PrivateKey reserve(PrivateKey key) throws GeneralSecurityException {
        if (key instanceof LMSPrivateKey lms) {
            long index = lms.getIndex();
            LMSPrivateKey shard = lms.extractKeyShard(1);
            requireReservation(index, lms.getIndex(), shard.getIndex(), shard.getUsagesRemaining());
            return shard;
        }
        if (key instanceof XMSSPrivateKey xmss) {
            long index = xmss.getIndex();
            XMSSPrivateKey shard = xmss.extractKeyShard(1);
            requireReservation(index, xmss.getIndex(), shard.getIndex(), shard.getUsagesRemaining());
            return shard;
        }
        return key;
    }

    private static void requireReservation(long before, long after, long shardIndex, long remaining)
            throws GeneralSecurityException {
        if (after != before + 1 || shardIndex != before || remaining != 1) {
            throw new GeneralSecurityException("Provider did not reserve exactly one stateful signature");
        }
    }

    private static List<Entry> entries() {
        List<Entry> entries = new ArrayList<>();
        entries.add(entry(RSA, RSA, RSA, List.of(integer("bits", 2048, 8192, 8),
                integer("publicExponent", 3, Integer.MAX_VALUE, 2)), ApplicantKeyGeneration::rsaParameters,
                "SHA256WITHRSA", "SHA384WITHRSA", "SHA512WITHRSA",
                "SHA256WITHRSAANDMGF1", "SHA384WITHRSAANDMGF1", "SHA512WITHRSAANDMGF1"));
        SignatureOption pssChoice = new SignatureOption(PARAMETERIZED_PSS,
                AlgorithmIdentifier.absent(PKCSObjectIdentifiers.id_RSASSA_PSS.getId()));
        entries.add(new Entry(new Capability(PARAMETERIZED_PSS, RSA, List.of(
                integer("bits", 2048, 8192, 8), integer("publicExponent", 3, Integer.MAX_VALUE, 2),
                choice("hash", "SHA-256", "SHA-384", "SHA-512"), choice("mgfHash", "SHA-256", "SHA-384", "SHA-512"),
                integer("saltLength", 0, 990, 1)), List.of(pssChoice)), RSA,
                ApplicantKeyGeneration::rsaParameters, List.of(new Signing(pssChoice, "RSASSA-PSS", null))));
        entries.add(entry("ECDSA", "ECDSA", "EC", List.of(choice("curve", "secp256r1", "secp384r1", "secp521r1")),
                values -> new ECGenParameterSpec((String) values.get("curve")),
                "SHA256WITHECDSA", "SHA384WITHECDSA", "SHA512WITHECDSA"));
        entries.add(named("Ed25519", "Ed25519", "Ed25519"));
        entries.add(named("Ed448", "Ed448", "Ed448"));
        for (String level : List.of("44", "65", "87")) {
            entries.add(named("ML-DSA-" + level, "ML-DSA", "ML-DSA"));
        }
        for (String digest : List.of("SHA2", "SHAKE")) {
            for (String level : List.of("128S", "128F", "192S", "192F", "256S", "256F")) {
                entries.add(named("SLH-DSA-" + digest + "-" + level, "SLH-DSA", "SLH-DSA"));
            }
        }
        // The private binding identifies only the repository's frozen default, not every SLH-DSA set.
        SignatureOption sphincs = new SignatureOption(PRIVATE_SPHINCS_PLUS,
                AlgorithmIdentifier.absent(EgothorAlgorithmOids.OID_SPHINCS_PLUS_CSR_SIGNATURE));
        entries.add(new Entry(new Capability(PRIVATE_SPHINCS_PLUS, PRIVATE_SPHINCS_PLUS,
                List.of(choice("parameterSet", PRIVATE_SPHINCS_SET)), List.of(sphincs)),
                "SLH-DSA", values -> new NamedParameterSpec("SLH-DSA-" + values.get("parameterSet")),
                List.of(new Signing(sphincs, "SLH-DSA", null))));
        entries.add(entry("LMS", "LMS", "LMS",
                List.of(choice("digest", "SHA256", "SHAKE256"), choice("nodeBytes", "24", "32"),
                        integer("height", 5, 25, 5), choice("winternitz", "1", "2", "4", "8")),
                ApplicantKeyGeneration::lmsParameters, "LMS"));
        entries.add(entry("XMSS", "XMSS", "XMSS", List.of(choice("parameterSet", "SHA2_10_256", "SHA2_16_256",
                "SHA2_20_256", "SHA2_10_512", "SHA2_16_512", "SHA2_20_512", "SHAKE_10_256", "SHAKE_16_256",
                "SHAKE_20_256", "SHAKE_10_512", "SHAKE_16_512", "SHAKE_20_512")),
                ApplicantKeyGeneration::xmssParameters, "XMSS"));
        return List.copyOf(entries);
    }

    private static Parameter integer(String name, int min, int max, int step) {
        return new Parameter(name, "integer", List.of(), min, max, step);
    }

    private static Parameter choice(String name, String... values) {
        return new Parameter(name, CHOICE, List.of(values), null, null, null);
    }

    private static Entry named(String id, String family, String generator) {
        return entry(id, family, generator, List.of(), values -> new NamedParameterSpec(id), id);
    }

    private static Entry entry(String id, String family, String generator, List<Parameter> parameters,
            Parameters parameterFactory, String... signatures) {
        List<Signing> signing = java.util.Arrays.stream(signatures).map(ApplicantKeyGeneration::signing).toList();
        return new Entry(new Capability(id, family, parameters, signing.stream().map(Signing::option).toList()),
                generator, parameterFactory, signing);
    }

    private static Signing signing(String name) {
        org.bouncycastle.asn1.x509.AlgorithmIdentifier identifier = new DefaultSignatureAlgorithmIdentifierFinder().find(name);
        String oid = identifier.getAlgorithm().getId();
        ASN1Encodable parameters = identifier.getParameters();
        try {
            AlgorithmIdentifier algorithm = parameters == null ? AlgorithmIdentifier.absent(oid)
                    : DERNull.INSTANCE.equals(parameters) ? AlgorithmIdentifier.derNull(oid)
                    : AlgorithmIdentifier.exact(oid, parameters.toASN1Primitive().getEncoded(ASN1Encoding.DER));
            return new Signing(new SignatureOption(name, algorithm), name, null);
        } catch (IOException failure) {
            throw new IllegalStateException("Could not encode the native signature identifier", failure);
        }
    }

    private static Signing pss(AlgorithmIdentifier algorithm) throws GeneralSecurityException {
        if (algorithm.parameterForm() != AlgorithmIdentifier.ParameterForm.EXACT_DER) {
            throw new IllegalArgumentException("RSA-PSS requires exact DER parameters");
        }
        AlgorithmParameters parser = AlgorithmParameters.getInstance("RSASSA-PSS");
        try {
            parser.init(algorithm.parameters());
        } catch (IOException failure) {
            throw new IllegalArgumentException("Invalid RSA-PSS parameters", failure);
        }
        PSSParameterSpec parameters = parser.getParameterSpec(PSSParameterSpec.class);
        if (!"MGF1".equalsIgnoreCase(parameters.getMGFAlgorithm())
                || !(parameters.getMGFParameters() instanceof MGF1ParameterSpec mask)
                || parameters.getTrailerField() != 1) {
            throw new IllegalArgumentException("RSA-PSS requires MGF1 and the standard trailer");
        }
        digestBytes(parameters.getDigestAlgorithm());
        digestBytes(mask.getDigestAlgorithm());
        Signature.getInstance("RSASSA-PSS").setParameter(parameters);
        return new Signing(new SignatureOption("RSASSA-PSS", algorithm), "RSASSA-PSS", parameters);
    }

    private static AlgorithmIdentifier parameterizedPss(Entry entry, Map<String, ?> parameters) {
        Map<String, ?> checked = checkedParameters(entry, parameters);
        org.bouncycastle.asn1.x509.AlgorithmIdentifier hash = digestIdentifier((String) checked.get("hash"));
        org.bouncycastle.asn1.x509.AlgorithmIdentifier maskHash = digestIdentifier((String) checked.get("mgfHash"));
        org.bouncycastle.asn1.x509.AlgorithmIdentifier mask = new org.bouncycastle.asn1.x509.AlgorithmIdentifier(PKCSObjectIdentifiers.id_mgf1, maskHash);
        ASN1Integer salt = new ASN1Integer(((Number) checked.get("saltLength")).longValue());
        DERSequence explicit = new DERSequence(new ASN1Encodable[] {
            new DERTaggedObject(true, 0, hash), new DERTaggedObject(true, 1, mask), new DERTaggedObject(true, 2, salt)
        });
        try {
            return AlgorithmIdentifier.exact(PKCSObjectIdentifiers.id_RSASSA_PSS.getId(),
                    explicit.getEncoded(ASN1Encoding.DER));
        } catch (IOException failure) {
            throw new IllegalStateException("Could not encode RSA-PSS parameters", failure);
        }
    }

    private static org.bouncycastle.asn1.x509.AlgorithmIdentifier digestIdentifier(String digest) {
        String oid = switch (digest) {
            case "SHA-256" -> "2.16.840.1.101.3.4.2.1";
            case "SHA-384" -> "2.16.840.1.101.3.4.2.2";
            case "SHA-512" -> "2.16.840.1.101.3.4.2.3";
            default -> throw new IllegalArgumentException("RSA-PSS digest is not supported");
        };
        return new org.bouncycastle.asn1.x509.AlgorithmIdentifier(new ASN1ObjectIdentifier(oid), DERNull.INSTANCE);
    }

    private static RSAKeyGenParameterSpec rsaParameters(Map<String, ?> parameters) {
        return new RSAKeyGenParameterSpec(((Number) parameters.get("bits")).intValue(),
                BigInteger.valueOf(((Number) parameters.get("publicExponent")).longValue()));
    }

    private static int digestBytes(String digest) {
        return switch (digest) {
            case "SHA-256" -> 32;
            case "SHA-384" -> 48;
            case "SHA-512" -> 64;
            default -> throw new IllegalArgumentException("RSA-PSS digest is not supported");
        };
    }

    private static AlgorithmParameterSpec lmsParameters(Map<String, ?> parameters) {
        String digest = ((String) parameters.get("digest")).toLowerCase(Locale.ROOT);
        String prefix = digest + "-n" + parameters.get("nodeBytes");
        return LMSKeyGenParameterSpec.fromNames("lms-" + prefix + "-h" + parameters.get("height"),
                prefix + "-w" + parameters.get("winternitz"));
    }

    private static AlgorithmParameterSpec xmssParameters(Map<String, ?> parameters) {
        String[] parts = ((String) parameters.get("parameterSet")).split("_");
        String digest = "SHA2".equals(parts[0]) ? "SHA" + parts[2] : "256".equals(parts[2]) ? "SHAKE128" : "SHAKE256";
        return new XMSSParameterSpec(Integer.parseInt(parts[1]), digest);
    }

    private record Entry(Capability capability, String generator, Parameters parameters, List<Signing> signing) {
    }

    private record SphincsPlusPublicKey(PublicKey nativeKey) implements PublicKey {
        private static final long serialVersionUID = 1L;

        @Override public String getAlgorithm() { return PRIVATE_SPHINCS_PLUS; }

        @Override public String getFormat() { return "X.509"; }

        @Override public byte[] getEncoded() {
            return Pkix.buildSubjectPublicKeyInfo(AlgorithmIdentifier.absent(EgothorAlgorithmOids.OID_SPHINCS_PLUS_SPKI),
                    nativeKey.getEncoded());
        }
    }

    private record Signing(SignatureOption option, String jcaName, PSSParameterSpec pssParameters) {
    }

    /** Converts validated generation parameters into a provider parameter spec. */
    @FunctionalInterface
    private interface Parameters {
        /**
         * Creates the provider parameter specification.
         *
         * @param values validated capability parameters
         * @return provider generation parameters
         */
        AlgorithmParameterSpec create(Map<String, ?> values);
    }
}
