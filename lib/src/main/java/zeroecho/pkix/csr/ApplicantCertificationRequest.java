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

import java.io.IOException;
import java.security.MessageDigest;
import java.security.PublicKey;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import zeroecho.pkix.CertificateExtension;
import zeroecho.pkix.CertificationRequestException;
import zeroecho.pkix.GeneralName;
import zeroecho.pkix.Pkix;
import zeroecho.pkix.PkixEncoding;
import zeroecho.pkix.sign.ContentSigner;

/**
 * Constructs the primary PKCS#10 request for an applicant key set.
 * Alternative subject keys are carried as X.509 extension requests. The issuer-facing
 * protocol must verify the separate proof for each role before admitting the submission.
 */
public final class ApplicantCertificationRequest {
    private static final String ALT_SUBJECT_KEY_OID = "2.5.29.72"; // NOPMD AvoidUsingHardCodedIP - X.509 extension object identifier.

    private ApplicantCertificationRequest() {
    }

    /**
     * Builds and verifies a CSR for the supplied primary signer and optional alternative key.
     * The signer is invoked to create the PKCS#10 signature. Callers that subsequently export
     * stateful keys must capture their state after this and all protocol proof signatures.
     *
     * @param subject requested subject distinguished name
     * @param names requested subject alternative names, in request order
     * @param primary primary subject public key
     * @param alternative optional, distinct alternative subject public key
     * @param primarySigner signer for the primary subject key
     * @return verified primary PKCS#10 CSR, including the requested alternative SPKI when present
     * @throws CertificationRequestException if the generated CSR could not be verified
     * @throws IllegalArgumentException if the supplied key encodings are unsuitable
     * @throws NullPointerException if a required argument is null
     */
    public static CertificationRequest create(X500Principal subject, List<GeneralName> names,
            PublicKey primary, Optional<PublicKey> alternative, ContentSigner primarySigner)
            throws CertificationRequestException {
        Objects.requireNonNull(primarySigner, "primarySigner");
        Objects.requireNonNull(primary, "primary");
        List<GeneralName> subjectNames = List.copyOf(names);
        CertificationRequestBuilder builder = Pkix.certificationRequestBuilder()
                .subject(Objects.requireNonNull(subject, "subject"))
                .publicKey(primary);
        if (!subjectNames.isEmpty()) {
            builder.subjectAlternativeNames(subjectNames, subject.getName().isEmpty());
        }
        Objects.requireNonNull(alternative, "alternative").ifPresent(key -> {
            byte[] alternateSpki = key.getEncoded();
            if (alternateSpki == null || alternateSpki.length == 0
                    || !"X.509".equalsIgnoreCase(key.getFormat())
                    || MessageDigest.isEqual(primary.getEncoded(), alternateSpki)) {
                throw new IllegalArgumentException("Invalid or duplicate alternative subject public key");
            }
            try {
                PkixEncoding.requireCanonicalSubjectPublicKeyInfo(alternateSpki);
            } catch (IOException failure) {
                throw new IllegalArgumentException("Invalid alternative subject public key encoding", failure);
            }
            builder.requestExtension(new CertificateExtension(ALT_SUBJECT_KEY_OID, false, alternateSpki));
        });
        return Pkix.parseCsr(builder.build(primarySigner).encoded());
    }
}
