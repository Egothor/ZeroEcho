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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PublicKey;
import java.util.List;
import java.util.Optional;
import javax.security.auth.x500.X500Principal;
import org.junit.jupiter.api.Test;
import zeroecho.pkix.AlgorithmIdentifier;
import zeroecho.pkix.CertificationRequestException;
import zeroecho.pkix.GeneralName;
import zeroecho.pkix.Pkix;

class ApplicantCertificationRequestTest {
    private static final AlgorithmIdentifier SIGNATURE = AlgorithmIdentifier.absent("1.3.101.112");
    private static final String ALTERNATIVE_SPKI = "2.5.29.72";
    private static final X500Principal SUBJECT = new X500Principal("CN=Applicant");

    /** Builds a verified request with just its primary key and requested identity. */
    @Test
    void createsPrimaryOnlyRequest() throws Exception {
        KeyPair primary = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT,
                List.of(new GeneralName.DnsName("service.example.test")),
                primary.getPublic(), Optional.empty(), Pkix.signer(primary.getPrivate(), SIGNATURE));
        assertTrue(request.verifySelfSignature());
        assertArrayEquals(primary.getPublic().getEncoded(), request.publicKey().getEncoded());
        assertFalse(request.requestedExtensions().stream().anyMatch(value -> ALTERNATIVE_SPKI.equals(value.oid())));
        assertTrue(request.requestedExtensions().stream().anyMatch(value -> "2.5.29.17".equals(value.oid())));
    }

    /** Preserves the exact alternative subject SPKI in a separately identified extension. */
    @Test
    void carriesAnIndependentAlternativePublicKey() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair primary = generator.generateKeyPair();
        KeyPair alternative = generator.generateKeyPair();
        CertificationRequest request = ApplicantCertificationRequest.create(SUBJECT, List.of(),
                primary.getPublic(), Optional.of(alternative.getPublic()), Pkix.signer(primary.getPrivate(), SIGNATURE));
        assertTrue(request.verifySelfSignature());
        assertArrayEquals(alternative.getPublic().getEncoded(), request.requestedExtensions().stream()
                .filter(value -> ALTERNATIVE_SPKI.equals(value.oid())).findFirst().orElseThrow().derValue());
    }

    /** Rejects a primary signer mismatch and duplicated key material across roles. */
    @Test
    void rejectsMismatchedSignerAndDuplicateKeyRoles() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("Ed25519");
        KeyPair primary = generator.generateKeyPair();
        KeyPair other = generator.generateKeyPair();
        assertThrows(CertificationRequestException.class, () -> ApplicantCertificationRequest.create(SUBJECT, List.of(),
                primary.getPublic(), Optional.empty(), Pkix.signer(other.getPrivate(), SIGNATURE)));
        assertThrows(IllegalArgumentException.class, () -> ApplicantCertificationRequest.create(SUBJECT, List.of(),
                primary.getPublic(), Optional.of(primary.getPublic()), Pkix.signer(primary.getPrivate(), SIGNATURE)));
    }

    /** Rejects malformed alternative SPKI before producing a primary signature. */
    @Test
    void rejectsMalformedAlternativeSpki() throws Exception {
        KeyPair primary = KeyPairGenerator.getInstance("Ed25519").generateKeyPair();
        PublicKey malformed = new PublicKey() {
            private static final long serialVersionUID = 1L;
            @Override public String getAlgorithm() { return "Ed25519"; }
            @Override public String getFormat() { return "X.509"; }
            @Override public byte[] getEncoded() { return new byte[] {0x30, 0x00}; }
        };
        assertThrows(IllegalArgumentException.class, () -> ApplicantCertificationRequest.create(SUBJECT, List.of(),
                primary.getPublic(), Optional.of(malformed), Pkix.signer(primary.getPrivate(), SIGNATURE)));
    }
}
