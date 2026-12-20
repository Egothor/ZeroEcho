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

package zeroecho.pkix;

import java.io.ByteArrayOutputStream;
import java.io.IOException;
import java.io.OutputStream;
import java.security.GeneralSecurityException;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.util.Arrays;
import java.util.Base64;
import java.util.Objects;
import org.bouncycastle.asn1.ASN1Encoding;
import org.bouncycastle.asn1.ASN1ObjectIdentifier;
import org.bouncycastle.asn1.ASN1Primitive;
import org.bouncycastle.asn1.DERNull;
import org.bouncycastle.asn1.pkcs.EncryptedPrivateKeyInfo;
import org.bouncycastle.asn1.pkcs.PKCSObjectIdentifiers;
import org.bouncycastle.asn1.pkcs.PrivateKeyInfo;
import org.bouncycastle.asn1.x509.AlgorithmIdentifier;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8EncryptorBuilder;
import org.bouncycastle.operator.OperatorCreationException;
import org.bouncycastle.operator.OutputEncryptor;

/**
 * Exports an applicant private key as interoperable password-encrypted PKCS#8 PEM.
 * The caller controls key custody and binds each export to its authenticated
 * delivery context. The export encrypts the key but carries no external role
 * or request metadata.
 */
public final class Pkcs8Export {
    private static final int ITERATIONS = 600_000;
    private static final Provider PROVIDER = new BouncyCastleProvider();

    private Pkcs8Export() {
    }

    /**
     * Captures the key's current canonical PKCS#8 encoding and encrypts it with
     * PBES2, PBKDF2-HMAC-SHA-256 and AES-256-CBC. For a stateful private key, the
     * caller must complete all signatures before calling this method, prevent
     * further concurrent signing, and supply the provider's updated key.
     * The caller owns passphrase strength, delivery integrity and passphrase
     * disposal. This method does not retain the key, passphrase or result.
     *
     * @param key exportable private key whose provider returns a fresh PKCS#8 array
     * @param passphrase nonempty password used to encrypt the export
     * @param random source for the fresh salt and initialization vector
     * @return ASCII PEM containing one EncryptedPrivateKeyInfo
     * @throws GeneralSecurityException if the key does not supply canonical
     *         PKCS#8 bytes or encryption fails
     * @throws IllegalArgumentException if the passphrase is empty
     * @throws NullPointerException if any required argument is null
     */
    public static String encrypt(PrivateKey key, char[] passphrase, SecureRandom random)
            throws GeneralSecurityException {
        Objects.requireNonNull(key, "key");
        Objects.requireNonNull(passphrase, "passphrase");
        Objects.requireNonNull(random, "random");
        if (passphrase.length == 0) {
            throw new IllegalArgumentException("The export passphrase is empty");
        }
        if (!"PKCS#8".equalsIgnoreCase(key.getFormat())) {
            throw new GeneralSecurityException("The private key does not support PKCS#8 export");
        }
        byte[] encoded = key.getEncoded();
        if (encoded == null || encoded.length == 0) {
            throw new GeneralSecurityException("The private key does not support PKCS#8 export");
        }
        char[] password = passphrase.clone();
        try {
            requireCanonical(encoded);
            OutputEncryptor encryptor = new JceOpenSSLPKCS8EncryptorBuilder(
                    new ASN1ObjectIdentifier(JceOpenSSLPKCS8EncryptorBuilder.AES_256_CBC))
                    .setProvider(PROVIDER)
                    .setRandom(random)
                    .setPassword(password)
                    .setPRF(new AlgorithmIdentifier(PKCSObjectIdentifiers.id_hmacWithSHA256, DERNull.INSTANCE))
                    .setIterationCount(ITERATIONS)
                    .build();
            ByteArrayOutputStream ciphertext = new ByteArrayOutputStream();
            try (OutputStream encryption = encryptor.getOutputStream(ciphertext)) {
                encryption.write(encoded);
            }
            byte[] encrypted = new EncryptedPrivateKeyInfo(encryptor.getAlgorithmIdentifier(), ciphertext.toByteArray())
                    .getEncoded(ASN1Encoding.DER);
            return "-----BEGIN ENCRYPTED PRIVATE KEY-----\n"
                    + Base64.getMimeEncoder(64, new byte[] {'\n'}).encodeToString(encrypted)
                    + "\n-----END ENCRYPTED PRIVATE KEY-----\n";
        } catch (OperatorCreationException | IOException failure) {
            throw new GeneralSecurityException("Could not encrypt the private key", failure);
        } finally {
            Arrays.fill(encoded, (byte) 0);
            Arrays.fill(password, '\0');
        }
    }

    private static void requireCanonical(byte[] encoded) throws GeneralSecurityException {
        byte[] canonical = null;
        try {
            PrivateKeyInfo key = PrivateKeyInfo.getInstance(ASN1Primitive.fromByteArray(encoded));
            canonical = key.getEncoded(ASN1Encoding.DER);
            if (!Arrays.equals(encoded, canonical)) {
                throw new GeneralSecurityException("The private key is not canonical PKCS#8 DER");
            }
        } catch (IOException | IllegalArgumentException failure) {
            throw new GeneralSecurityException("The private key is not valid PKCS#8 DER"); // NOPMD PreserveStackTrace - Provider parsing errors can contain private key data.
        } finally {
            if (canonical != null) {
                Arrays.fill(canonical, (byte) 0);
            }
        }
    }
}
