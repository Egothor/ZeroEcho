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

import static org.junit.jupiter.api.Assertions.assertArrayEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.StringReader;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.Provider;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.spec.PKCS8EncodedKeySpec;
import org.bouncycastle.crypto.params.LMOtsParameters;
import org.bouncycastle.crypto.params.LMSigParameters;
import org.bouncycastle.jcajce.interfaces.LMSPrivateKey;
import org.bouncycastle.jcajce.spec.LMSKeyGenParameterSpec;
import org.bouncycastle.jce.provider.BouncyCastleProvider;
import org.bouncycastle.openssl.PEMParser;
import org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder;
import org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo;
import org.bouncycastle.pkcs.PKCSException;
import org.junit.jupiter.api.Test;

class Pkcs8ExportTest {
    private static final Provider PROVIDER = new BouncyCastleProvider();
    private static final char[] PASSPHRASE = "test export passphrase".toCharArray();

    @Test
    void exportsEncryptedPemWithFreshProtectionParameters() throws Exception {
        KeyPair pair = KeyPairGenerator.getInstance("Ed25519", PROVIDER).generateKeyPair();
        SecureRandom random = new SecureRandom();
        String first = Pkcs8Export.encrypt(pair.getPrivate(), PASSPHRASE, random);
        String second = Pkcs8Export.encrypt(pair.getPrivate(), PASSPHRASE, random);
        assertNotEquals(first, second);
        assertTrue(first.startsWith("-----BEGIN ENCRYPTED PRIVATE KEY-----\n"));
        assertArrayEquals(pair.getPrivate().getEncoded(), decrypt(first, PASSPHRASE));
        assertArrayEquals(pair.getPrivate().getEncoded(), decrypt(second, PASSPHRASE));
        assertThrows(PKCSException.class, () -> decrypt(first, "different passphrase".toCharArray()));
    }

    @Test
    void lmsExportCapturesTheStateAfterTheLastSignature() throws Exception {
        KeyPairGenerator generator = KeyPairGenerator.getInstance("LMS", PROVIDER);
        generator.initialize(new LMSKeyGenParameterSpec(LMSigParameters.lms_sha256_n32_h5, LMOtsParameters.sha256_n32_w4));
        KeyPair pair = generator.generateKeyPair();
        LMSPrivateKey key = (LMSPrivateKey) pair.getPrivate();
        long before = key.getIndex();
        Signature signature = Signature.getInstance("LMS", PROVIDER);
        signature.initSign(key);
        signature.update(new byte[] {1, 2, 3});
        byte[] proof = signature.sign();
        signature.initVerify(pair.getPublic());
        signature.update(new byte[] {1, 2, 3});
        assertTrue(signature.verify(proof));
        assertEquals(before + 1, key.getIndex());

        String pem = Pkcs8Export.encrypt(key, PASSPHRASE, new SecureRandom());
        LMSPrivateKey restored = (LMSPrivateKey) KeyFactory.getInstance("LMS", PROVIDER)
                .generatePrivate(new PKCS8EncodedKeySpec(decrypt(pem, PASSPHRASE)));
        assertEquals(before + 1, restored.getIndex());
    }

    @Test
    void rejectsMalformedKeyAndEmptyPassphrase() throws Exception {
        PrivateKey key = new InvalidKey();
        SecureRandom random = new SecureRandom();
        assertThrows(GeneralSecurityException.class, () -> Pkcs8Export.encrypt(key, PASSPHRASE, random));
        assertThrows(IllegalArgumentException.class, () -> Pkcs8Export.encrypt(key, new char[0], random));
    }

    private static byte[] decrypt(String pem, char[] passphrase) throws Exception {
        try (PEMParser parser = new PEMParser(new StringReader(pem))) {
            PKCS8EncryptedPrivateKeyInfo encrypted = (PKCS8EncryptedPrivateKeyInfo) parser.readObject();
            return encrypted.decryptPrivateKeyInfo(new JceOpenSSLPKCS8DecryptorProviderBuilder()
                    .setProvider(PROVIDER).build(passphrase)).getEncoded();
        }
    }

    private static final class InvalidKey implements PrivateKey {
        private static final long serialVersionUID = 1L;

        @Override
        public String getAlgorithm() {
            return "Ed25519";
        }

        @Override
        public String getFormat() {
            return "PKCS#8";
        }

        @Override
        public byte[] getEncoded() {
            return new byte[] {1, 2, 3};
        }
    }
}
