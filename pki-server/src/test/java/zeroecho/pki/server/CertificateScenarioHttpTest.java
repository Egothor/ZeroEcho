/*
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

import static org.junit.jupiter.api.Assertions.*;
import java.nio.file.*;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.Clock;
import java.util.Optional;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Tag;
import org.junit.jupiter.api.io.TempDir;
import org.junit.jupiter.params.ParameterizedTest;
import org.junit.jupiter.params.provider.ValueSource;

/**
 * Runs the real external Python scenario and installed crypto helper against localhost HTTPS, never Podman.
 */
@Tag("certificate-scenario")
class CertificateScenarioHttpTest {
    /**
     * Runs the independent external client scenario against localhost HTTPS and checks verified certificate output.
     *
     * @param variant selected supported certificate scenario variant
     * @param root isolated JUnit-managed server/client fixture root
     * @throws Exception if fixture startup, external client execution or cleanup fails
     */
    @ParameterizedTest @ValueSource(strings={"p384", "rsa4096", "mldsa87", "hybrid"})
    void externalClientIssuesAndVerifiesApprovedHierarchy(String variant, @TempDir Path root) throws Exception {
        var original = ManagedKeyGenerationIntegrationTest.configuration(root);
        var bootstrap = ManagedKeyGenerationIntegrationTest.withoutSigning(original);
        PkiAdminBootstrap.bootstrap(bootstrap, "administrator", "approver", "trusted-proxy");
        PkiAdminBootstrap.provisionRootAdmin(bootstrap, "administrator", "approver", "trusted-proxy");
        PkiAdminBootstrap.provisionCertificateAccess(bootstrap, "administrator", "approver", "trusted-proxy");
        PkiAdminBootstrap.provisionStatusAccess(bootstrap, "administrator", "approver", "trusted-proxy");
        var tls = scenarioTls();
        var transport = HttpServerTestSupport.configuration(root.resolve("transport"), tls.clientCertificate());
        int port;
        try (var socket = new java.net.ServerSocket(0, 1, java.net.InetAddress.getLoopbackAddress())) { port = socket.getLocalPort(); }
        var listener = new PkiServerConfiguration.Listener(transport.listener().address(), port, transport.listener().tlsProvider(),
                true, 65536, 1048576, Optional.of(new PkiServerConfiguration.HybridSdkListener("https://localhost:" + port)));
        var config = new PkiServerConfiguration(original.version(), original.serverName(), original.realm(), listener,
                transport.authentication(), transport.execution(), transport.runtime());
        Files.setPosixFilePermissions(root, PosixFilePermissions.fromString("rwx------"));
        writePem(root.resolve("login.pem"), "CERTIFICATE", tls.clientCertificate().getEncoded());
        writePem(root.resolve("login.key"), "PRIVATE KEY", HttpServerTestSupport.keyPair((byte) 3).getPrivate().getEncoded());
        writePem(root.resolve("trust.pem"), "CERTIFICATE", tls.rootCertificate().getEncoded());
        Path repository = Path.of(System.getProperty("scenario.repository"));
        String script = """
import json, sys
from pathlib import Path
from types import SimpleNamespace
sys.path.insert(0, str(Path(sys.argv[1]) / 'deploy'))
from exercise_pki import Api, Exercise, ExerciseFailure
from exercise_algorithms import run
root, variant, origin, realm, classpath = Path(sys.argv[2]), *sys.argv[3:]
options = SimpleNamespace(variant=variant, realm_id=realm, principal_id='administrator',
    crypto_classpath=classpath, sdk_authentication='direct-mtls-v1', sdk_transport_principal=None,
    approved_sdk_target=None, maximum_download_bytes=1048576)
exercise = Exercise(Api(origin, root/'trust.pem', root/'login.pem', root/'login.key'), root/'client-output', timeout=40)
try:
    try:
        run(exercise, options, root/'login.pem')
    except ExerciseFailure as failure:
        if variant != 'hybrid' or not str(failure).startswith('Review sdk-target-proposal.json'):
            raise
        proposal = json.loads((root/'client-output/sdk-target-proposal.json').read_text())
        options.approved_sdk_target = proposal['targetSha512']
        run(exercise, options, root/'login.pem')
    assert json.loads((root/'client-output/algorithm-report.json').read_text())['verified'] is True
    from pki_operator import Operator
    import base64, os, subprocess, time
    operator = Operator(exercise.api, realm, root/'operator-state', classpath)
    profile = json.loads((root/'client-output/client-profile.json').read_text())
    profile['profileId'] += '-operator'
    intent = dict(version=1, requestId='operator-profile-'+variant, operation='profile.register',
        arguments=dict(document=base64.b64encode(json.dumps(profile).encode()).decode()))
    record = operator.submit(intent)
    deadline = time.monotonic()+30
    approved = False
    while record['state'] != 'SUCCEEDED' and time.monotonic()<deadline:
        if record['state'] == 'WAITING_APPROVAL' and not approved:
            assert record.get('approvalId')
            exercise.operation('security.approval.approve', dict(approvalId=record['approvalId'], justification='C05 localhost client verification'))
            approved = True
        record = operator.observe(intent['requestId'])
    assert record['state'] == 'SUCCEEDED', record['state']
    assert operator.submit(intent)['requestId'] == intent['requestId']
    report = json.loads((root/'client-output/algorithm-report.json').read_text())
    authority = report['generations']['intermediate']['authorityId']
    coordinates = dict(profileId=profile['profileId'], profileVersion=profile['profileVersion'])
    original = exercise.operation('profile.inspect', coordinates, authority)
    edit = json.loads(base64.b64decode(original['document']))
    assert edit['displayName'] == profile['displayName']
    edit['profileVersion'] += 1
    edit['displayName'] += ' revised'
    edit['confirmationPolicy'].pop('policyCommitment')
    revised = exercise.job('edited-profile', 'profile.register',
        dict(document=base64.b64encode(json.dumps(edit).encode()).decode(), derivePolicyCommitment=True))
    assert revised['profileVersion'] == edit['profileVersion']
    stored = exercise.operation('profile.inspect',
        dict(coordinates, profileVersion=edit['profileVersion']), authority)
    stored_document = json.loads(base64.b64decode(stored['document']))
    assert stored_document['displayName'] == edit['displayName']
    assert stored_document['confirmationPolicy']['policyCommitment'] == profile['confirmationPolicy']['policyCommitment']
    assert exercise.operation('profile.inspect', coordinates, authority)['document'] == original['document']
    if variant in ('p384', 'hybrid'):
        from urllib.parse import urlencode, quote
        receiving_profile = profile['profileId']
        csr_sans = [dict(type='URI', value='spiffe://zeroecho.invalid/scenario/client')]
        if variant == 'p384':
            tls_profile = json.loads((Path(sys.argv[1])/'deploy/pki-server/profiles/server-tls.json').read_text())
            receiving_profile = tls_profile['profileId']
            exercise.job('generated-csr-tls-profile', 'profile.register',
                dict(document=base64.b64encode(json.dumps(tls_profile).encode()).decode()))
            csr_sans = [dict(type='DNS_NAME', value='service.example.test')]
        route = '/admin/v1/generated-csr'
        _, _, catalog_bytes = exercise.api.request('GET', route)
        allowed = next(item for item in json.loads(catalog_bytes)['result']['authorities']
            if item['authorityId'] == authority)
        assert any(p['profileId'] == receiving_profile for p in allowed['profiles'])
        _, _, choices_bytes = exercise.api.request('GET', route + '?' + urlencode(
            dict(authorityId=authority, profileId=receiving_profile)))
        choices = json.loads(choices_bytes)['result']
        primary = next(item for item in choices['roles'] if item['role'] == 'primary')
        algorithm = next(item for item in primary['algorithms'] if item['algorithm'] ==
            ('ECDSA' if variant == 'hybrid' else 'Ed25519'))
        parameters = dict(curve='secp384r1') if variant == 'hybrid' else {}
        passphrase = 'constant fixture export passphrase'
        generated_id = 'generated-csr-e2e'
        keys = [dict(role='primary', algorithm=algorithm['algorithm'], signature=algorithm['signatures'][0]['id'],
            parameters=parameters)]
        if variant == 'hybrid':
            alternative = next(item for item in choices['roles'] if item['role'] == 'alternative')
            alt_algorithm = next(item for item in alternative['algorithms'] if item['algorithm'] == 'ML-DSA-87')
            assert alt_algorithm['parameters'] == []
            keys.append(dict(role='alternative', algorithm=alt_algorithm['algorithm'],
                signature=alt_algorithm['signatures'][0]['id'], parameters={}))
        command = dict(version=1, requestId=generated_id, authorityId=authority,
            profileId=receiving_profile, policyCommitment=choices['policyCommitment'],
            subject='CN=ZeroEcho scenario client',
            sans=csr_sans,
            keys=keys, passphrase=passphrase)
        if variant == 'p384':
            for label, inputs, code in (
                ('invalid-subject', dict(subject='service.example.test'), 'GENERATED_CSR_SUBJECT_INVALID'),
                ('missing-san', dict(sans=[]), 'GENERATED_CSR_PROFILE_REJECTED'),
            ):
                try:
                    exercise.api.request('POST', route, dict(command, requestId=label, **inputs))
                    raise AssertionError('The invalid CSR input was accepted')
                except ExerciseFailure as failure:
                    assert str(failure) == code, str(failure)
        status, headers, generated_bytes = exercise.api.request('POST', route, command)
        assert status == 201 and 'no-store' in {key.lower(): value for key, value in headers.items()}['cache-control']
        generated = json.loads(generated_bytes)
        assert generated['requestId'] == generated_id
        assert [item['role'] for item in generated['keyExports']] == [item['role'] for item in keys]
        encrypted = generated['keyExports'][0]['encryptedText'].encode()
        assert encrypted.startswith(b'-----BEGIN ENCRYPTED PRIVATE KEY-----')
        try:
            exercise.api.request('POST', route, command)
            raise AssertionError('The same generated request was accepted again')
        except ExerciseFailure as failure:
            assert str(failure) == 'GENERATED_CSR_ALREADY_ATTEMPTED'
        status_route = route + '/' + quote(generated_id, safe='')
        _, _, accepted_bytes = exercise.api.request('GET', status_route)
        accepted = json.loads(accepted_bytes)['result']
        assert accepted['state'] == 'ACCEPTED' and 'keyExports' not in accepted
        assert accepted['submissionId'] == generated['submissionId']
        _, _, history_bytes = exercise.api.request('GET', route + '/mine')
        history = json.loads(history_bytes)['result']['requests']
        assert any(row['requestId'] == generated_id and row['profileId'] == receiving_profile for row in history)
        assert all('keyExports' not in row for row in history)
        _, _, pending_bytes = exercise.api.request('GET', route + '/pending')
        pending = json.loads(pending_bytes)['result']['submissions']
        assert any(row['submissionId'] == accepted['submissionId'] and row['profileId'] == receiving_profile for row in pending)
        issued = exercise.job('generated-csr-e2e-issuance', 'credential.issue',
            dict(issuerCaId=authority, requestId=accepted['submissionId'], profileId=receiving_profile), authority)
        _, _, issued_bytes = exercise.api.request('GET', status_route)
        receipt = json.loads(issued_bytes)['result']
        assert receipt['state'] == 'ISSUED' and receipt['credentialId'] == issued['credentialId']
        assert receipt['issuerId'] == accepted['issuerId'] and receipt['pathId'] == accepted['pathId']
        assert 'keyExports' not in receipt
        _, _, pending_bytes = exercise.api.request('GET', route + '/pending')
        assert all(row['submissionId'] != accepted['submissionId'] for row in json.loads(pending_bytes)['result']['submissions'])
        key_spki = subprocess.run(['openssl', 'pkey', '-passin', 'pass:' + passphrase, '-pubout'],
            input=encrypted, check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        leaf_file = root/'generated-csr-leaf.pem'
        operator.download('certificate', receipt['credentialId'], 'pem', leaf_file)
        leaf_spki = subprocess.run(['openssl', 'x509', '-in', str(leaf_file), '-pubkey', '-noout'],
            check=True, stdout=subprocess.PIPE, stderr=subprocess.PIPE).stdout
        assert key_spki == leaf_spki
        if variant == 'hybrid':
            export = root/'generated-csr-alternative.pem'
            export.write_text(generated['keyExports'][1]['encryptedText'], encoding='ascii')
            os.chmod(export, 0o600)
            operator.download('certificate', receipt['credentialId'], 'original', root/'generated-csr-leaf.der')
    for role in ('root', 'intermediate', 'client'):
        credential = exercise.state['artifacts'][role+'.der']['sourceId']
        for representation, suffix in [('original', 'der'), ('pem', 'pem')]:
            operator.download('certificate', credential, representation, root/('operator-'+role+'.'+suffix))
    intermediate = report['generations']['intermediate']
    operator.ca(intermediate['authorityId'], 'original', root/'operator-ca.der')
    operator.chain(report['paths']['intermediate']['pathId'], root/'operator-chain.pem')
    try:
        status = exercise.job('operator-crl', 'status.generate', dict(issuerCaId=intermediate['authorityId'], type='CRL', formatId='x509'), intermediate['authorityId'])
    except ExerciseFailure:
        (root/'failed-crl-operation.txt').write_text(exercise.state['jobs'].get('operator-crl', {}).get('receipt', {}).get('signingOperationId', ''))
        print('C05 retained CRL receipt:', json.dumps(exercise.state['jobs'].get('operator-crl', {}).get('receipt', {}), sort_keys=True), flush=True)
        raise
    operator.download('crl', status['statusObjectId'], 'original', root/'operator-crl.der')
    operator.download('crl', status['statusObjectId'], 'pem', root/'operator-crl.pem')
    password = b'local-c05-test-password\\n'
    exported = subprocess.run(['openssl', 'pkcs12', '-export', '-inkey', str(root/'login.key'), '-in', str(root/'login.pem'),
        '-out', str(root/'operator-login.p12'), '-passout', 'stdin'], input=password, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
    assert exported.returncode == 0
    os.chmod(root/'operator-login.p12', 0o600)
    command = ['python3', str(Path(sys.argv[1])/'deploy/pki_operator.py'), '--url', origin, '--realm', realm,
        '--trust', str(root/'trust.pem'), '--p12', str(root/'operator-login.p12'), '--password-fd', '0',
        '--checkpoint', str(root/'operator-cli-state'), 'certificate', credential, '--representation', 'pem',
        '--output', str(root/'operator-cli-client.pem')]
    cli = subprocess.run(command, input=password, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
    assert cli.returncode == 0, cli.stderr.decode()
    assert json.loads(cli.stdout)['exit'] == 0
    assert json.loads(cli.stdout)['result']['state'] == 'DOWNLOADED'
    assert (root/'operator-cli-client.pem').read_bytes() == (root/'operator-client.pem').read_bytes()
    from test_pki_tui import exercise_live_tui
    exercise_live_tui(operator, root, realm, origin, variant, credential)
    # A completed scenario resumes by observation without new generation/issuance.
    run(exercise, options, root/'login.pem')
finally:
    exercise.close()
""";
        try (var server = PkiHttpsServer.start(config, zeroecho.pki.application.PkiSessionRuntimeDependencies.withKeyringUnlockProvider(() -> new zeroecho.core.storage.KeyringPassword("integration-test-key".toCharArray())), Clock.systemUTC(),
                HttpServerTestSupport.random(), zeroecho.pki.server.http.TestTlsProvider.class.getClassLoader())) {
            Path log = root.resolve("external-client.log");
            var process = new ProcessBuilder("python3", "-c", script, repository.toString(), root.toString(), variant,
                    "https://localhost:" + server.address().getPort(), config.realm().realmId().value(),
                    System.getProperty("scenario.cryptoClasspath")).redirectErrorStream(true).redirectOutput(log.toFile()).start();
            boolean finished = process.waitFor(180, TimeUnit.SECONDS);
            if (!finished) process.destroyForcibly().waitFor();
            assertTrue(finished, () -> "Client timeout: " + read(log));
            String signingDiagnostic = "";
            Path failedOperation = root.resolve("failed-crl-operation.txt");
            if (process.exitValue() != 0 && Files.exists(failedOperation)) {
                String identity = Files.readString(failedOperation);
                if (!identity.isBlank()) {
                    var semantic = server.realm().session().semanticSigning().orElseThrow().find(new zeroecho.pki.api.PkiId(identity)).orElseThrow();
                    var signature = server.realm().session().signing().orElseThrow().find(new zeroecho.pki.api.PkiId(identity)).orElseThrow();
                    signingDiagnostic = "\nC05 native observer: domain=" + semantic.state() + " signing=" + semantic.signingState()
                            + " domainRevision=" + semantic.revision() + " signingRevision=" + semantic.signingRevision()
                            + " domainDetail=" + semantic.detailCode().orElse("") + " signature=" + signature.state()
                            + " signatureDetail=" + signature.detailCode().orElse("");
                }
            }
            String diagnostic = signingDiagnostic;
            assertEquals(0, process.exitValue(), () -> read(log) + diagnostic);
            assertTrue(Files.isRegularFile(root.resolve("client-output/client.der")));
            verifyOperatorArtifacts(root, variant);
            if ("hybrid".equals(variant)) { verifyGeneratedAlternativeKey(root); }
        }
    }

    private static void verifyGeneratedAlternativeKey(Path root) throws Exception {
        char[] passphrase = "constant fixture export passphrase".toCharArray();
        try (var parser = new org.bouncycastle.openssl.PEMParser(
                Files.newBufferedReader(root.resolve("generated-csr-alternative.pem")))) {
            var encrypted = assertInstanceOf(org.bouncycastle.pkcs.PKCS8EncryptedPrivateKeyInfo.class, parser.readObject());
            var privateInfo = encrypted.decryptPrivateKeyInfo(new org.bouncycastle.openssl.jcajce.JceOpenSSLPKCS8DecryptorProviderBuilder()
                    .setProvider("BC").build(passphrase));
            var key = assertInstanceOf(org.bouncycastle.jcajce.interfaces.MLDSAPrivateKey.class,
                    new org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter().setProvider("BC").getPrivateKey(privateInfo));
            var issued = new org.bouncycastle.cert.X509CertificateHolder(Files.readAllBytes(root.resolve("generated-csr-leaf.der")));
            var extension = issued.getExtension(new org.bouncycastle.asn1.ASN1ObjectIdentifier("2.5.29.72"));
            assertNotNull(extension);
            assertArrayEquals(extension.getExtnValue().getOctets(), key.getPublicKey().getEncoded());
        } finally {
            java.util.Arrays.fill(passphrase, '\0');
        }
    }

    private static void verifyOperatorArtifacts(Path root, String variant) throws Exception {
        var factory = java.security.cert.CertificateFactory.getInstance("X.509", "BC");
        for (String role : java.util.List.of("root", "intermediate", "client")) {
            byte[] der = Files.readAllBytes(root.resolve("operator-" + role + ".der"));
            try (var input = Files.newInputStream(root.resolve("operator-" + role + ".pem"))) {
                assertArrayEquals(der, factory.generateCertificate(input).getEncoded());
            }
            assertArrayEquals(Files.readAllBytes(root.resolve("client-output/" + role + ".der")), der);
        }
        assertArrayEquals(Files.readAllBytes(root.resolve("operator-intermediate.der")), Files.readAllBytes(root.resolve("operator-ca.der")));
        try (var input = Files.newInputStream(root.resolve("operator-chain.pem"))) {
            var chain = factory.generateCertificates(input).stream().toList();
            assertEquals(2, chain.size());
            assertArrayEquals(Files.readAllBytes(root.resolve("operator-intermediate.der")), chain.get(0).getEncoded());
            assertArrayEquals(Files.readAllBytes(root.resolve("operator-root.der")), chain.get(1).getEncoded());
        }
        java.security.cert.X509CRL crl;
        try (var input = Files.newInputStream(root.resolve("operator-crl.pem"))) {
            crl = (java.security.cert.X509CRL) factory.generateCRL(input);
            assertArrayEquals(Files.readAllBytes(root.resolve("operator-crl.der")), crl.getEncoded());
        }
        java.security.cert.X509Certificate issuer;
        try (var input = Files.newInputStream(root.resolve("operator-intermediate.der"))) {
            issuer = (java.security.cert.X509Certificate) factory.generateCertificate(input);
        }
        assertEquals(issuer.getSubjectX500Principal(), crl.getIssuerX500Principal());
        crl.verify(issuer.getPublicKey(), "BC");
        if (variant.equals("hybrid")) {
            var holder = new org.bouncycastle.cert.X509CRLHolder(crl.getEncoded());
            byte[] altSpki = org.bouncycastle.asn1.ASN1OctetString.getInstance(issuer.getExtensionValue("2.5.29.72")).getOctets();
            var spki = org.bouncycastle.asn1.x509.SubjectPublicKeyInfo.getInstance(altSpki);
            var key = new org.bouncycastle.openssl.jcajce.JcaPEMKeyConverter().setProvider("BC").getPublicKey(spki);
            assertTrue(holder.isAlternativeSignatureValid(new org.bouncycastle.operator.jcajce.JcaContentVerifierProviderBuilder().setProvider("BC").build(key)));
        }
    }
    private static HttpServerTestSupport.Fixture scenarioTls() throws Exception {
        zeroecho.sdk.util.BouncyCastleActivator.init();
        var rootKey = HttpServerTestSupport.keyPair((byte) 1);
        var serverKey = HttpServerTestSupport.keyPair((byte) 2);
        var clientKey = HttpServerTestSupport.keyPair((byte) 3);
        var root = certificate(rootKey, rootKey, "CN=Scenario Transport Root", "CN=Scenario Transport Root", 1, true, false);
        var server = certificate(serverKey, rootKey, "CN=localhost", "CN=Scenario Transport Root", 2, false, true);
        var client = certificate(clientKey, rootKey, "CN=Scenario Administrator", "CN=Scenario Transport Root", 3, false, false);
        var keys = java.security.KeyStore.getInstance("PKCS12"); keys.load(null, null);
        keys.setKeyEntry("server", serverKey.getPrivate(), "test".toCharArray(), new java.security.cert.Certificate[]{server, root});
        var kmf = javax.net.ssl.KeyManagerFactory.getInstance(javax.net.ssl.KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keys, "test".toCharArray());
        var trust = java.security.KeyStore.getInstance("PKCS12"); trust.load(null, null); trust.setCertificateEntry("root", root);
        var tmf = javax.net.ssl.TrustManagerFactory.getInstance(javax.net.ssl.TrustManagerFactory.getDefaultAlgorithm()); tmf.init(trust);
        var ssl = javax.net.ssl.SSLContext.getInstance("TLS"); ssl.init(kmf.getKeyManagers(), tmf.getTrustManagers(), null);
        zeroecho.pki.server.http.TestTlsProvider.install(ssl);
        return new HttpServerTestSupport.Fixture(client, ssl, ssl, client, ssl, client, root);
    }
    private static java.security.cert.X509Certificate certificate(java.security.KeyPair subjectKey, java.security.KeyPair issuerKey,
            String subject, String issuer, int serial, boolean ca, boolean server) throws Exception {
        var builder = new org.bouncycastle.cert.jcajce.JcaX509v3CertificateBuilder(new org.bouncycastle.asn1.x500.X500Name(issuer),
                java.math.BigInteger.valueOf(serial), java.util.Date.from(java.time.Instant.now().minusSeconds(60)),
                java.util.Date.from(java.time.Instant.now().plusSeconds(3600)), new org.bouncycastle.asn1.x500.X500Name(subject), subjectKey.getPublic());
        var ext = new org.bouncycastle.cert.jcajce.JcaX509ExtensionUtils();
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.basicConstraints, true, new org.bouncycastle.asn1.x509.BasicConstraints(ca));
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.keyUsage, true, new org.bouncycastle.asn1.x509.KeyUsage(ca ? 6 : 160));
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectKeyIdentifier, false, ext.createSubjectKeyIdentifier(subjectKey.getPublic()));
        builder.addExtension(org.bouncycastle.asn1.x509.Extension.authorityKeyIdentifier, false, ext.createAuthorityKeyIdentifier(issuerKey.getPublic()));
        if (!ca) builder.addExtension(org.bouncycastle.asn1.x509.Extension.extendedKeyUsage, false, new org.bouncycastle.asn1.x509.ExtendedKeyUsage(
                server ? org.bouncycastle.asn1.x509.KeyPurposeId.id_kp_serverAuth : org.bouncycastle.asn1.x509.KeyPurposeId.id_kp_clientAuth));
        if (server) builder.addExtension(org.bouncycastle.asn1.x509.Extension.subjectAlternativeName, false, new org.bouncycastle.asn1.x509.GeneralNames(
                new org.bouncycastle.asn1.x509.GeneralName(org.bouncycastle.asn1.x509.GeneralName.dNSName, "localhost")));
        return new org.bouncycastle.cert.jcajce.JcaX509CertificateConverter().setProvider("BC").getCertificate(builder.build(
                new org.bouncycastle.operator.jcajce.JcaContentSignerBuilder("SHA256withRSA").build(issuerKey.getPrivate())));
    }
    private static String read(Path file) { try { return Files.readString(file); } catch (Exception e) { return e.getClass().getSimpleName(); } }
    private static void writePem(Path path, String type, byte[] der) throws Exception {
        Files.writeString(path, "-----BEGIN " + type + "-----\n" + java.util.Base64.getMimeEncoder(64, new byte[]{10}).encodeToString(der) + "\n-----END " + type + "-----\n");
        Files.setPosixFilePermissions(path, PosixFilePermissions.fromString("rw-------"));
    }
}
