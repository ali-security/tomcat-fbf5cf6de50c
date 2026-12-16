/*
 * Licensed to the Apache Software Foundation (ASF) under one or more
 * contributor license agreements.  See the NOTICE file distributed with
 * this work for additional information regarding copyright ownership.
 * The ASF licenses this file to You under the Apache License, Version 2.0
 * (the "License"); you may not use this file except in compliance with
 * the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */
package org.apache.tomcat.util.net;

import java.io.File;
import java.io.FileInputStream;
import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.security.KeyFactory;
import java.security.KeyStore;
import java.security.PrivateKey;
import java.security.cert.Certificate;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.HttpsURLConnection;
import javax.net.ssl.KeyManagerFactory;
import javax.net.ssl.SSLContext;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.Context;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.connector.Connector;
import org.apache.catalina.core.AprLifecycleListener;
import org.apache.catalina.core.StandardServer;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.jni.Library;
import org.apache.tomcat.util.buf.ByteChunk;
import org.apache.tomcat.util.codec.binary.Base64;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;

/**
 * Tests that a CRL configured on a connector is applied consistently by every
 * TLS implementation, regardless of whether the server certificate is provided
 * via a key store or via PEM files.
 * <p>
 * The OpenSSL based implementation used to configure the CRL only when the
 * server certificate and key were supplied as PEM files, so with a key store
 * the CRL was silently dropped and every revoked client certificate was
 * accepted.
 * <p>
 * The certificates and CRL used here are issued by a dedicated test CA, see
 * keystore-info.txt.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    private static final String CRL_CA_CERT_PEM = TesterSupport.SSL_DIR + "crl-ca-cert.pem";
    private static final String CRL_PEM = TesterSupport.SSL_DIR + "crl-ca-crl.pem";
    private static final String CLIENT_VALID_PEM = TesterSupport.SSL_DIR + "user-crl-valid.pem";
    private static final String CLIENT_REVOKED_PEM = TesterSupport.SSL_DIR + "user-crl-revoked.pem";

    private static final String JSSE_IMPLEMENTATION =
            "org.apache.tomcat.util.net.jsse.JSSEImplementation";
    private static final String OPENSSL_IMPLEMENTATION =
            "org.apache.tomcat.util.net.openssl.OpenSSLImplementation";

    private static final String KEYSTORE = "KEYSTORE";
    private static final String PEM = "PEM";

    @Parameters(name = "{0} with OpenSSL trust {2}, server certificate from {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (String serverCertificateSource : new String[] { KEYSTORE, PEM }) {
            parameterSets.add(new Object[] {
                    "JSSE", Boolean.FALSE, Boolean.FALSE, JSSE_IMPLEMENTATION, serverCertificateSource });
            parameterSets.add(new Object[] {
                    "OpenSSL", Boolean.TRUE, Boolean.TRUE, OPENSSL_IMPLEMENTATION, serverCertificateSource });
        }
        // With PEM files, the OpenSSL implementation always uses the OpenSSL
        // trust configuration so a JSSE trust store is only used with a key
        // store
        parameterSets.add(new Object[] {
                "OpenSSL", Boolean.TRUE, Boolean.FALSE, OPENSSL_IMPLEMENTATION, KEYSTORE });
        return parameterSets;
    }

    @Parameter(0)
    public String connectorName;

    @Parameter(1)
    public boolean useOpenSSL;

    @Parameter(2)
    public boolean useOpenSSLTrust;

    @Parameter(3)
    public String sslImplementationName;

    @Parameter(4)
    public String serverCertificateSource;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        Tomcat tomcat = getTomcatInstance();

        configureSslImplementation(tomcat);

        Connector connector = tomcat.getConnector();
        connector.setSecure(true);
        connector.setProperty("SSLEnabled", "true");

        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        connector.addSslHostConfig(sslHostConfig);

        // Use TLSv1.2 so a rejected client certificate always fails the handshake
        sslHostConfig.setProtocols("TLSv1.2");
        sslHostConfig.setCertificateVerification("required");

        // Server certificate (issued by the standard test CA)
        if (KEYSTORE.equals(serverCertificateSource)) {
            certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_JKS).getAbsolutePath());
        } else {
            certificate.setCertificateFile(new File(TesterSupport.LOCALHOST_CERT_PEM).getAbsolutePath());
            certificate.setCertificateKeyFile(new File(TesterSupport.LOCALHOST_KEY_PEM).getAbsolutePath());
        }

        // Client certificate trust (the CRL test CA)
        if (useOpenSSLTrust) {
            sslHostConfig.setCaCertificateFile(new File(CRL_CA_CERT_PEM).getAbsolutePath());
        } else {
            KeyStore trustStore = KeyStore.getInstance(KeyStore.getDefaultType());
            trustStore.load(null, null);
            trustStore.setCertificateEntry("ca", loadCertificate(CRL_CA_CERT_PEM));
            sslHostConfig.setTrustStore(trustStore);
        }

        // The CRL revokes the user-crl-revoked certificate
        sslHostConfig.setCertificateRevocationListFile(new File(CRL_PEM).getAbsolutePath());

        // No file system docBase required
        Context ctx = tomcat.addContext("", null);
        Tomcat.addServlet(ctx, "simple", new TesterSupport.SimpleServlet());
        ctx.addServletMappingDecoded("/", "simple");
    }


    /*
     * Control for testRevokedClientCertificateIsRejected(). A client
     * certificate that is not revoked must be accepted.
     */
    @Test
    public void testValidClientCertificateIsAccepted() throws Exception {
        configureClient(CLIENT_VALID_PEM);

        startAndCheckConnector();

        ByteChunk res = getUrl("https://localhost:" + getPort() + "/");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * A client certificate listed in the configured CRL must be rejected. With
     * a server certificate from a key store, the OpenSSL based implementation
     * used to skip the CRL configuration entirely and accepted the revoked
     * certificate.
     */
    @Test
    public void testRevokedClientCertificateIsRejected() throws Exception {
        configureClient(CLIENT_REVOKED_PEM);

        startAndCheckConnector();

        ByteChunk res = null;
        try {
            res = getUrl("https://localhost:" + getPort() + "/");
        } catch (IOException expected) {
            // Expected. The TLS handshake failed as the client certificate has
            // been revoked.
        }
        Assert.assertNull("Revoked client certificate was accepted", res);
    }


    private void configureSslImplementation(Tomcat tomcat) {
        String protocol = tomcat.getConnector().getProtocolHandlerClassName();
        if (protocol.contains("Apr")) {
            // The APR/native connector always uses OpenSSL with PEM files and
            // the OpenSSL trust configuration
            Assume.assumeTrue("The APR/native connector only supports OpenSSL with PEM files",
                    useOpenSSL && useOpenSSLTrust && PEM.equals(serverCertificateSource));
            assumeTomcatNativeSupportsCrl();
            return;
        }

        if (useOpenSSL) {
            Assume.assumeTrue("Tomcat Native is not available", TesterSupport.isOpensslAvailable());
            StandardServer server = (StandardServer) tomcat.getServer();
            AprLifecycleListener listener = new AprLifecycleListener();
            listener.setSSLRandomSeed("/dev/urandom");
            server.addLifecycleListener(listener);
            assumeTomcatNativeSupportsCrl();
        }
        tomcat.getConnector().setAttribute("sslImplementationName", sslImplementationName);
    }


    /*
     * Tomcat Native versions before 1.2.22 crash the JVM on Connector start
     * when a certificate revocation file or path is configured for OpenSSL
     * (https://bz.apache.org/bugzilla/show_bug.cgi?id=63500) so CRL support
     * can only be tested with OpenSSL when a fixed version is available.
     */
    private static void assumeTomcatNativeSupportsCrl() {
        Assume.assumeTrue("Tomcat Native is not available", AprLifecycleListener.isAprAvailable());
        int version = Library.TCN_MAJOR_VERSION * 10000 + Library.TCN_MINOR_VERSION * 100 +
                Library.TCN_PATCH_VERSION;
        Assume.assumeTrue("Tomcat Native " + Library.TCN_MAJOR_VERSION + "." + Library.TCN_MINOR_VERSION +
                "." + Library.TCN_PATCH_VERSION + " crashes when a CRL is configured (BZ 63500)",
                version >= 10222);
    }


    private void startAndCheckConnector() throws Exception {
        Tomcat tomcat = getTomcatInstance();
        tomcat.start();
        Assert.assertEquals(LifecycleState.STARTED, tomcat.getConnector().getState());
        if (useOpenSSL) {
            // Ensure the OpenSSL context was successfully initialised
            Long openSslContext = tomcat.getConnector().findSslHostConfigs()[0].getOpenSslContext();
            Assert.assertNotNull(openSslContext);
            Assert.assertNotEquals(0, openSslContext.longValue());
        }
    }


    private static void configureClient(String clientPem) throws Exception {
        KeyStore keyStore = KeyStore.getInstance(KeyStore.getDefaultType());
        keyStore.load(null, null);
        keyStore.setKeyEntry("client", loadPrivateKey(clientPem), TesterSupport.JKS_PASS.toCharArray(),
                new Certificate[] { loadCertificate(clientPem) });
        KeyManagerFactory kmf = KeyManagerFactory.getInstance(KeyManagerFactory.getDefaultAlgorithm());
        kmf.init(keyStore, TesterSupport.JKS_PASS.toCharArray());

        SSLContext sc = SSLContext.getInstance("TLSv1.2");
        sc.init(kmf.getKeyManagers(), TesterSupport.getTrustManagers(), null);
        HttpsURLConnection.setDefaultSSLSocketFactory(sc.getSocketFactory());
    }


    /*
     * Reads the first certificate from the given PEM file.
     */
    private static X509Certificate loadCertificate(String path) throws Exception {
        CertificateFactory factory = CertificateFactory.getInstance("X.509");
        try (InputStream is = new FileInputStream(path)) {
            return (X509Certificate) factory.generateCertificate(is);
        }
    }


    /*
     * Reads the unencrypted PKCS#8 RSA private key from the given PEM file.
     */
    private static PrivateKey loadPrivateKey(String path) throws Exception {
        String begin = "-----BEGIN PRIVATE KEY-----";
        String end = "-----END PRIVATE KEY-----";
        String pem = new String(Files.readAllBytes(new File(path).toPath()), StandardCharsets.US_ASCII);
        int start = pem.indexOf(begin);
        int finish = pem.indexOf(end);
        Assert.assertTrue("No private key found in [" + path + "]", start > -1 && finish > start);
        String base64 = pem.substring(start + begin.length(), finish).replaceAll("\\s", "");
        return KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(Base64.decodeBase64(base64)));
    }
}
