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
import java.net.SocketException;
import java.util.ArrayList;
import java.util.Collection;
import java.util.List;

import javax.net.ssl.SSLException;

import org.junit.Assert;
import org.junit.Assume;
import org.junit.Test;
import org.junit.runner.RunWith;
import org.junit.runners.Parameterized;
import org.junit.runners.Parameterized.Parameter;
import org.junit.runners.Parameterized.Parameters;

import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests that a CRL configured on a connector is processed consistently by every TLS implementation.
 * <p>
 * The server key for these tests always comes from a Java key store (see
 * {@link TesterSupport#initSsl(Tomcat, boolean)}). The OpenSSL based implementations used to configure the CRL only
 * when the certificate and key were supplied as PEM files, so with a key store the CRL was silently dropped and the
 * connector ran with no revocation checking at all. Every revoked client certificate was therefore accepted.
 * <p>
 * Note: the {@code empty-crl.pem} and {@code populated-crl.pem} files are issued by a later generation of the Apache
 * Tomcat test CA than the one held in this branch's test key stores ({@code ca.jks} / {@code ca-cert.pem}), and the CA
 * private key is not part of the source tree so they cannot be re-issued here. They are structurally valid CRLs and
 * load correctly, which is what the code under test checks, but they cannot be verified against this branch's CA (on
 * this branch the CRL issuer, {@code ST=DE, L=Wilmington}, does not even match the CA subject,
 * {@code ST=MA, L=Wakefield}). Asserting that a revoked client certificate is rejected is therefore not possible on
 * this branch (nor does this branch carry the revoked {@code user2-crl.jks} client key store) and the
 * {@code clientCertificateIsRevoked} dimension of the upstream test is omitted. Instead,
 * {@link #testCrlIsApplied()} relies on that mismatch: an implementation that applies the configured CRL cannot
 * validate the client certificate's revocation status and therefore rejects it, whereas one that ignores the CRL
 * accepts it.
 */
@RunWith(Parameterized.class)
public class TestCrlSupport extends TomcatBaseTest {

    @Parameters(name = "{0} with OpenSSL trust {2}, CRL {4}")
    public static Collection<Object[]> parameters() {
        List<Object[]> parameterSets = new ArrayList<>();
        for (Boolean crlIsPopulated : booleans) {
            parameterSets.add(new Object[] { "JSSE", Boolean.FALSE, Boolean.FALSE,
                    "org.apache.tomcat.util.net.jsse.JSSEImplementation", crlIsPopulated });
            parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.TRUE,
                    "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", crlIsPopulated });
            parameterSets.add(new Object[] { "OpenSSL", Boolean.TRUE, Boolean.FALSE,
                    "org.apache.tomcat.util.net.openssl.OpenSSLImplementation", crlIsPopulated });
            parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE, Boolean.TRUE,
                    "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation", crlIsPopulated });
            parameterSets.add(new Object[] { "OpenSSL-FFM", Boolean.TRUE, Boolean.FALSE,
                    "org.apache.tomcat.util.net.openssl.panama.OpenSSLImplementation", crlIsPopulated });
        }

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
    public boolean crlIsPopulated;


    @Override
    public void setUp() throws Exception {
        super.setUp();
        Tomcat tomcat = getTomcatInstance();
        TesterSupport.configureSSLImplementation(tomcat, sslImplementationName, useOpenSSL);
        TesterSupport.configureClientCertContext(tomcat, useOpenSSLTrust, TesterSupport.CLIENT_JKS);
        // Configure the CRL
        if (crlIsPopulated) {
            tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                    new File(TesterSupport.POPULATED_CRL).getAbsolutePath());
        } else {
            tomcat.getConnector().findSslHostConfigs()[0].setCertificateRevocationListFile(
                    new File(TesterSupport.EMPTY_CRL).getAbsolutePath());
        }
    }


    /*
     * A CRL that can be loaded, configured alongside a key store based server key, has to be accepted and the
     * connector must start. This is the control for testCrlIsApplied() below. It confirms that applying the CRL does
     * not prevent the connector from starting or from serving requests that do not require a client certificate.
     */
    @Test
    public void testValidCrlIsAccepted() throws Exception {
        TesterSupport.configureClientSsl();

        getTomcatInstance().start();

        // Unprotected resource. No client certificate is required to access it.
        ByteChunk res = getUrl("https://localhost:" + getPort() + "/unprotected");
        Assert.assertEquals("OK", res.toString());
    }


    /*
     * The CRL configured on the connector has to be applied to client certificate validation even though the server
     * key comes from a Java key store. If the CRL is silently dropped, revocation is never checked and every revoked
     * client certificate is accepted.
     *
     * The CRLs used here cannot be verified against this branch's test CA (see the class Javadoc), so an
     * implementation that actually applies the CRL has to reject the client certificate. Without the fix, the
     * OpenSSL implementation with OpenSSL trust never reads the CRL and accepts the client certificate.
     */
    @Test
    public void testCrlIsApplied() throws Exception {
        /*
         * The FFM verify callback deliberately treats X509_V_ERR_UNABLE_TO_GET_CRL as non-fatal. With OpenSSL trust,
         * OpenSSL finds no CRL for this branch's CA (the CRL issuer differs, see the class Javadoc), so the FFM
         * implementation accepts the client certificate whether or not the CRL was applied and this check cannot
         * observe the difference. The CRL must be issued by the test CA for that combination to be meaningful.
         */
        Assume.assumeFalse("CRL fixtures are not issued by this branch's test CA and FFM soft-fails a missing CRL",
                "OpenSSL-FFM".equals(connectorName) && useOpenSSLTrust);

        TesterSupport.configureClientSsl(false, TesterSupport.CLIENT_JKS);

        getTomcatInstance().start();

        // Protected resource. A valid client certificate is required to access it.
        String body;
        try {
            ByteChunk res = getUrl("https://localhost:" + getPort() + "/protected");
            body = res.toString();
        } catch (SSLException | SocketException e) {
            // May be observed when the client certificate is rejected
            body = "FAILED";
        }

        Assert.assertFalse("Client certificate accepted without applying the configured CRL: " + body,
                body.startsWith("OK-"));
    }
}
