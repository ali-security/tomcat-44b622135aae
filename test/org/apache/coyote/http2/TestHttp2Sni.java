/*
 *  Licensed to the Apache Software Foundation (ASF) under one or more
 *  contributor license agreements.  See the NOTICE file distributed with
 *  this work for additional information regarding copyright ownership.
 *  The ASF licenses this file to You under the Apache License, Version 2.0
 *  (the "License"); you may not use this file except in compliance with
 *  the License.  You may obtain a copy of the License at
 *
 *      http://www.apache.org/licenses/LICENSE-2.0
 *
 *  Unless required by applicable law or agreed to in writing, software
 *  distributed under the License is distributed on an "AS IS" BASIS,
 *  WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 *  See the License for the specific language governing permissions and
 *  limitations under the License.
 */
package org.apache.coyote.http2;

import java.io.File;
import java.nio.ByteBuffer;
import java.util.ArrayList;
import java.util.List;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.startup.Tomcat;
import org.apache.tomcat.util.net.SSLHostConfig;
import org.apache.tomcat.util.net.SSLHostConfigCertificate;
import org.apache.tomcat.util.net.SSLHostConfigCertificate.Type;
import org.apache.tomcat.util.net.TesterSupport;

/**
 * The HTTP/2 half of the strict SNI checks. A client that completes the TLS handshake for one virtual host must not be
 * able to have the request processed as if it had been made to a different virtual host by providing a different name
 * in the <code>:authority</code> pseudo header or the <code>host</code> header.
 */
public class TestHttp2Sni extends Http2TestBase {

    /*
     * TLS handshake for [localhost] then a request for [foobar] via the :authority pseudo header. Both host names have
     * their own SSLHostConfig so the request must be rejected.
     */
    @Test
    public void testAuthorityDoesNotMatchSni() throws Exception {
        doSniConnect("localhost", true, null);

        sendGetRequestWithAuthority(3, "foobar");

        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("0-Goaway-[1]-[9]"));
    }


    /*
     * As above but using the host header rather than the :authority pseudo header.
     */
    @Test
    public void testHostHeaderDoesNotMatchSni() throws Exception {
        doSniConnect("localhost", true, null);

        List<Header> headers = new ArrayList<>(4);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "https"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header("host", "foobar"));

        sendGetRequest(3, headers);

        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("0-Goaway-[1]-[9]"));
    }


    /*
     * Host names are case insensitive. With the default SSLHostConfig being the one associated with the SNI host name,
     * a mixed case form of a host name that has its own SSLHostConfig must still be rejected.
     */
    @Test
    public void testAuthorityDoesNotMatchSniMixedCase() throws Exception {
        doSniConnect("localhost", true, "localhost");

        sendGetRequestWithAuthority(3, "FooBar");

        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("0-Goaway-[1]-[9]"));
    }


    /*
     * With the default SSLHostConfig being the one associated with the SNI host name, the absolute (trailing period)
     * form of a host name that has its own SSLHostConfig must still be rejected.
     */
    @Test
    public void testAuthorityDoesNotMatchSniTrailingPeriod() throws Exception {
        doSniConnect("localhost", true, "localhost");

        sendGetRequestWithAuthority(3, "foobar.");

        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("0-Goaway-[1]-[9]"));
    }


    /*
     * The host name in the request matches the host name used for the TLS handshake so the request is processed as
     * normal.
     */
    @Test
    public void testAuthorityMatchesSni() throws Exception {
        doSniConnect("localhost", true, null);

        sendGetRequestWithAuthority(3, "localhost:" + getPort());

        parser.readFrame();
        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("3-HeadersStart\n3-Header-[:status]-[200]"));
    }


    /*
     * The mixed case, absolute form of the host name used for the TLS handshake is processed as normal.
     */
    @Test
    public void testAuthorityMatchesSniMixedCaseTrailingPeriod() throws Exception {
        doSniConnect("localhost", true, null);

        sendGetRequestWithAuthority(3, "LocalHost.:" + getPort());

        parser.readFrame();
        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("3-HeadersStart\n3-Header-[:status]-[200]"));
    }


    /*
     * With strictSni disabled the mismatch is not checked and the request is processed.
     */
    @Test
    public void testAuthorityDoesNotMatchSniNotStrict() throws Exception {
        doSniConnect("localhost", false, null);

        sendGetRequestWithAuthority(3, "foobar");

        parser.readFrame();
        parser.readFrame();

        String trace = output.getTrace();
        Assert.assertTrue(trace, trace.contains("3-HeadersStart\n3-Header-[:status]-[200]"));
    }


    private void sendGetRequestWithAuthority(int streamId, String authority) throws Exception {
        List<Header> headers = new ArrayList<>(4);
        headers.add(new Header(":method", "GET"));
        headers.add(new Header(":scheme", "https"));
        headers.add(new Header(":path", "/simple"));
        headers.add(new Header(":authority", authority));

        sendGetRequest(streamId, headers);
    }


    private void sendGetRequest(int streamId, List<Header> headers) throws Exception {
        byte[] headersFrameHeader = new byte[9];
        ByteBuffer headersPayload = ByteBuffer.allocate(128);

        buildGetRequest(headersFrameHeader, headersPayload, null, headers, streamId);

        writeFrame(headersFrameHeader, headersPayload);
    }


    private void doSniConnect(String sniHostName, boolean strictSni, String defaultSSLHostConfigName)
            throws Exception {
        enableHttp2(200, true);

        Tomcat tomcat = getTomcatInstance();
        Assert.assertTrue(tomcat.getConnector().setProperty("strictSni", Boolean.toString(strictSni)));

        // Each of these host names has its own SSLHostConfig
        addSslHostConfig(tomcat, "localhost");
        addSslHostConfig(tomcat, "foobar");

        if (defaultSSLHostConfigName != null) {
            Assert.assertTrue(
                    tomcat.getConnector().setProperty("defaultSSLHostConfigName", defaultSSLHostConfigName));
        }

        configureAndStartWebApplication();

        openClientConnection(true, true, sniHostName);
        doHttpUpgrade();
        sendClientPreface();
        validateHttp2InitialResponse();
    }


    private static void addSslHostConfig(Tomcat tomcat, String hostName) {
        SSLHostConfig sslHostConfig = new SSLHostConfig();
        SSLHostConfigCertificate certificate = new SSLHostConfigCertificate(sslHostConfig, Type.UNDEFINED);
        sslHostConfig.addCertificate(certificate);
        certificate.setCertificateKeystoreFile(new File(TesterSupport.LOCALHOST_RSA_JKS).getAbsolutePath());
        certificate.setCertificateKeystorePassword(TesterSupport.JKS_PASS);
        sslHostConfig.setHostName(hostName);
        tomcat.getConnector().addSslHostConfig(sslHostConfig);
    }
}
