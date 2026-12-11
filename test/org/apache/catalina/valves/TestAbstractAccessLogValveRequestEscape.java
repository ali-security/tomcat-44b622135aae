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
package org.apache.catalina.valves;

import java.io.CharArrayWriter;

import org.junit.Assert;
import org.junit.Test;

import org.apache.catalina.connector.Request;

/**
 * Checks that the request URI and query string are escaped when written to
 * the access log by %r, %q and %U.
 */
public class TestAbstractAccessLogValveRequestEscape {

    private static final String URI = "/a\"b\\c\nd";
    private static final String URI_ESCAPED = "/a\\\"b\\\\c\\nd";
    private static final String QUERY = "x=\"y\"&z=" + (char) 1;
    private static final String QUERY_ESCAPED = "x=\\\"y\\\"&z=\\u0001";


    private static Request createRequest(String uri, String query) {
        org.apache.coyote.Request coyoteRequest = new org.apache.coyote.Request();
        coyoteRequest.setMethod("GET");
        coyoteRequest.protocol().setString("HTTP/1.1");
        coyoteRequest.requestURI().setString(uri);
        if (query != null) {
            coyoteRequest.queryString().setString(query);
        }
        Request request = new Request(null);
        request.setCoyoteRequest(coyoteRequest);
        return request;
    }


    private static String log(AbstractAccessLogValve.AccessLogElement element, Request request) {
        CharArrayWriter buf = new CharArrayWriter();
        element.addElement(buf, request, null, 0);
        return buf.toString();
    }


    @Test
    public void testRequestLineEscaped() {
        Request request = createRequest(URI, QUERY);
        Assert.assertEquals("GET " + URI_ESCAPED + "?" + QUERY_ESCAPED + " HTTP/1.1",
                log(new AbstractAccessLogValve.RequestElement(), request));
    }


    @Test
    public void testRequestLineEmptyQuery() {
        Request request = createRequest("/foo", "");
        Assert.assertEquals("GET /foo? HTTP/1.1", log(new AbstractAccessLogValve.RequestElement(), request));
    }


    @Test
    public void testQueryEscaped() {
        Request request = createRequest("/foo", QUERY);
        Assert.assertEquals("?" + QUERY_ESCAPED, log(new AbstractAccessLogValve.QueryElement(), request));
    }


    @Test
    public void testRequestURIEscaped() {
        Request request = createRequest(URI, null);
        Assert.assertEquals(URI_ESCAPED, log(new AbstractAccessLogValve.RequestURIElement(), request));
    }
}
