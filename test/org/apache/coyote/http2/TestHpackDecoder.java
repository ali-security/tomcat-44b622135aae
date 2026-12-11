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

import java.nio.ByteBuffer;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.http.MimeHeaders;
import org.apache.tomcat.util.http.parser.HttpParser;

/**
 * Unit tests for the syntax validation of HPACK field names and field values that are transmitted as (non-Huffman)
 * string literals. These tests exercise the same code paths as {@code TestHttp2Section_8_2} but without the cost of
 * starting a Tomcat instance for every code point, so every code point in the range 0 to 255 inclusive can be tested in
 * every position.
 */
public class TestHpackDecoder {

    @Test
    public void testFieldNameFullRange() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            // HTTP/2 field names must be tokens and must be lower case
            boolean valid = HttpParser.isToken(c) && !Character.isUpperCase(c);
            doTestFieldName(c + "x-t", valid);
            doTestFieldName("x-" + c + "t", valid);
            doTestFieldName("x-t" + c, valid);
            doTestFieldName("" + c, valid);
        }
    }


    @Test
    public void testFieldValueFullRange() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            /*
             * field-value = field-content, where field-content = field-vchar [ 1*( SP / HTAB / field-vchar )
             * field-vchar ] so the first and last characters must be field-vchar and any character in between may
             * additionally be SP or HTAB.
             */
            doTestFieldValue(c + "x-v", HttpParser.isFieldVChar(c));
            doTestFieldValue("x-" + c + "v", HttpParser.isFieldContent(c));
            doTestFieldValue("x-v" + c, HttpParser.isFieldVChar(c));
            doTestFieldValue("" + c, HttpParser.isFieldVChar(c));
        }
    }


    /*
     * The bytes of a string literal are unsigned. If they are sign extended when widened to a char then obs-text
     * (0x80 to 0xFF) is both corrupted and - since the resulting char is outside the range of the lookup tables -
     * incorrectly rejected as invalid.
     */
    @Test
    public void testObsTextFieldValueNotSignExtended() throws Exception {
        // A single 0xE9 value byte must decode to U+00E9 and not to U+FFE9
        String eacute = String.valueOf((char) 0xE9);
        MimeHeaders headers = decode(buildLiteralHeader("x-test", eacute));
        Assert.assertEquals(eacute, headers.getHeader("x-test"));

        String yumlaut = "a" + (char) 0xFF + "b";
        headers = decode(buildLiteralHeader("x-test", yumlaut));
        Assert.assertEquals(yumlaut, headers.getHeader("x-test"));
    }


    @Test
    public void testValidFieldNameAndValueRoundTrip() throws Exception {
        MimeHeaders headers = decode(buildLiteralHeader("x-test", "x-value"));
        Assert.assertEquals("x-value", headers.getHeader("x-test"));
    }


    private void doTestFieldName(String fieldName, boolean valid) throws Exception {
        doTest(fieldName, "x-value", valid, "field name");
    }


    private void doTestFieldValue(String fieldValue, boolean valid) throws Exception {
        doTest("x-test", fieldValue, valid, "field value");
    }


    private void doTest(String fieldName, String fieldValue, boolean valid, String type) throws Exception {
        String message = "Unexpected result for " + type + " with field name [" + escape(fieldName) +
                "] and field value [" + escape(fieldValue) + "]";
        try {
            MimeHeaders headers = decode(buildLiteralHeader(fieldName, fieldValue));
            Assert.assertTrue(message, valid);
            Assert.assertEquals(message, fieldValue, headers.getHeader(fieldName));
        } catch (IllegalArgumentException iae) {
            Assert.assertFalse(message + ": " + iae.getMessage(), valid);
        }
    }


    private static MimeHeaders decode(ByteBuffer buffer) throws HpackException {
        MimeHeaders headers = new MimeHeaders();
        HpackDecoder decoder = new HpackDecoder();
        decoder.setHeaderEmitter(new HeadersListener(headers));
        decoder.decode(buffer);
        return headers;
    }


    /*
     * Builds an HPACK "Literal Header Field without Indexing - New Name" representation (RFC 7541, section 6.2.2) using
     * string literals that are not Huffman encoded. The header block is built by hand rather than via HpackEncoder so
     * that arbitrary (including invalid) bytes can be injected.
     */
    private static ByteBuffer buildLiteralHeader(String fieldName, String fieldValue) {
        ByteBuffer result = ByteBuffer.allocate(fieldName.length() + fieldValue.length() + 3);
        // Literal Header Field without Indexing - New Name
        result.put((byte) 0x00);
        putStringLiteral(result, fieldName);
        putStringLiteral(result, fieldValue);
        result.flip();
        return result;
    }


    private static void putStringLiteral(ByteBuffer buffer, String value) {
        // Huffman flag not set plus a 7-bit length. Test values are always shorter than 127 characters.
        buffer.put((byte) value.length());
        for (int i = 0; i < value.length(); i++) {
            buffer.put((byte) value.charAt(i));
        }
    }


    /*
     * Ant's JUnit XML report is not valid XML if it contains raw control characters so never include the raw code point
     * under test in an assertion message.
     */
    static String escape(String input) {
        StringBuilder sb = new StringBuilder(input.length());
        for (int i = 0; i < input.length(); i++) {
            char c = input.charAt(i);
            if (c > 32 && c < 127) {
                sb.append(c);
            } else {
                sb.append("\\u");
                String hex = Integer.toHexString(c);
                for (int j = hex.length(); j < 4; j++) {
                    sb.append('0');
                }
                sb.append(hex);
            }
        }
        return sb.toString();
    }


    private static class HeadersListener implements HpackDecoder.HeaderEmitter {
        private final MimeHeaders headers;

        HeadersListener(MimeHeaders headers) {
            this.headers = headers;
        }

        @Override
        public void emitHeader(String name, String value) {
            headers.setValue(name).setString(value);
        }

        @Override
        public void setHeaderException(StreamException streamException) {
            // NO-OP
        }

        @Override
        public void validateHeaders() throws StreamException {
            // NO-OP
        }
    }
}
