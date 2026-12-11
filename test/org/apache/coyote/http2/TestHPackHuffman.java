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

import org.apache.tomcat.util.http.parser.HttpParser;


public class TestHPackHuffman {

    /*
     * HPackHuffman.encode() refuses to Huffman encode anything that would grow so short inputs silently fall back to a
     * string literal and never reach the Huffman decoder. Padding the code point under test with a run of 'a' (a valid
     * token character and a valid field-vchar with a 5 bit Huffman code) keeps the encoded form shorter than the input
     * for every code point in the range 0 to 255 inclusive.
     */
    private static final String PAD = "aaaaaaaaaaaa";

    /*
     * This specific String exposed an edge case that triggered an unexpected HPACK parsing failure.
     */
    @Test
    public void testValueLeftBrace() throws Exception {
        ByteBuffer buf = ByteBuffer.allocate(10);
        String data = "x-value{";
        HPackHuffman.encode(buf, data, false);

        buf.flip();
        // Remove the header byte (in Tomcat this is parsed before the bytes are passed to the HPACK decoder)
        buf.get();

        StringBuilder target = new StringBuilder();
        HPackHuffman.decode(buf, buf.remaining(), target, false);

        Assert.assertEquals("Value changed after encode/decode roundtrip", data, target.toString());
    }


    /*
     * The 3 argument decode() is retained for binary compatibility. It must behave as if a field value is being decoded.
     */
    @Test
    public void testLegacyDecodeSignature() throws Exception {
        String data = PAD + "x-value";
        ByteBuffer encoded = encode(data);
        StringBuilder target = new StringBuilder();
        HPackHuffman.decode(encoded, encoded.remaining(), target);
        Assert.assertEquals(data, target.toString());
    }


    @Test
    public void testFieldNameFullRange() throws Exception {
        for (int i = 0; i < 256; i++) {
            char c = (char) i;
            // HTTP/2 field names must be tokens and must be lower case
            boolean valid = HttpParser.isToken(c) && !Character.isUpperCase(c);
            doTest(c + PAD, true, valid);
            doTest(PAD + c + PAD, true, valid);
            doTest(PAD + c, true, valid);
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
            doTest(c + PAD, false, HttpParser.isFieldVChar(c));
            doTest(PAD + c + PAD, false, HttpParser.isFieldContent(c));
            doTest(PAD + c, false, HttpParser.isFieldVChar(c));
        }
    }


    private void doTest(String input, boolean isFieldName, boolean valid) throws Exception {
        String message = "Unexpected result for " + (isFieldName ? "field name" : "field value") + " [" +
                TestHpackDecoder.escape(input) + "]";
        ByteBuffer encoded = encode(input);
        StringBuilder target = new StringBuilder();
        try {
            HPackHuffman.decode(encoded, encoded.remaining(), target, isFieldName);
            Assert.assertTrue(message, valid);
            Assert.assertEquals(message, input, target.toString());
        } catch (IllegalArgumentException iae) {
            Assert.assertFalse(message + ": " + iae.getMessage(), valid);
        }
    }


    /**
     * Huffman encodes the given String and returns a buffer positioned at the first byte of the encoded data (i.e. with
     * the HPACK string literal header byte already consumed).
     */
    private static ByteBuffer encode(String input) {
        ByteBuffer buf = ByteBuffer.allocate(input.length() * 4 + 16);
        Assert.assertTrue("[" + TestHpackDecoder.escape(input) + "] was not Huffman encoded",
                HPackHuffman.encode(buf, input, false));
        buf.flip();
        // Remove the header byte (in Tomcat this is parsed before the bytes are passed to the HPACK decoder)
        buf.get();
        return buf;
    }
}
