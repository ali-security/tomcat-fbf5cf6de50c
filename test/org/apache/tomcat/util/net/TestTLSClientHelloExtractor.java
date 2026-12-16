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
package org.apache.tomcat.util.net;

import java.io.IOException;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.TLSClientHelloExtractor.ExtractorResult;

public class TestTLSClientHelloExtractor {

    @Test
    public void testInputNeedRead01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);
        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed01() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test(expected=IOException.class)
    public void testInputMalformed02() throws IOException {
        ByteBuffer testInput = ByteBuffer.allocate(1024);

        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length 4
        testInput.put((byte) 0);
        testInput.put((byte) 4);
        // Type 1 (client hello)
        testInput.put((byte) 1);
        // Client hello size 0 (correct, but not legal)
        testInput.put((byte) 0);
        testInput.put((byte) 0);
        testInput.put((byte) 0);

        doTestInputNeedRead(testInput);
    }


    @Test
    public void testSniHostNameLowerCase() throws IOException {
        TLSClientHelloExtractor extractor =
                new TLSClientHelloExtractor(createClientHello("LocalHost"));
        Assert.assertEquals(ExtractorResult.COMPLETE, extractor.getResult());
        // Host names are case insensitive and SSLHostConfig lookups are made
        // in lower case so the SNI host name must be lower case too
        Assert.assertEquals("localhost", extractor.getSNIValue());
    }


    @Test(expected=IOException.class)
    public void testSniHostNameTrailingPeriod() throws IOException {
        // RFC 6066 does not permit a trailing period in the SNI host name
        new TLSClientHelloExtractor(createClientHello("localhost."));
    }


    private static ByteBuffer createClientHello(String sniHostName) {
        byte[] hostName = sniHostName.getBytes(StandardCharsets.US_ASCII);
        // Server name list length, name type, name length, name
        int sniDataLength = 2 + 1 + 2 + hostName.length;
        // Extension type, extension data length, extension data
        int extensionsLength = 2 + 2 + sniDataLength;
        // Version, random, session ID, cipher suites, compression methods,
        // extensions
        int clientHelloLength = 2 + 32 + 1 + 2 + 2 + 1 + 1 + 2 + extensionsLength;

        ByteBuffer testInput = ByteBuffer.allocate(1024);
        // TLS handshake
        testInput.put((byte) 22);
        // TLS 1.0
        testInput.put((byte) 3);
        testInput.put((byte) 1);
        // Record length
        testInput.putShort((short) (4 + clientHelloLength));
        // Type 1 (client hello) and the three byte client hello size
        testInput.put((byte) 1);
        testInput.put((byte) 0);
        testInput.putShort((short) clientHelloLength);
        // TLS 1.2
        testInput.put((byte) 3);
        testInput.put((byte) 3);
        // Random
        testInput.put(new byte[32]);
        // No session ID
        testInput.put((byte) 0);
        // One cipher suite - TLS_RSA_WITH_AES_128_CBC_SHA
        testInput.putShort((short) 2);
        testInput.putShort((short) 0x002f);
        // One compression method - null
        testInput.put((byte) 1);
        testInput.put((byte) 0);
        // Extensions
        testInput.putShort((short) extensionsLength);
        // Server name extension
        testInput.putShort((short) 0);
        testInput.putShort((short) sniDataLength);
        testInput.putShort((short) (1 + 2 + hostName.length));
        // Host name type
        testInput.put((byte) 0);
        testInput.putShort((short) hostName.length);
        testInput.put(hostName);

        return testInput;
    }


    public void doTestInputMalformed(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        extractor.getResult();
    }


    public void doTestInputNeedRead(ByteBuffer input) throws IOException {
        TLSClientHelloExtractor extractor = new TLSClientHelloExtractor(input);
        // Expect this to fail
        ExtractorResult result = extractor.getResult();
        Assert.assertEquals(ExtractorResult.NEED_READ, result);
    }
}
