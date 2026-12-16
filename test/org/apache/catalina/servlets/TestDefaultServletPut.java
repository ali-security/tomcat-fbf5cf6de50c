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
package org.apache.catalina.servlets;

import java.io.File;
import java.io.OutputStream;
import java.net.Socket;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.util.Arrays;
import java.util.HashSet;
import java.util.Set;

import javax.servlet.ServletContext;
import javax.servlet.http.HttpServletResponse;

import org.junit.Assert;
import org.junit.Test;

import static org.apache.catalina.startup.SimpleHttpClient.CRLF;
import org.apache.catalina.Context;
import org.apache.catalina.Wrapper;
import org.apache.catalina.startup.SimpleHttpClient;
import org.apache.catalina.startup.Tomcat;
import org.apache.catalina.startup.TomcatBaseTest;
import org.apache.tomcat.util.buf.ByteChunk;

/**
 * Tests for partial PUT handling in the DefaultServlet (CVE-2025-24813). The
 * temporary file used to build the new content must not have a name derived
 * from the request path (which allowed an attacker to place content of their
 * choosing at a predictable location in the work directory, e.g. a file-based
 * session store) and must be removed once the request has been processed,
 * whether or not the request succeeded.
 */
public class TestDefaultServletPut extends TomcatBaseTest {

    private File docBase;
    private File tempDir;


    /*
     * A partial PUT for "/abc.session" used the predictable temporary file
     * "<work dir>/.abc.session" which was never removed while Tomcat was
     * running. With file based session persistence that file is loaded (and
     * deserialized) by a request with the session ID ".abc".
     */
    @Test
    public void testPartialPutDoesNotLeaveTempFile() throws Exception {
        startTomcat();
        Set<String> tempFilesBefore = listTempDir();

        String response = doPartialPut("/abc.session", "bytes 0-4/5", "abcde");
        Assert.assertTrue(response, response.startsWith("HTTP/1.1 201"));

        Assert.assertFalse("Partial PUT temporary file uses a name derived from the request path",
                new File(tempDir, ".abc.session").exists());
        Assert.assertEquals("Partial PUT temporary file was not removed",
                tempFilesBefore, listTempDir());

        ByteChunk out = new ByteChunk();
        int rc = getUrl("http://localhost:" + getPort() + "/abc.session", out, null);
        Assert.assertEquals(HttpServletResponse.SC_OK, rc);
        Assert.assertEquals("abcde", out.toString());
    }


    /*
     * The content of a file that already exists at the location derived from
     * the request path (e.g. one placed there by an attacker) must not be used
     * to build the new content of the resource.
     */
    @Test
    public void testPartialPutIgnoresPredictableTempFile() throws Exception {
        startTomcat();

        // The file the vulnerable implementation would have used
        File predictable = new File(tempDir, ".test.txt");
        byte[] attackerContent = "XXXXXXXXXX".getBytes(StandardCharsets.ISO_8859_1);
        Files.write(predictable.toPath(), attackerContent);

        String response = doPartialPut("/test.txt", "bytes 0-4/10", "abcde");
        Assert.assertTrue(response, response.startsWith("HTTP/1.1 201"));

        byte[] content = Files.readAllBytes(new File(docBase, "test.txt").toPath());
        Assert.assertEquals(10, content.length);
        Assert.assertArrayEquals("abcde".getBytes(StandardCharsets.ISO_8859_1),
                Arrays.copyOfRange(content, 0, 5));
        for (int i = 5; i < content.length; i++) {
            Assert.assertNotEquals("Content of the predictable temporary file was used",
                    'X', content[i]);
        }
        // The pre-existing file must not have been modified
        Assert.assertArrayEquals(attackerContent, Files.readAllBytes(predictable.toPath()));
    }


    /*
     * A partial PUT of an existing resource updates the specified range.
     */
    @Test
    public void testPartialPutUpdatesExistingResource() throws Exception {
        startTomcat();
        Files.write(new File(docBase, "test.txt").toPath(),
                "0123456789".getBytes(StandardCharsets.ISO_8859_1));
        Set<String> tempFilesBefore = listTempDir();

        String response = doPartialPut("/test.txt", "bytes 2-4/10", "abc");
        Assert.assertTrue(response, response.startsWith("HTTP/1.1 204"));

        Assert.assertEquals("01abc56789", new String(
                Files.readAllBytes(new File(docBase, "test.txt").toPath()),
                StandardCharsets.ISO_8859_1));
        Assert.assertEquals("Partial PUT temporary file was not removed",
                tempFilesBefore, listTempDir());
    }


    /*
     * The temporary file must be removed if reading the request body fails
     * part way through.
     */
    @Test
    public void testPartialPutFailureDoesNotLeaveTempFile() throws Exception {
        startTomcat();
        Set<String> tempFilesBefore = listTempDir();

        try (Socket socket = new Socket("localhost", getPort())) {
            OutputStream os = socket.getOutputStream();
            os.write(("PUT /fail.txt HTTP/1.1" + CRLF +
                    "Host: localhost" + CRLF +
                    "Content-Range: bytes 0-99/100" + CRLF +
                    "Content-Length: 100" + CRLF +
                    CRLF +
                    "0123456789").getBytes(StandardCharsets.ISO_8859_1));
            os.flush();

            // Wait for the server to create the temporary file
            long endTime = System.currentTimeMillis() + 10000;
            while (tempFilesBefore.equals(listTempDir()) &&
                    System.currentTimeMillis() < endTime) {
                Thread.sleep(50);
            }
            Assert.assertNotEquals("Partial PUT processing did not start",
                    tempFilesBefore, listTempDir());
        }
        // Closing the socket before the request body is complete fails the
        // partial PUT

        long endTime = System.currentTimeMillis() + 10000;
        while (!tempFilesBefore.equals(listTempDir()) &&
                System.currentTimeMillis() < endTime) {
            Thread.sleep(50);
        }
        Assert.assertEquals("Partial PUT temporary file was not removed after a failure",
                tempFilesBefore, listTempDir());
        Assert.assertFalse(new File(docBase, "fail.txt").exists());
    }


    private void startTomcat() throws Exception {
        Tomcat tomcat = getTomcatInstance();

        docBase = new File(getTemporaryDirectory(), "put-docbase");
        Assert.assertTrue(docBase.mkdirs() || docBase.isDirectory());
        addDeleteOnTearDown(docBase);

        Context ctxt = tomcat.addContext("", docBase.getAbsolutePath());
        Wrapper defaultServlet = Tomcat.addServlet(ctxt, "default",
                DefaultServlet.class.getName());
        defaultServlet.addInitParameter("readonly", "false");
        ctxt.addServletMappingDecoded("/", "default");

        tomcat.start();

        tempDir = (File) ctxt.getServletContext().getAttribute(ServletContext.TEMPDIR);
        Assert.assertNotNull(tempDir);
    }


    private Set<String> listTempDir() {
        Set<String> result = new HashSet<>();
        String[] names = tempDir.list();
        if (names != null) {
            result.addAll(Arrays.asList(names));
        }
        return result;
    }


    private String doPartialPut(String path, String contentRange, String body)
            throws Exception {
        PutClient client = new PutClient(getPort());
        client.setRequest(new String[] {
                "PUT " + path + " HTTP/1.1" + CRLF +
                "Host: localhost" + CRLF +
                "Connection: close" + CRLF +
                "Content-Range: " + contentRange + CRLF +
                "Content-Length: " + body.length() + CRLF +
                CRLF +
                body });
        client.connect();
        client.processRequest(false);
        client.disconnect();
        return client.getResponseLine();
    }


    private static class PutClient extends SimpleHttpClient {

        public PutClient(int port) {
            setPort(port);
        }

        @Override
        public boolean isResponseBodyOK() {
            return true;
        }
    }
}
