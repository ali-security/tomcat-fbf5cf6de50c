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
package org.apache.catalina.webresources;

import java.io.File;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.FileAttribute;
import java.util.logging.Level;
import java.util.logging.Logger;

import org.junit.After;
import org.junit.Assert;
import org.junit.Assume;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.LifecycleException;
import org.apache.catalina.LifecycleState;
import org.apache.catalina.WebResource;
import org.apache.catalina.startup.ExpandWar;
import org.apache.tomcat.unittest.TesterLogValidationFilter;
import org.apache.tomcat.util.compat.JreCompat;
import org.apache.tomcat.util.compat.JrePlatform;
import org.apache.tomcat.util.compat.TesterCanonCaches;

/**
 * Tests the CVE-2024-56337 check in {@link DirResourceSet#initInternal()}.
 */
public class TestDirResourceSetCanonCaches {

    private static final String DISABLED =
            "Disabled the global canonical file name cache to protect against CVE-2024-56337";
    private static final String EXPOSED = "The WebResourceSet may be exposed to CVE-2024-56337.";

    private static final byte[] SECRET = "secret outside the resource set".getBytes(StandardCharsets.UTF_8);

    private final Logger logger = Logger.getLogger(DirResourceSet.class.getName());

    private File dir;


    @Before
    public void setUp() throws Exception {
        dir = Files.createTempDirectory("tomcat-canon-caches", new FileAttribute[0]).toFile();
    }


    @After
    public void tearDown() throws Exception {
        logger.setFilter(null);
        if (TesterCanonCaches.isCanonCachesFieldMutable()) {
            TesterCanonCaches.reset();
        }
        ExpandWar.delete(dir);
    }


    @Test
    public void testWritableResourceSetDisablesCanonCaches() throws Exception {
        Assume.assumeTrue(TesterCanonCaches.isCanonCachesFieldMutable());
        Assume.assumeFalse(TesterCanonCaches.isUseCanonCachesSetOnCommandLine());
        TesterCanonCaches.reset();

        TesterLogValidationFilter filter = new TesterLogValidationFilter(Level.WARNING, DISABLED, null);
        logger.setFilter(filter);

        // A read-only resource set is not exposed so the cache is left alone
        DirResourceSet readOnly = new DirResourceSet();
        readOnly.setRoot(new TesterWebResourceRoot());
        readOnly.setWebAppMount("/");
        readOnly.setBase(dir.getAbsolutePath());
        readOnly.setReadOnly(true);
        readOnly.start();
        Assert.assertEquals(LifecycleState.STARTED, readOnly.getState());
        Assert.assertTrue(TesterCanonCaches.isJvmCanonCachesEnabled());
        Assert.assertEquals(0, filter.getMessageCount());

        // A writable resource set (the default) is exposed so the cache is disabled
        DirResourceSet writable = new DirResourceSet(new TesterWebResourceRoot(), "/", dir.getAbsolutePath(), "/");
        Assert.assertEquals(LifecycleState.STARTED, writable.getState());
        Assert.assertFalse(TesterCanonCaches.isJvmCanonCachesEnabled());
        Assert.assertTrue(JreCompat.getInstance().isCanonCachesDisabled());
        Assert.assertEquals(1, filter.getMessageCount());

        // Once the cache is disabled, starting another writable resource set does not log again
        DirResourceSet writable2 = new DirResourceSet(new TesterWebResourceRoot(), "/", dir.getAbsolutePath(), "/");
        Assert.assertEquals(LifecycleState.STARTED, writable2.getState());
        Assert.assertEquals(1, filter.getMessageCount());
    }


    /*
     * CVE-2024-56337 relies on File.getCanonicalPath() returning a stale entry from the global canonical file name
     * cache, so that the checks in AbstractFileResourceSet.file() (case sensitivity, symbolic links, location under the
     * base) are made against the file system as it was before a concurrent write. On a case insensitive file system a
     * request for the missing "x.jsp" caches its canonical path, so once "x.Jsp" has been uploaded the stale entry
     * lets it be processed as the JSP "x.jsp". Not every test host has a case insensitive file system, so the same
     * stale entry mechanism is exercised by creating a symbolic link to a file outside the resource set after the
     * request for the missing resource, which those checks must also reject. The link is created with NIO, as
     * DirResourceSet.write() does, since java.io.File.delete() and renameTo() clear the cache.
     */
    @Test
    public void testStaleCanonicalPathNotUsedOnceWritableResourceSetStarts() throws Exception {
        Assume.assumeTrue(TesterCanonCaches.isCanonCachesFieldMutable());
        Assume.assumeFalse(TesterCanonCaches.isUseCanonCachesSetOnCommandLine());
        // Symbolic links
        Assume.assumeFalse(JrePlatform.IS_WINDOWS);
        TesterCanonCaches.reset();

        File outside = Files.createTempDirectory("tomcat-canon-caches-outside", new FileAttribute[0]).toFile();
        try {
            File secret = new File(outside, "secret.txt");
            Files.write(secret.toPath(), SECRET);

            DirResourceSet writable = new DirResourceSet(new TesterWebResourceRoot(), "/", dir.getAbsolutePath(), "/");
            Assert.assertEquals(LifecycleState.STARTED, writable.getState());

            // Request the missing resource so its canonical path is resolved (and cached if the cache is enabled)
            WebResource resource = writable.getResource("/victim.txt");
            Assert.assertFalse(resource.exists());

            // Concurrent write: the resource now exists as a symbolic link to a file outside of the resource set
            Files.createSymbolicLink(new File(dir, "victim.txt").toPath(), secret.toPath(), new FileAttribute[0]);

            // Linking is not allowed so the resource must not be found. A stale canonical path would make the
            // symbolic link pass the checks and expose the file outside the resource set.
            resource = writable.getResource("/victim.txt");
            Assert.assertFalse(resource.exists());
            Assert.assertNull(resource.getContent());
        } finally {
            ExpandWar.delete(outside);
        }
    }


    @Test
    public void testWritableResourceSetFailsIfCanonCachesCannotBeDisabled() throws Exception {
        Assume.assumeTrue(TesterCanonCaches.isCanonCachesFieldMutable());
        Assume.assumeFalse(TesterCanonCaches.isUseCanonCachesSetOnCommandLine());
        TesterCanonCaches.reset();
        TesterCanonCaches.makeFieldUnavailable();

        DirResourceSet writable = new DirResourceSet();
        writable.setRoot(new TesterWebResourceRoot());
        writable.setWebAppMount("/");
        writable.setBase(dir.getAbsolutePath());
        try {
            writable.start();
            Assert.fail("Expected start to fail when the canonical file name cache cannot be disabled");
        } catch (LifecycleException e) {
            Assert.assertTrue(e.getCause() instanceof IllegalStateException);
            Assert.assertTrue(e.getCause().getMessage().endsWith(EXPOSED));
        }

        Assert.assertEquals(LifecycleState.FAILED, writable.getState());
        Assert.assertTrue(TesterCanonCaches.isJvmCanonCachesEnabled());
        Assert.assertFalse(JreCompat.getInstance().isCanonCachesDisabled());
    }
}
