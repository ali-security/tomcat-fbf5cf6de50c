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

import java.io.ByteArrayInputStream;
import java.io.File;
import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.attribute.FileAttribute;
import java.util.concurrent.Callable;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import java.util.concurrent.Future;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

import org.junit.After;
import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.WebResource;
import org.apache.catalina.WebResourceLockSet.ResourceLock;
import org.apache.catalina.startup.ExpandWar;

/**
 * Tests for the locking that protects against concurrent reads and writes of
 * the same resource (CVE-2024-50379). Without the locking, a read (e.g. a GET
 * or a JSP compilation) that runs concurrently with a write (e.g. a PUT via the
 * DefaultServlet) for the same resource can observe a partially written file.
 * On a case insensitive file system an upload of "x.Jsp" could then be
 * processed as the JSP "x.jsp".
 */
public class TestDirResourceSetLocking {

    private static final byte[] CONTENT =
            "<% out.print(\"CVE-2024-50379\"); %>".getBytes(StandardCharsets.UTF_8);

    private File tempDir;
    private DirResourceSet dirResourceSet;
    private ExecutorService executor;


    @Before
    public void setUp() throws IOException {
        tempDir = Files.createTempDirectory("test", new FileAttribute[0]).toFile();
        TesterWebResourceRoot root = new TesterWebResourceRoot();
        dirResourceSet = new DirResourceSet(root, "/", tempDir.getAbsolutePath(), "/");
        dirResourceSet.setReadOnly(false);
        root.setMainResources(dirResourceSet);
        executor = Executors.newSingleThreadExecutor();
    }


    @After
    public void tearDown() {
        executor.shutdownNow();
        ExpandWar.delete(tempDir);
    }


    /*
     * A read of a resource must wait for an in progress write of the same
     * resource to complete so it never sees a partially written resource.
     */
    @Test
    public void testReadWaitsForInProgressWrite() throws Exception {
        // A write (e.g. HTTP PUT) is in progress for the resource
        ResourceLock lock = dirResourceSet.lockForWrite("/test.jsp");
        Future<WebResource> read;
        try {
            read = executor.submit(new Callable<WebResource>() {
                @Override
                public WebResource call() {
                    return dirResourceSet.getResource("/test.jsp");
                }
            });
            assertBlocked(read);
            Files.write(new File(tempDir, "test.jsp").toPath(), CONTENT);
        } finally {
            dirResourceSet.unlockForWrite(lock);
        }

        // Once the write has completed the read sees the complete resource
        WebResource resource = read.get(10, TimeUnit.SECONDS);
        Assert.assertTrue(resource.exists());
        Assert.assertTrue(resource.isFile());
        Assert.assertEquals(CONTENT.length, resource.getContentLength());
    }


    /*
     * A write of a resource must wait for an in progress read of the same
     * resource to complete.
     */
    @Test
    public void testWriteWaitsForInProgressRead() throws Exception {
        // A read (e.g. HTTP GET) is in progress for the resource
        ResourceLock lock = dirResourceSet.lockForRead("/test.jsp");
        Future<Boolean> write;
        try {
            write = executor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return Boolean.valueOf(dirResourceSet.write("/test.jsp",
                            new ByteArrayInputStream(CONTENT), true));
                }
            });
            assertBlocked(write);
            Assert.assertFalse(new File(tempDir, "test.jsp").exists());
        } finally {
            dirResourceSet.unlockForRead(lock);
        }

        Assert.assertTrue(write.get(10, TimeUnit.SECONDS).booleanValue());
        Assert.assertEquals(CONTENT.length, new File(tempDir, "test.jsp").length());
    }


    /*
     * A delete of a resource must wait for an in progress read of the same
     * resource to complete.
     */
    @Test
    public void testDeleteWaitsForInProgressRead() throws Exception {
        Files.write(new File(tempDir, "test.jsp").toPath(), CONTENT);
        final WebResource resource = dirResourceSet.getResource("/test.jsp");
        Assert.assertTrue(resource.exists());

        // A read (e.g. HTTP GET) is in progress for the resource
        ResourceLock lock = dirResourceSet.lockForRead("/test.jsp");
        Future<Boolean> delete;
        try {
            delete = executor.submit(new Callable<Boolean>() {
                @Override
                public Boolean call() {
                    return Boolean.valueOf(resource.delete());
                }
            });
            assertBlocked(delete);
            Assert.assertTrue(new File(tempDir, "test.jsp").exists());
        } finally {
            dirResourceSet.unlockForRead(lock);
        }

        Assert.assertTrue(delete.get(10, TimeUnit.SECONDS).booleanValue());
        Assert.assertFalse(new File(tempDir, "test.jsp").exists());
    }


    /*
     * Different paths that refer to the same resource must use the same lock.
     */
    @Test
    public void testNonNormalizedPathUsesSameLock() throws Exception {
        ResourceLock lock = dirResourceSet.lockForWrite("/foo/../test.jsp");
        Future<Void> read;
        try {
            read = submitReadLock("/test.jsp");
            assertBlocked(read);
        } finally {
            dirResourceSet.unlockForWrite(lock);
        }
        read.get(10, TimeUnit.SECONDS);
    }


    /*
     * On a case insensitive file system "/test.Jsp" and "/test.jsp" are the
     * same file so they must use the same lock. Otherwise a write of
     * "/test.Jsp" (e.g. a PUT that is not mapped to the JSP servlet) is not
     * protected against a concurrent read of "/test.jsp" (e.g. JSP
     * compilation).
     *
     * Whether a DirResourceSet is case sensitive cannot be determined reliably
     * (see DirResourceSet.getLockKey()), so the lock key is always case folded
     * and paths that differ only in case share a lock on any file system.
     */
    @Test
    public void testCaseInsensitiveFileSystemUsesSameLock() throws Exception {
        ResourceLock lock = dirResourceSet.lockForWrite("/test.Jsp");
        Future<Void> read;
        try {
            read = submitReadLock("/test.jsp");
            assertBlocked(read);
        } finally {
            dirResourceSet.unlockForWrite(lock);
        }
        read.get(10, TimeUnit.SECONDS);
    }


    /*
     * The case folding of the lock key is the part that matters for
     * CVE-2024-50379 / CVE-2024-56337. Building the key is pure string
     * manipulation and does not touch the file system, so this is
     * deterministic on any host.
     */
    @Test
    public void testLockKeyIsCaseFoldedOnAnyFileSystem() throws Exception {
        // The key is normalized *and* lower cased.
        ResourceLock lock1 = dirResourceSet.lockForRead("/sub/../MiXeD.JSP");
        ResourceLock lock2 = dirResourceSet.lockForRead("/mixed.jsp");
        try {
            Assert.assertEquals("/mixed.jsp", lock1.key);
            Assert.assertSame("Paths differing only in case must share a ResourceLock", lock1, lock2);
        } finally {
            dirResourceSet.unlockForRead(lock2);
            dirResourceSet.unlockForRead(lock1);
        }
    }


    /*
     * Locks must be released once no longer in use.
     */
    @Test
    public void testLocksAreReleased() throws Exception {
        ResourceLock lock1 = dirResourceSet.lockForRead("/test.jsp");
        ResourceLock lock2 = dirResourceSet.lockForRead("/test.jsp");
        Assert.assertSame(lock1, lock2);
        Assert.assertEquals(2, lock1.count.get());
        dirResourceSet.unlockForRead(lock1);
        dirResourceSet.unlockForRead(lock2);
        Assert.assertEquals(0, lock1.count.get());

        // A write lock must be available immediately
        Future<Void> write = executor.submit(new Callable<Void>() {
            @Override
            public Void call() {
                ResourceLock lock = dirResourceSet.lockForWrite("/test.jsp");
                dirResourceSet.unlockForWrite(lock);
                return null;
            }
        });
        write.get(10, TimeUnit.SECONDS);
    }


    private Future<Void> submitReadLock(final String path) {
        return executor.submit(new Callable<Void>() {
            @Override
            public Void call() {
                ResourceLock lock = dirResourceSet.lockForRead(path);
                dirResourceSet.unlockForRead(lock);
                return null;
            }
        });
    }


    private static void assertBlocked(Future<?> future) throws Exception {
        try {
            future.get(500, TimeUnit.MILLISECONDS);
            Assert.fail("Operation completed while a conflicting lock was held");
        } catch (TimeoutException expected) {
            // Expected - the operation is waiting for the lock
        }
    }
}
