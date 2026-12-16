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
package org.apache.catalina.session;

import java.io.File;
import java.nio.file.Files;

import org.junit.Assert;
import org.junit.Before;
import org.junit.Test;

import org.apache.catalina.Context;
import org.apache.catalina.Host;
import org.apache.catalina.Session;
import org.apache.catalina.startup.LoggingBaseTest;
import org.apache.tomcat.unittest.TesterContext;
import org.apache.tomcat.unittest.TesterHost;

/**
 * Session IDs used to look up persisted sessions must not be able to address
 * files outside of the configured storage directory.
 */
public class TestFileStore extends LoggingBaseTest {

    private static final String FILE_EXT = ".session";

    private File baseDir;
    private File storeDir;
    // Shares its name prefix with the storage directory
    private File siblingDir;
    private PersistentManager manager;
    private FileStore store;


    @Before
    @Override
    public void setUp() throws Exception {
        super.setUp();

        baseDir = new File(getTemporaryDirectory(), "filestore");
        storeDir = new File(baseDir, "store");
        siblingDir = new File(baseDir, "store-other");
        Assert.assertTrue(storeDir.mkdirs());
        Assert.assertTrue(siblingDir.mkdirs());

        manager = new PersistentManager();
        store = new FileStore();
        store.setDirectory(storeDir.getAbsolutePath());
        manager.setStore(store);

        Host host = new TesterHost();
        Context context = new TesterContext();
        context.setParent(host);
        manager.setContext(context);

        manager.start();
    }


    @Test
    public void testSaveLoadRemove() throws Exception {
        Session session = manager.createSession(null);
        String id = session.getIdInternal();

        store.save(session);
        File sessionFile = new File(storeDir, id + FILE_EXT);
        Assert.assertTrue(sessionFile.isFile());

        Session loaded = store.load(id);
        Assert.assertNotNull(loaded);
        Assert.assertEquals(id, loaded.getIdInternal());

        store.remove(id);
        Assert.assertFalse(sessionFile.exists());
    }


    @Test
    public void testLoadOutsideStorageDirectory() throws Exception {
        File outside = createSessionFile(baseDir, "outside");
        Assert.assertTrue(outside.isFile());

        // Must not deserialize a file outside of the storage directory
        Assert.assertNull(store.load("../outside"));
    }


    @Test
    public void testLoadOutsideStorageDirectorySamePrefix() throws Exception {
        File outside = createSessionFile(siblingDir, "outside");
        Assert.assertTrue(outside.isFile());

        // The canonical path of the sibling directory starts with the
        // characters of the storage directory but is not inside it
        Assert.assertNull(store.load("../store-other/outside"));
    }


    @Test
    public void testRemoveOutsideStorageDirectory() throws Exception {
        File outside = createSessionFile(baseDir, "victim");
        Assert.assertTrue(outside.isFile());

        store.remove("../victim");
        Assert.assertTrue(outside.isFile());
    }


    @Test
    public void testSaveOutsideStorageDirectory() throws Exception {
        Session session = manager.createSession(null);
        session.setId("../written", false);

        store.save(session);
        Assert.assertFalse(new File(baseDir, "written" + FILE_EXT).exists());
    }


    private File createSessionFile(File dir, String name) throws Exception {
        Session session = manager.createSession(null);
        store.save(session);
        File saved = new File(storeDir, session.getIdInternal() + FILE_EXT);
        File target = new File(dir, name + FILE_EXT);
        Files.move(saved.toPath(), target.toPath());
        return target;
    }
}
