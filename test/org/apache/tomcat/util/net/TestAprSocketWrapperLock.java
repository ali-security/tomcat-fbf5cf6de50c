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

import java.util.concurrent.CountDownLatch;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.atomic.AtomicBoolean;
import java.util.concurrent.atomic.AtomicReference;
import java.util.concurrent.locks.Lock;
import java.util.concurrent.locks.ReentrantLock;

import org.junit.Assert;
import org.junit.Test;

import org.apache.tomcat.util.net.AprEndpoint.AprSocketWrapper;

/**
 * Regression tests for CVE-2025-52434. Closing an APR socket wrapper must not
 * be able to run concurrently with the native calls made by the populate*
 * methods (getRemoteAddr(), getLocalName(), etc.) as that can crash the JVM.
 * Both are now serialised on the socket wrapper lock.
 * <p>
 * These tests do not require the native library. The wrapper used is never
 * given a real socket: it simulates the native section of a populate* method
 * (from the isClosed() check until the native call returns) by blocking in
 * getSocket() and records whether the socket was closed while that native
 * section was in progress.
 */
public class TestAprSocketWrapperLock {

    private static final long BLOCKED_WAIT_MILLIS = 500;
    private static final long COMPLETE_WAIT_SECONDS = 10;


    @Test
    public void testGetLock() {
        TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();
        Lock lock = wrapper.getLock();
        Assert.assertNotNull(lock);
        Assert.assertSame(lock, wrapper.getLock());
        Assert.assertTrue(lock instanceof ReentrantLock);
    }


    @Test
    public void testCloseWaitsForSocketLock() throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();

        Lock lock = wrapper.getLock();
        final CountDownLatch done = new CountDownLatch(1);
        final AtomicReference<Throwable> failure = new AtomicReference<>();

        // Simulate a processing thread that holds the socket lock while it is
        // using the native socket (e.g. inside one of the populate* methods).
        lock.lock();
        Thread closer;
        try {
            closer = new Thread(new Runnable() {
                @Override
                public void run() {
                    try {
                        wrapper.close();
                    } catch (Throwable t) {
                        failure.set(t);
                    } finally {
                        done.countDown();
                    }
                }
            }, "AprSocketWrapper-closer");
            closer.setDaemon(true);
            closer.start();

            // close() must block until the lock is released
            assertBlockedOnLock("close()", lock, closer, done);
            Assert.assertNull(failure.get());
            Assert.assertFalse(wrapper.isClosed());
            Assert.assertEquals(0, wrapper.getDoCloseCount());
        } finally {
            lock.unlock();
        }

        Assert.assertTrue(done.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        closer.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        Assert.assertNull(failure.get());
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(1, wrapper.getDoCloseCount());
    }


    @Test
    public void testPopulateRemoteAddrCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateRemoteAddr();
            }
        });
    }


    @Test
    public void testPopulateRemoteHostCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateRemoteHost();
            }
        });
    }


    @Test
    public void testPopulateRemotePortCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateRemotePort();
            }
        });
    }


    @Test
    public void testPopulateLocalNameCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateLocalName();
            }
        });
    }


    @Test
    public void testPopulateLocalAddrCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateLocalAddr();
            }
        });
    }


    @Test
    public void testPopulateLocalPortCloseRace() throws Exception {
        doTestPopulateCloseRace(new Populate() {
            @Override
            public void populate(AprSocketWrapper wrapper) {
                wrapper.populateLocalPort();
            }
        });
    }


    /*
     * A thread is in the native section of a populate* method (it has checked
     * that the socket is not closed and is about to pass the native socket to
     * the native library) when another thread closes the connection. The close
     * must wait for the populate* method to complete rather than free the
     * native socket while it is still in use.
     */
    private void doTestPopulateCloseRace(final Populate populate) throws Exception {
        final TesterAprSocketWrapper wrapper = new TesterAprSocketWrapper();

        final CountDownLatch readerDone = new CountDownLatch(1);
        final CountDownLatch closerDone = new CountDownLatch(1);
        final AtomicReference<Throwable> readerFailure = new AtomicReference<>();
        final AtomicReference<Throwable> closerFailure = new AtomicReference<>();

        wrapper.armNativeSection();
        Thread reader = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    populate.populate(wrapper);
                } catch (Throwable t) {
                    readerFailure.set(t);
                } finally {
                    readerDone.countDown();
                }
            }
        }, "AprSocketWrapper-reader");
        reader.setDaemon(true);
        reader.start();

        Assert.assertTrue("populate method did not reach the native socket",
                wrapper.awaitNativeSectionEntered());

        Thread closer = new Thread(new Runnable() {
            @Override
            public void run() {
                try {
                    wrapper.close();
                } catch (Throwable t) {
                    closerFailure.set(t);
                } finally {
                    closerDone.countDown();
                }
            }
        }, "AprSocketWrapper-closer");
        closer.setDaemon(true);
        closer.start();

        // Give the close a chance to run while the native section is in
        // progress. With the fix in place it waits for the socket lock.
        ReentrantLock lock = (ReentrantLock) wrapper.getLock();
        long deadline = System.nanoTime() + TimeUnit.MILLISECONDS.toNanos(BLOCKED_WAIT_MILLIS);
        while (!lock.hasQueuedThread(closer) && closerDone.getCount() > 0 &&
                System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        // Allow the populate method to complete
        wrapper.leaveNativeSection();

        Assert.assertTrue(readerDone.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        Assert.assertTrue(closerDone.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS));
        reader.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));
        closer.join(TimeUnit.SECONDS.toMillis(COMPLETE_WAIT_SECONDS));

        Assert.assertNull(readerFailure.get());
        Assert.assertNull(closerFailure.get());
        Assert.assertFalse("The socket was closed while a populate method was using it",
                wrapper.isClosedDuringNativeSection());
        Assert.assertTrue(wrapper.isClosed());
        Assert.assertEquals(1, wrapper.getDoCloseCount());

        // Once closed, the populate methods must not use the socket
        wrapper.armNativeSection();
        populate.populate(wrapper);
        Assert.assertFalse("populate method used a closed socket", wrapper.isNativeSectionEntered());
    }


    private static void assertBlockedOnLock(String operation, Lock lock, Thread thread,
            CountDownLatch done) throws InterruptedException {
        ReentrantLock reentrantLock = (ReentrantLock) lock;
        long deadline = System.nanoTime() + TimeUnit.SECONDS.toNanos(COMPLETE_WAIT_SECONDS);
        while (!reentrantLock.hasQueuedThread(thread) && done.getCount() > 0 &&
                System.nanoTime() < deadline) {
            Thread.sleep(10);
        }
        Assert.assertTrue(operation + " did not wait for the socket lock",
                reentrantLock.hasQueuedThread(thread));
        // ... and remains blocked until the lock is released
        Assert.assertFalse(operation + " did not wait for the socket lock",
                done.await(BLOCKED_WAIT_MILLIS, TimeUnit.MILLISECONDS));
        Assert.assertTrue(reentrantLock.hasQueuedThread(thread));
    }


    private interface Populate {
        void populate(AprSocketWrapper wrapper);
    }


    /*
     * Simulates the native socket. getSocket() is the first thing the
     * populate* methods call once they have checked that the socket is not
     * closed and its result is passed straight to the native library. When
     * armed, getSocket() blocks (simulating the native call) and then fails
     * so that the native library is never called. doClose() is where the
     * native socket would be freed so it records whether that happened while
     * the native section was in progress and does not touch the (absent)
     * poller.
     */
    private static class TesterAprSocketWrapper extends AprSocketWrapper {

        private final AtomicBoolean armed = new AtomicBoolean(false);
        private final AtomicBoolean inNativeSection = new AtomicBoolean(false);
        private final AtomicBoolean closedDuringNativeSection = new AtomicBoolean(false);
        private volatile CountDownLatch entered = new CountDownLatch(1);
        private final CountDownLatch leave = new CountDownLatch(1);
        private volatile boolean nativeSectionEntered = false;
        private volatile int doCloseCount = 0;

        TesterAprSocketWrapper() {
            super(Long.valueOf(1), new AprEndpoint());
        }

        void armNativeSection() {
            nativeSectionEntered = false;
            entered = new CountDownLatch(1);
            armed.set(true);
        }

        boolean awaitNativeSectionEntered() throws InterruptedException {
            return entered.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS);
        }

        boolean isNativeSectionEntered() {
            return nativeSectionEntered;
        }

        void leaveNativeSection() {
            leave.countDown();
        }

        boolean isClosedDuringNativeSection() {
            return closedDuringNativeSection.get();
        }

        int getDoCloseCount() {
            return doCloseCount;
        }

        @Override
        public Long getSocket() {
            if (armed.compareAndSet(true, false)) {
                nativeSectionEntered = true;
                inNativeSection.set(true);
                entered.countDown();
                try {
                    leave.await(COMPLETE_WAIT_SECONDS, TimeUnit.SECONDS);
                } catch (InterruptedException e) {
                    // Ignore
                } finally {
                    inNativeSection.set(false);
                }
                // Never pass the (fake) socket to the native library
                throw new IllegalStateException("Simulated native call");
            }
            return super.getSocket();
        }

        @Override
        protected void doClose() {
            doCloseCount++;
            if (inNativeSection.get()) {
                closedDuringNativeSection.set(true);
            }
        }
    }
}
