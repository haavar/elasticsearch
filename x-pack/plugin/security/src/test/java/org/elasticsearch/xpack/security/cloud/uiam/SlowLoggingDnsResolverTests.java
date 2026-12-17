/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.logging.log4j.Level;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.test.MockLog;

import java.net.InetAddress;
import java.net.UnknownHostException;

public class SlowLoggingDnsResolverTests extends ESTestCase {

    public void testSlowResolveLogsAtInfo() throws Exception {
        final InetAddress[] expected = new InetAddress[] { InetAddress.getLoopbackAddress() };
        final long thresholdMs = 5L;
        final DnsResolver delegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                sleepUninterruptibly(thresholdMs * 4);
                return expected;
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };
        final SlowLoggingDnsResolver resolver = new SlowLoggingDnsResolver(delegate, thresholdMs);

        MockLog.assertThatLogger(() -> {
            try {
                final InetAddress[] result = resolver.resolve("uiam.example.com");
                assertSame(expected, result);
            } catch (UnknownHostException e) {
                throw new AssertionError(e);
            }
        },
            SlowLoggingDnsResolver.class,
            new MockLog.PatternSeenEventExpectation(
                "slow DNS resolve log",
                SlowLoggingDnsResolver.class.getCanonicalName(),
                Level.INFO,
                "Slow DNS resolve \\[uiam\\.example\\.com\\]: \\d+ms, thread=\\[.+\\]"
            )
        );
    }

    public void testFastResolveDoesNotLog() throws Exception {
        final InetAddress[] expected = new InetAddress[] { InetAddress.getLoopbackAddress() };
        final DnsResolver delegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                return expected;
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };
        final SlowLoggingDnsResolver resolver = new SlowLoggingDnsResolver(delegate, 1000L);

        MockLog.assertThatLogger(() -> {
            try {
                resolver.resolve("uiam.example.com");
            } catch (UnknownHostException e) {
                throw new AssertionError(e);
            }
        },
            SlowLoggingDnsResolver.class,
            new MockLog.UnseenEventExpectation(
                "no slow DNS resolve log",
                SlowLoggingDnsResolver.class.getCanonicalName(),
                Level.INFO,
                "Slow DNS resolve *"
            )
        );
    }

    public void testSlowResolvePropagatesUnknownHostException() {
        final long thresholdMs = 5L;
        final DnsResolver delegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) throws UnknownHostException {
                sleepUninterruptibly(thresholdMs * 4);
                throw new UnknownHostException(host);
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                return host;
            }
        };
        final SlowLoggingDnsResolver resolver = new SlowLoggingDnsResolver(delegate, thresholdMs);

        MockLog.assertThatLogger(() -> {
            final UnknownHostException e = expectThrows(UnknownHostException.class, () -> resolver.resolve("does-not-exist"));
            assertEquals("does-not-exist", e.getMessage());
        },
            SlowLoggingDnsResolver.class,
            new MockLog.PatternSeenEventExpectation(
                "slow DNS resolve log even on failure",
                SlowLoggingDnsResolver.class.getCanonicalName(),
                Level.INFO,
                "Slow DNS resolve \\[does-not-exist\\]: \\d+ms, thread=\\[.+\\]"
            )
        );
    }

    public void testSlowCanonicalHostnameLogs() throws Exception {
        final long thresholdMs = 5L;
        final DnsResolver delegate = new DnsResolver() {
            @Override
            public InetAddress[] resolve(String host) {
                return new InetAddress[] { InetAddress.getLoopbackAddress() };
            }

            @Override
            public String resolveCanonicalHostname(String host) {
                sleepUninterruptibly(thresholdMs * 4);
                return host;
            }
        };
        final SlowLoggingDnsResolver resolver = new SlowLoggingDnsResolver(delegate, thresholdMs);

        MockLog.assertThatLogger(() -> {
            try {
                final String result = resolver.resolveCanonicalHostname("uiam.example.com");
                assertEquals("uiam.example.com", result);
            } catch (UnknownHostException e) {
                throw new AssertionError(e);
            }
        },
            SlowLoggingDnsResolver.class,
            new MockLog.PatternSeenEventExpectation(
                "slow DNS canonical resolve log",
                SlowLoggingDnsResolver.class.getCanonicalName(),
                Level.INFO,
                "Slow DNS canonical \\[uiam\\.example\\.com\\]: \\d+ms, thread=\\[.+\\]"
            )
        );
    }

    private static void sleepUninterruptibly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new AssertionError(e);
        }
    }
}
