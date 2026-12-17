/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.apache.hc.client5.http.DnsResolver;
import org.apache.hc.client5.http.SystemDefaultDnsResolver;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;

import java.net.InetAddress;
import java.net.UnknownHostException;
import java.util.Objects;
import java.util.concurrent.TimeUnit;

/**
 * A {@link DnsResolver} that delegates to another {@link DnsResolver} and emits an INFO log
 * line whenever a single underlying resolution exceeds {@link #DEFAULT_SLOW_THRESHOLD_MS}.
 * <p>
 * Used as the {@code DnsResolver} for the {@link UniversalIamClient} connection manager so
 * that a slow UIAM request can be attributed to (or ruled out from) DNS resolution. HC5's
 * default {@link SystemDefaultDnsResolver} calls {@link InetAddress#getAllByName(String)},
 * which goes through the JVM's per-host {@code NameServiceAddresses} monitor. Concurrent
 * lookups for the same hostname coalesce on that monitor, so the first thread does the
 * underlying {@code getaddrinfo()} call and the rest wait on the lock. This wrapper logs once
 * per slow underlying lookup, not once per coalesced caller.
 */
final class SlowLoggingDnsResolver implements DnsResolver {

    private static final Logger logger = LogManager.getLogger(SlowLoggingDnsResolver.class);

    static final long DEFAULT_SLOW_THRESHOLD_MS = 1000L;

    private final DnsResolver delegate;
    private final long slowThresholdNs;

    SlowLoggingDnsResolver() {
        this(SystemDefaultDnsResolver.INSTANCE, DEFAULT_SLOW_THRESHOLD_MS);
    }

    // package-private for testing
    SlowLoggingDnsResolver(DnsResolver delegate, long slowThresholdMs) {
        this.delegate = Objects.requireNonNull(delegate);
        this.slowThresholdNs = TimeUnit.MILLISECONDS.toNanos(slowThresholdMs);
    }

    @Override
    public InetAddress[] resolve(String host) throws UnknownHostException {
        final long startNs = System.nanoTime();
        try {
            return delegate.resolve(host);
        } finally {
            maybeLogSlow("resolve", host, System.nanoTime() - startNs);
        }
    }

    @Override
    public String resolveCanonicalHostname(String host) throws UnknownHostException {
        final long startNs = System.nanoTime();
        try {
            return delegate.resolveCanonicalHostname(host);
        } finally {
            maybeLogSlow("canonical", host, System.nanoTime() - startNs);
        }
    }

    private void maybeLogSlow(String operation, String host, long elapsedNs) {
        if (elapsedNs > slowThresholdNs) {
            logger.info(
                "Slow DNS {} [{}]: {}ms, thread=[{}]",
                operation,
                host,
                TimeUnit.NANOSECONDS.toMillis(elapsedNs),
                Thread.currentThread().getName()
            );
        }
    }
}
