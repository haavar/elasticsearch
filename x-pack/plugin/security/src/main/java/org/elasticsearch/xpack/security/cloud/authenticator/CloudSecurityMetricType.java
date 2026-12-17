/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.authenticator;

import org.elasticsearch.xpack.security.metric.SecurityMetricGroup;
import org.elasticsearch.xpack.security.metric.SecurityMetricInfo;
import org.elasticsearch.xpack.security.metric.SecurityMetricType;

/**
 * Defines cloud-specific security metric types for serverless authenticators.
 */
public final class CloudSecurityMetricType {

    public static final SecurityMetricType CLOUD_AUTHC_API_KEY = new SecurityMetricType(
        SecurityMetricGroup.AUTHC,
        new SecurityMetricInfo(
            "es.security.authc.cloud_api_key.success.total",
            "Number of successful cloud API key authentications.",
            "count"
        ),
        new SecurityMetricInfo(
            "es.security.authc.cloud_api_key.failures.total",
            "Number of failed cloud API key authentications.",
            "count"
        ),
        new SecurityMetricInfo(
            "es.security.authc.cloud_api_key.time",
            "Time it took (in milliseconds) to execute cloud API key authentication.",
            "ms"
        )
    );

    public static final SecurityMetricType CLOUD_AUTHC_TOKEN = new SecurityMetricType(
        SecurityMetricGroup.AUTHC,
        new SecurityMetricInfo("es.security.authc.cloud_token.success.total", "Number of successful cloud token authentications.", "count"),
        new SecurityMetricInfo("es.security.authc.cloud_token.failures.total", "Number of failed cloud token authentications.", "count"),
        new SecurityMetricInfo(
            "es.security.authc.cloud_token.time",
            "Time it took (in milliseconds) to execute cloud token authentication.",
            "ms"
        )
    );

    private CloudSecurityMetricType() {}
}
