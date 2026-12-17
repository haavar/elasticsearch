/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.model;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xpack.core.security.authc.Authentication;

import java.util.Objects;

/**
 * A request-scoped-token is a short-lived token that acts as a proxy for another identity (which may be an API Key or a User).
 * They are used when one cloud service makes a call to another cloud service in the context of a client identity,
 * but where we do not wish to pass the original authentication credential between services.
 */
public class CloudRequestScopedToken extends CloudToken {

    public static final String NAME = "cloud_request_scoped_token";

    public CloudRequestScopedToken(SecureString token, SecureString clientAuthenticationSharedSecret) {
        super(token, Objects.requireNonNull(clientAuthenticationSharedSecret, "request-scoped-tokens always required a shared secret"));
    }

    @Override
    public String getName() {
        return "cloud request scoped token";
    }

    @Override
    public String getWriteableName() {
        return NAME;
    }

    @Override
    public String getHeader() {
        return "Bearer " + token.toString();
    }

    @Override
    public Authentication.AuthenticationType getAuthenticationType() {
        return Authentication.AuthenticationType.TOKEN;
    }

    @Override
    public boolean canGenerateRequestScopedToken() {
        return false;
    }

    @Override
    public String principal() {
        return "<unauthenticated-request-scoped-token>";
    }

    @Override
    public CloudRequestScopedToken clone() {
        return new CloudRequestScopedToken(
            cloneSecureString(this.getToken()),
            cloneSecureString(this.getClientAuthenticationSharedSecret())
        );
    }
}
