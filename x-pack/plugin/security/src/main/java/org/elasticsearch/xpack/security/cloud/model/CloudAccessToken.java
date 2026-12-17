/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.model;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xpack.core.security.authc.Authentication;

public class CloudAccessToken extends CloudToken {

    /**
     * Prefix of cloud access tokens. All cloud access tokens created by universal IAM service will have this prefix.
     */
    private static final String CLOUD_ACCESS_TOKEN_CREDENTIAL_PREFIX = "essu_";
    public static final String NAME = "cloud_access_token";

    public CloudAccessToken(SecureString token, SecureString sharedSecret) {
        super(token, sharedSecret);
    }

    @Override
    public String principal() {
        return "<unauthenticated-cloud-access-token>";
    }

    @Override
    public String getName() {
        return "cloud access token";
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
        return true;
    }

    public static boolean hasCloudPrefix(SecureString tokenString) {
        return tokenString != null && tokenString.startsWith(CLOUD_ACCESS_TOKEN_CREDENTIAL_PREFIX);
    }

    @Override
    public CloudAccessToken clone() {
        return new CloudAccessToken(cloneSecureString(this.getToken()), cloneSecureString(this.getClientAuthenticationSharedSecret()));
    }

}
