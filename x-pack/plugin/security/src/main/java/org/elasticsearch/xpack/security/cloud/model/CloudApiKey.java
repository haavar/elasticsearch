/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.model;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.security.authc.ApiKeyService;

public class CloudApiKey extends CloudToken {

    /**
     * Prefix of the universal cloud API keys. All cloud API keys created by universal IAM service will have this prefix.
     */
    private static final String CLOUD_API_KEY_CREDENTIAL_PREFIX = "essu_";
    public static final String NAME = "cloud_api_key";

    public CloudApiKey(SecureString token, SecureString sharedSecret) {
        super(token, sharedSecret);
    }

    @Override
    public String getName() {
        return "cloud API key";
    }

    @Override
    public String getWriteableName() {
        return NAME;
    }

    @Override
    public String getHeader() {
        return ApiKeyService.withApiKeyPrefix(token.toString());
    }

    @Override
    public Authentication.AuthenticationType getAuthenticationType() {
        return Authentication.AuthenticationType.API_KEY;
    }

    @Override
    public boolean canGenerateRequestScopedToken() {
        return true;
    }

    @Override
    public String principal() {
        return "<unauthenticated-cloud-api-key>";
    }

    public static boolean hasCloudApiKeyPrefix(SecureString apiKeyString) {
        final String rawString = apiKeyString.toString();
        return rawString.length() > CLOUD_API_KEY_CREDENTIAL_PREFIX.length()
            && rawString.regionMatches(true, 0, CLOUD_API_KEY_CREDENTIAL_PREFIX, 0, CLOUD_API_KEY_CREDENTIAL_PREFIX.length());
    }

    @Override
    public CloudApiKey clone() {
        return new CloudApiKey(cloneSecureString(this.getToken()), cloneSecureString(this.getClientAuthenticationSharedSecret()));
    }

}
