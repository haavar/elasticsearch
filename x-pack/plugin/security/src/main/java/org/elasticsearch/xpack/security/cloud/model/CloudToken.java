/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.model;

import org.elasticsearch.common.io.stream.NamedWriteable;
import org.elasticsearch.common.io.stream.StreamInput;
import org.elasticsearch.common.io.stream.StreamOutput;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.core.Releasable;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationToken;

import java.io.IOException;
import java.util.Objects;

/**
 * Representation of a universal cloud API key used as authentication token in serverless environments.
 *
 * token the secure string containing the cloud API key credentials or oauth access token.
 *                               The cloud API key credentials start with a prefix {@code essu_},
 *                               which is used to identify the key as a cloud API key. The access token is (for now) a JWT with 'iss' claim
 *                               = "elastic-cloud"
 * clientAuthenticationSharedSecret the secure string containing the client authentication shared secret.
 *                                         It is used to authenticate the internal cloud API key.
 */
public abstract class CloudToken implements AuthenticationToken, Releasable, Cloneable, NamedWriteable {

    protected final SecureString token;

    @Nullable
    private final SecureString clientAuthenticationSharedSecret;

    public CloudToken(SecureString token) {
        this.token = token;
        this.clientAuthenticationSharedSecret = null;
    }

    public CloudToken(SecureString token, @Nullable SecureString clientAuthenticationSharedSecret) {
        this.token = token;
        this.clientAuthenticationSharedSecret = clientAuthenticationSharedSecret;
    }

    @Override
    public Object credentials() {
        return token;
    }

    @Override
    public void clearCredentials() {
        close();
    }

    @Override
    public void close() {
        token.close();
        if (clientAuthenticationSharedSecret != null) {
            clientAuthenticationSharedSecret.close();
        }
    }

    @Override
    public String toString() {
        return getClass().getSimpleName() + "@" + Integer.toHexString(hashCode());
    }

    public SecureString getToken() {
        return token;
    }

    @Nullable
    public SecureString getClientAuthenticationSharedSecret() {
        return clientAuthenticationSharedSecret;
    }

    public abstract String getName();

    public abstract String getHeader();

    public abstract Authentication.AuthenticationType getAuthenticationType();

    public abstract boolean canGenerateRequestScopedToken();

    protected SecureString cloneSecureString(SecureString s) {
        return s != null ? s.clone() : null;
    }

    public abstract CloudToken clone();

    @Override
    public boolean equals(Object o) {
        if (o == null || this.getClass() != o.getClass()) return false;

        CloudToken that = (CloudToken) o;
        return Objects.equals(this.token, that.token)
            && Objects.equals(this.clientAuthenticationSharedSecret, that.clientAuthenticationSharedSecret);
    }

    @Override
    public int hashCode() {
        return Objects.hash(token, clientAuthenticationSharedSecret);
    }

    @Override
    public void writeTo(StreamOutput out) throws IOException {
        out.writeSecureString(token);
        out.writeOptionalSecureString(clientAuthenticationSharedSecret);
    }

    public static CloudToken readFrom(StreamInput in) throws IOException {
        var type = in.readString();
        return switch (type) {
            case CloudApiKey.NAME -> new CloudApiKey(in.readSecureString(), in.readOptionalSecureString());
            case CloudAccessToken.NAME -> new CloudAccessToken(in.readSecureString(), in.readOptionalSecureString());
            case CloudRequestScopedToken.NAME -> new CloudRequestScopedToken(in.readSecureString(), in.readOptionalSecureString());
            default -> throw new IOException("unknown CloudToken type [" + type + "]");
        };
    }
}
