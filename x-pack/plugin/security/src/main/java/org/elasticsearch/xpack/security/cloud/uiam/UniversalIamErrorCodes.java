/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.elasticsearch.ElasticsearchSecurityException;
import org.elasticsearch.core.Nullable;

import java.util.List;

/**
 * UIAM error codes returned in error responses and attached by {@link UniversalIamClient} to
 * {@link ElasticsearchSecurityException}s as {@value #AUTHENTICATION_ERROR_CODE_METADATA_KEY} metadata.
 */
public final class UniversalIamErrorCodes {

    public static final String AUTHENTICATION_ERROR_CODE_METADATA_KEY = "es.authentication_error_code";

    /**
     * The API key presented does not exist or is not (yet) visible.
     */
    public static final String APIKEY_MISSING = "0x28D520";

    /**
     * The API key has already been revoked.
     */
    public static final String APIKEY_REVOKED = "0xD38358";

    /**
     * The request-scoped token has expired.
     */
    public static final String EXPIRED_REQUEST_SCOPED_TOKEN = "0x7E0116";

    /**
     * Returns {@code true} if {@code exception} or any of its causes is an {@link ElasticsearchSecurityException}
     * carrying the given UIAM error code. The cause chain is walked because callers often wrap the original
     * exception that carries the error code metadata.
     */
    public static boolean hasErrorCode(@Nullable Throwable exception, String errorCode) {
        for (Throwable current = exception; current != null; current = current.getCause()) {
            if (current instanceof ElasticsearchSecurityException ese) {
                final List<String> errorCodes = ese.getMetadata(AUTHENTICATION_ERROR_CODE_METADATA_KEY);
                if (errorCodes != null && errorCodes.contains(errorCode)) {
                    return true;
                }
            }
        }
        return false;
    }

    private UniversalIamErrorCodes() {
        throw new IllegalAccessError("not allowed!");
    }
}
