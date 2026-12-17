/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import java.util.Set;

public final class UniversalIamSamlAttributes {

    private static final String UIAM_ATTRIBUTE_PREFIX = "http://saml.elastic-cloud.com/attributes/uiam/authentication/";

    public static final String ACCESS_TOKEN_ATTRIBUTE = UIAM_ATTRIBUTE_PREFIX + "access_token";

    public static final String ACCESS_TOKEN_EXPIRES_AT_ATTRIBUTE = UIAM_ATTRIBUTE_PREFIX + "access_token_expires_at";

    public static final String REFRESH_TOKEN_ATTRIBUTE = UIAM_ATTRIBUTE_PREFIX + "refresh_token";

    public static final String REFRESH_TOKEN_EXPIRES_AT_ATTRIBUTE = UIAM_ATTRIBUTE_PREFIX + "refresh_token_expires_at";

    public static final Set<String> ALL = Set.of(
        ACCESS_TOKEN_ATTRIBUTE,
        ACCESS_TOKEN_EXPIRES_AT_ATTRIBUTE,
        REFRESH_TOKEN_ATTRIBUTE,
        REFRESH_TOKEN_EXPIRES_AT_ATTRIBUTE
    );

}
