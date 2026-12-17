/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.core.Nullable;

import java.io.IOException;
import java.time.Instant;

public record CloudGrantApiKeyResponse(
    Instant creationDate,
    @Nullable String description,
    @Nullable Instant expirationDate,
    String id,
    boolean internal,
    SecureString key,
    String organizationId,
    ProjectRoleAssignments roleAssignments
) {
    public static CloudGrantApiKeyResponse parse(byte[] data) throws IOException {
        return CloudGrantApiKeyResponseParser.parse(data);
    }
}
