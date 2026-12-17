/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.core.Releasable;
import org.elasticsearch.xpack.core.security.authc.Authentication;

/**
 *The result of granted cloud API key paired with {@link Authentication}.
 */
public record CloudApiKeyGrant(String id, SecureString key, Authentication authentication) implements Releasable {

    @Override
    public void close() {
        key.close();
    }

}
