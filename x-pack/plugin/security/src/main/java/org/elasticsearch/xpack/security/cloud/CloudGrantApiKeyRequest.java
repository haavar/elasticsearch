/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.core.Nullable;
import org.elasticsearch.xcontent.ToXContentObject;
import org.elasticsearch.xcontent.XContentBuilder;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;

import java.io.IOException;
import java.util.List;

public record CloudGrantApiKeyRequest(CloudToken token, String description, @Nullable String expiration) implements ToXContentObject {
    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        builder.startObject();
        builder.field("description", description);
        if (expiration != null) {
            builder.field("expiration", expiration);
        }
        builder.field("internal", true);
        builder.startObject("role_assignments");
        builder.startObject("limit");
        builder.field("resource", List.of("project"));
        builder.field("access", List.of("application"));
        builder.endObject(); // limit
        builder.endObject(); // role_assignments
        builder.endObject();
        return builder;
    }
}
