/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.xcontent.ToXContent;
import org.elasticsearch.xcontent.XContentBuilder;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;

import java.io.IOException;
import java.util.List;

import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.CONTEXTS_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_ID_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_ORGANIZATION_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_TYPE_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.RESOURCE_TYPE_FIELD;

/**
 * Request to authenticate against serverless projects using a cloud API key.
 *
 * @param projects List of projects to authenticate against
 * @param token Cloud API key
 */
public record CloudTokenAuthenticationRequest(List<IamProjectResource> projects, CloudToken token, boolean retrieveNewToken)
    implements
        ToXContent {

    /**
     * The default context type when authenticating against serverless projects is "project".
     */
    private static final String CONTEXT_TYPE = "project";

    @Override
    public XContentBuilder toXContent(XContentBuilder builder, Params params) throws IOException {
        builder.startObject();
        builder.startArray(CONTEXTS_FIELD);
        for (IamProjectResource iamProjectResource : projects) {
            builder.startObject();
            builder.field(RESOURCE_TYPE_FIELD, CONTEXT_TYPE);
            builder.field(PROJECT_ID_FIELD, iamProjectResource.projectId());
            builder.field(PROJECT_ORGANIZATION_FIELD, iamProjectResource.organizationId());
            builder.field(PROJECT_TYPE_FIELD, iamProjectResource.projectType());
            builder.endObject();
        }
        builder.endArray();
        builder.endObject();
        return builder;
    }

    @Override
    public boolean isFragment() {
        return false;
    }

    @Override
    public String toString() {
        return this.getClass().getSimpleName()
            + "{projects="
            + projects
            + ", token=[::es_redacted::], token_type=["
            + token.getName()
            + "], include_token=["
            + retrieveNewToken
            + "]";
    }

}
