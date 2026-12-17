/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

public final class CloudAuthenticationFields {

    /**
     * The key used to store the project information of the project that is being authenticated against.
     */
    public static final String AUTHENTICATING_PROJECT_METADATA_KEY = "_security_serverless_authenticating_project";

    public static final String PROJECT_ID_FIELD = "project_id";
    public static final String PROJECT_ORGANIZATION_FIELD = "project_organization_id";
    public static final String PROJECT_TYPE_FIELD = "project_type";
    public static final String APPLICATION_ROLES_FIELD = "application_roles";
    public static final String LIMITED_BY_APPLICATION_ROLES_FIELD = "limited_by_application_roles";
    public static final String CONTEXTS_FIELD = "contexts";
    public static final String RESOURCE_TYPE_FIELD = "type";
    public static final String MANAGED_BY = "managed_by";

    public static final String CLIENT_AUTHENTICATION_HEADER = "X-Client-Authentication";
}
