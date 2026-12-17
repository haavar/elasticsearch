/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

/**
 * Represents project information in a serverless environment, relevant to the Cloud IAM authenticate API.
 */
public record IamProjectResource(String projectId, String organizationId, String projectType) {
    // TODO this doesn't fit ECH's concept of a Deployment
}
