/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.core.Nullable;

import java.util.List;

public record ProjectRoleAssignment(
    boolean all,
    @Nullable List<String> applicationRoles,
    String organizationId,
    @Nullable List<String> projectIds,
    String roleId
) {}
