/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import java.util.List;

public record ProjectRoleAssignments(
    List<ProjectRoleAssignment> elasticsearch,
    List<ProjectRoleAssignment> observability,
    List<ProjectRoleAssignment> security,
    List<ProjectRoleAssignment> workplaceai,
    List<ProjectRoleAssignment> vectordb
) {

    /**
     * Returns the role-assignments for the given project type.
     *
     * @throws IllegalArgumentException for unrecognized project types
     */
    public List<ProjectRoleAssignment> forProjectType(String mainProjectType) {
        return switch (mainProjectType) {
            case "elasticsearch" -> elasticsearch != null ? elasticsearch : List.of();
            case "observability" -> observability != null ? observability : List.of();
            case "security" -> security != null ? security : List.of();
            case "workplaceai" -> workplaceai != null ? workplaceai : List.of();
            case "vectordb" -> vectordb != null ? vectordb : List.of();
            default -> throw new IllegalArgumentException("unknown project type [" + mainProjectType + "]");
        };
    }
}
