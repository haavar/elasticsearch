/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xcontent.ObjectParser;
import org.elasticsearch.xcontent.ParseField;
import org.elasticsearch.xcontent.XContentParser;

import java.io.IOException;
import java.time.Instant;
import java.util.List;

import static org.elasticsearch.xpack.security.cloud.uiam.UniversalIamUtils.createJsonParser;

class CloudGrantApiKeyResponseParser {

    private static final ParseField CREATION_DATE_FIELD = new ParseField("creation_date");
    private static final ParseField DESCRIPTION_FIELD = new ParseField("description");
    private static final ParseField EXPIRATION_DATE_FIELD = new ParseField("expiration_date");
    private static final ParseField ID_FIELD = new ParseField("id");
    private static final ParseField INTERNAL_FIELD = new ParseField("internal");
    private static final ParseField KEY_FIELD = new ParseField("key");
    private static final ParseField ORGANIZATION_ID_FIELD = new ParseField("organization_id");
    private static final ParseField ROLE_ASSIGNMENTS_FIELD = new ParseField("role_assignments");

    private static final ParseField PROJECT_FIELD = new ParseField("project");
    private static final ParseField ELASTICSEARCH_FIELD = new ParseField("elasticsearch");
    private static final ParseField OBSERVABILITY_FIELD = new ParseField("observability");
    private static final ParseField SECURITY_FIELD = new ParseField("security");
    private static final ParseField WORKPLACEAI_FIELD = new ParseField("workplaceai");
    private static final ParseField VECTORDB_FIELD = new ParseField("vectordb");

    private static final ParseField ALL_FIELD = new ParseField("all");
    private static final ParseField APPLICATION_ROLES_FIELD = new ParseField("application_roles");
    private static final ParseField PROJECT_IDS_FIELD = new ParseField("project_ids");
    private static final ParseField ROLE_ID_FIELD = new ParseField("role_id");

    private static final ObjectParser<Builder, Void> PARSER = buildParser();
    private static final ObjectParser<RoleAssignmentsBuilder, Void> ROLE_ASSIGNMENTS_PARSER = buildRoleAssignmentsParser();
    private static final ObjectParser<ProjectRoleAssignmentsBuilder, Void> PROJECT_ROLE_ASSIGNMENTS_PARSER =
        buildProjectRoleAssignmentsParser();
    private static final ObjectParser<ProjectRoleAssignmentBuilder, Void> PROJECT_ROLE_ASSIGNMENT_PARSER =
        buildProjectRoleAssignmentParser();

    static CloudGrantApiKeyResponse parse(byte[] data) throws IOException {
        try (XContentParser parser = createJsonParser(data)) {
            return PARSER.parse(parser, null).build();
        }
    }

    private static ObjectParser<Builder, Void> buildParser() {
        final ObjectParser<Builder, Void> parser = new ObjectParser<>("grant_api_key_response", true, Builder::new);

        parser.declareString(Builder::setCreationDate, CREATION_DATE_FIELD);
        parser.declareString(Builder::setDescription, DESCRIPTION_FIELD);
        parser.declareString(Builder::setExpirationDate, EXPIRATION_DATE_FIELD);
        parser.declareString(Builder::setId, ID_FIELD);
        parser.declareBoolean(Builder::setInternal, INTERNAL_FIELD);
        parser.declareString(Builder::setKey, str -> new SecureString(str.toCharArray()), KEY_FIELD);
        parser.declareString(Builder::setOrganizationId, ORGANIZATION_ID_FIELD);
        parser.declareObject(Builder::setRoleAssignments, (p, c) -> ROLE_ASSIGNMENTS_PARSER.parse(p, null).build(), ROLE_ASSIGNMENTS_FIELD);

        return parser;
    }

    private static ObjectParser<RoleAssignmentsBuilder, Void> buildRoleAssignmentsParser() {
        final ObjectParser<RoleAssignmentsBuilder, Void> parser = new ObjectParser<>(
            "grant_api_key_role_assignments",
            true,
            RoleAssignmentsBuilder::new
        );
        parser.declareObject(
            RoleAssignmentsBuilder::setProject,
            (p, c) -> PROJECT_ROLE_ASSIGNMENTS_PARSER.parse(p, null).build(),
            PROJECT_FIELD
        );
        return parser;
    }

    private static ObjectParser<ProjectRoleAssignmentsBuilder, Void> buildProjectRoleAssignmentsParser() {
        final ObjectParser<ProjectRoleAssignmentsBuilder, Void> parser = new ObjectParser<>(
            "grant_api_key_projects",
            true,
            ProjectRoleAssignmentsBuilder::new
        );
        parser.declareObjectArray(
            ProjectRoleAssignmentsBuilder::setElasticsearch,
            (p, c) -> PROJECT_ROLE_ASSIGNMENT_PARSER.parse(p, null).build(),
            ELASTICSEARCH_FIELD
        );
        parser.declareObjectArray(
            ProjectRoleAssignmentsBuilder::setObservability,
            (p, c) -> PROJECT_ROLE_ASSIGNMENT_PARSER.parse(p, null).build(),
            OBSERVABILITY_FIELD
        );
        parser.declareObjectArray(
            ProjectRoleAssignmentsBuilder::setSecurity,
            (p, c) -> PROJECT_ROLE_ASSIGNMENT_PARSER.parse(p, null).build(),
            SECURITY_FIELD
        );
        parser.declareObjectArray(
            ProjectRoleAssignmentsBuilder::setWorkplaceai,
            (p, c) -> PROJECT_ROLE_ASSIGNMENT_PARSER.parse(p, null).build(),
            WORKPLACEAI_FIELD
        );
        parser.declareObjectArray(
            ProjectRoleAssignmentsBuilder::setVectordb,
            (p, c) -> PROJECT_ROLE_ASSIGNMENT_PARSER.parse(p, null).build(),
            VECTORDB_FIELD
        );
        return parser;
    }

    private static ObjectParser<ProjectRoleAssignmentBuilder, Void> buildProjectRoleAssignmentParser() {
        final ObjectParser<ProjectRoleAssignmentBuilder, Void> parser = new ObjectParser<>(
            "grant_api_key_project_assignment",
            true,
            ProjectRoleAssignmentBuilder::new
        );
        parser.declareBoolean(ProjectRoleAssignmentBuilder::setAll, ALL_FIELD);
        parser.declareStringArray(ProjectRoleAssignmentBuilder::setApplicationRoles, APPLICATION_ROLES_FIELD);
        parser.declareString(ProjectRoleAssignmentBuilder::setOrganizationId, ORGANIZATION_ID_FIELD);
        parser.declareStringArray(ProjectRoleAssignmentBuilder::setProjectIds, PROJECT_IDS_FIELD);
        parser.declareString(ProjectRoleAssignmentBuilder::setRoleId, ROLE_ID_FIELD);
        return parser;
    }

    private static class Builder {
        private Instant creationDate;
        private String description;
        private Instant expirationDate;
        private String id;
        private Boolean internal;
        private SecureString key;
        private String organizationId;
        private ProjectRoleAssignments roleAssignments;

        private void setCreationDate(String creationDate) {
            this.creationDate = Instant.parse(creationDate);
        }

        private void setDescription(String description) {
            this.description = description;
        }

        private void setExpirationDate(String expirationDate) {
            this.expirationDate = Instant.parse(expirationDate);
        }

        private void setId(String id) {
            this.id = id;
        }

        private void setInternal(boolean internal) {
            this.internal = internal;
        }

        private void setKey(SecureString key) {
            this.key = key;
        }

        private void setOrganizationId(String organizationId) {
            this.organizationId = organizationId;
        }

        private void setRoleAssignments(ProjectRoleAssignments roleAssignments) {
            this.roleAssignments = roleAssignments;
        }

        private CloudGrantApiKeyResponse build() {
            require(creationDate, CREATION_DATE_FIELD);
            require(id, ID_FIELD);
            require(internal, INTERNAL_FIELD);
            require(key, KEY_FIELD);
            require(organizationId, ORGANIZATION_ID_FIELD);
            require(roleAssignments, ROLE_ASSIGNMENTS_FIELD);

            return new CloudGrantApiKeyResponse(
                creationDate,
                description,
                expirationDate,
                id,
                internal,
                key,
                organizationId,
                roleAssignments
            );
        }

        private void require(Object value, ParseField field) {
            if (value == null) {
                throw new IllegalArgumentException("required field [" + field + "] is missing from grant API key response");
            }
        }
    }

    private static class RoleAssignmentsBuilder {
        private ProjectRoleAssignments project;

        private void setProject(ProjectRoleAssignments project) {
            this.project = project;
        }

        private ProjectRoleAssignments build() {
            if (project == null) {
                throw new IllegalArgumentException("required field [" + PROJECT_FIELD + "] is missing from grant API key response");
            }
            return project;
        }
    }

    private static class ProjectRoleAssignmentsBuilder {
        private List<ProjectRoleAssignment> elasticsearch;
        private List<ProjectRoleAssignment> observability;
        private List<ProjectRoleAssignment> security;
        private List<ProjectRoleAssignment> workplaceai;
        private List<ProjectRoleAssignment> vectordb;

        private void setElasticsearch(List<ProjectRoleAssignment> elasticsearch) {
            this.elasticsearch = elasticsearch;
        }

        private void setObservability(List<ProjectRoleAssignment> observability) {
            this.observability = observability;
        }

        private void setSecurity(List<ProjectRoleAssignment> security) {
            this.security = security;
        }

        private void setWorkplaceai(List<ProjectRoleAssignment> workplaceai) {
            this.workplaceai = workplaceai;
        }

        private void setVectordb(List<ProjectRoleAssignment> vectordb) {
            this.vectordb = vectordb;
        }

        private ProjectRoleAssignments build() {
            return new ProjectRoleAssignments(elasticsearch, observability, security, workplaceai, vectordb);
        }
    }

    private static class ProjectRoleAssignmentBuilder {
        private boolean all;
        private List<String> applicationRoles = List.of();
        private String organizationId;
        private List<String> projectIds;
        private String roleId;

        private void setAll(boolean all) {
            this.all = all;
        }

        private void setApplicationRoles(List<String> applicationRoles) {
            this.applicationRoles = List.copyOf(applicationRoles);
        }

        private void setOrganizationId(String organizationId) {
            this.organizationId = organizationId;
        }

        private void setProjectIds(List<String> projectIds) {
            this.projectIds = List.copyOf(projectIds);
        }

        private void setRoleId(String roleId) {
            this.roleId = roleId;
        }

        private ProjectRoleAssignment build() {
            return new ProjectRoleAssignment(all, applicationRoles, organizationId, projectIds, roleId);
        }
    }
}
