/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.common.Strings;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.xcontent.ConstructingObjectParser;
import org.elasticsearch.xcontent.ParseField;
import org.elasticsearch.xcontent.XContentParser;

import java.io.IOException;
import java.util.List;
import java.util.Set;

import static org.elasticsearch.xcontent.ConstructingObjectParser.constructorArg;
import static org.elasticsearch.xcontent.ConstructingObjectParser.optionalConstructorArg;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.APPLICATION_ROLES_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.LIMITED_BY_APPLICATION_ROLES_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_ID_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_ORGANIZATION_FIELD;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.PROJECT_TYPE_FIELD;

/**
 * The {@code limitedByApplicationRoles} are only returned for principals whose effective access is capped by another set of roles.
 * Any UIAM principal type may be capped. A {@code null} value means the principal's access is not limited.
 */
public record CloudAuthenticateProjectContext(
    IamProjectResource project,
    List<String> applicationRoles,
    @Nullable List<String> limitedByApplicationRoles
) {

    public CloudAuthenticateProjectContext(IamProjectResource project, List<String> applicationRoles) {
        this(project, applicationRoles, null);
    }

    private static final ConstructingObjectParser<CloudAuthenticateProjectContext, Void> PARSER = buildParser();

    @SuppressWarnings("unchecked")
    private static ConstructingObjectParser<CloudAuthenticateProjectContext, Void> buildParser() {
        final ConstructingObjectParser<CloudAuthenticateProjectContext, Void> parser = new ConstructingObjectParser<>(
            "contexts",
            true,
            a -> {
                int i = 0;
                IamProjectResource project = new IamProjectResource(
                    (String) a[i++], // projectId
                    (String) a[i++], // organizationId
                    (String) a[i++]  // projectType
                );
                return new CloudAuthenticateProjectContext(
                    project,
                    (List<String>) a[i++], // applicationRoles
                    (List<String>) a[i++]  // limitedByApplicationRoles
                );
            }
        );
        parser.declareString(constructorArg(), new ParseField(PROJECT_ID_FIELD));
        parser.declareString(constructorArg(), new ParseField(PROJECT_ORGANIZATION_FIELD));
        parser.declareString(constructorArg(), new ParseField(PROJECT_TYPE_FIELD));
        parser.declareStringArray(constructorArg(), new ParseField(APPLICATION_ROLES_FIELD));
        parser.declareStringArray(optionalConstructorArg(), new ParseField(LIMITED_BY_APPLICATION_ROLES_FIELD));
        return parser;
    }

    public static CloudAuthenticateProjectContext parse(XContentParser parser) throws IOException {
        return PARSER.parse(parser, null);
    }

    /**
     * Whether this context grants any application access. Assigned roles must contain a non-blank name.
     * When {@code limitedByApplicationRoles} is present it is a cap: an empty or blank-only list means no
     * effective access, matching origin authenticate fail-closed behavior.
     */
    public boolean hasApplicationAccess(Set<String> excludedRoles) {
        if (hasNoEffectiveRoles(applicationRoles, excludedRoles)) {
            return false;
        }
        return limitedByApplicationRoles == null || hasNoEffectiveRoles(limitedByApplicationRoles, excludedRoles) == false;
    }

    private static boolean hasNoEffectiveRoles(List<String> roles, Set<String> excludedRoles) {
        return roles.stream().allMatch(role -> Strings.isNullOrBlank(role) || excludedRoles.contains(role));
    }
}
