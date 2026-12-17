/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.authenticator;

import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;

import java.util.Map;

import static org.hamcrest.Matchers.arrayContainingInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.notNullValue;

public abstract class CloudAuthenticatorTestBase extends ESTestCase {

    protected static final String ORGANIZATION_ID = "test-org-id";
    protected static final String PROJECT_ID = "test-project-id";
    protected static final String PROJECT_TYPE = "elasticsearch";

    protected void assertProjectMetadata(Authentication authentication) {
        @SuppressWarnings("unchecked")
        var projectMetadata = (Map<String, Object>) authentication.getEffectiveSubject()
            .getMetadata()
            .get(CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY);
        assertThat(projectMetadata.get("project_type"), equalTo(PROJECT_TYPE));
        assertThat(projectMetadata.get("organization_id"), equalTo(ORGANIZATION_ID));
        assertThat(projectMetadata.get("project_id"), equalTo(PROJECT_ID));
        assertThat(authentication.getEffectiveSubject().getMetadata().get(CloudAuthenticationFields.MANAGED_BY), equalTo("cloud"));
    }

    protected void assertBasicAuthenticationResult(AuthenticationResult<Authentication> result) {
        assertThat(result, notNullValue());
        assertThat(result.isAuthenticated(), equalTo(true));

        Authentication authentication = result.getValue();
        assertThat(authentication, notNullValue());
    }

    protected void assertAuthenticationType(Authentication authentication, Authentication.AuthenticationType expectedType) {
        assertThat(authentication.getAuthenticationType(), equalTo(expectedType));
    }

    protected void assertUserDetails(Authentication authentication, String expectedPrincipal, String[] expectedRoles) {
        assertThat(authentication.getEffectiveSubject().getUser().principal(), equalTo(expectedPrincipal));
        assertThat(authentication.getEffectiveSubject().getUser().roles(), arrayContainingInAnyOrder(expectedRoles));
        assertThat(authentication.getEffectiveSubject().getUser().enabled(), equalTo(true));
        assertThat(authentication.getAuthenticatingSubject(), equalTo(authentication.getEffectiveSubject()));
    }
}
