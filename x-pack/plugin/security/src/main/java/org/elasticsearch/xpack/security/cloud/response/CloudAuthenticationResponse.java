/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.common.Strings;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.xpack.core.security.authc.Subject;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticateProjectContext;
import org.elasticsearch.xpack.security.cloud.CloudCredentialsMetadata;

import java.io.IOException;
import java.util.List;
import java.util.Optional;

/**
 * Response of a successful cloud API key authentication against a serverless project.
 *
 * organizationId    the ID of the organization associated with the cloud API key.
 * contexts           the context holds information about requested project authentications
 * credentialsMetadata the metadata of the cloud API key which (among other information)
 *                            includes if the key is internal or not.
 * type              the type of authentication used (e.g. {@code api_key}).
 * apiKeyDescription the optional description of the cloud API key.
 */
public final class CloudAuthenticationResponse {

    @Nullable
    private final String organizationId;
    private final List<CloudAuthenticateProjectContext> contexts;

    @Nullable
    private final CloudCredentialsMetadata credentialsMetadata;

    @Nullable
    private final String type;

    @Nullable
    private final SecureString token;

    /**
     * The principal that was authenticated. Which subtype the response carries is determined by the {@code type} field of the
     * UIAM authentication response body ({@code api-key}, {@code user} or {@code organization-service-account}).
     */
    private sealed interface SubjectInfo permits ApiKeyInfo, UserInfo, ServiceAccountInfo {}

    public record ApiKeyInfo(String id, String description) implements SubjectInfo {}

    public record ServiceAccountInfo(String organizationServiceAccountId) implements SubjectInfo {}

    public record UserInfo(String userId, String email, String firstName, String lastName) implements SubjectInfo {
        public String fullName() {
            if (Strings.isNullOrEmpty(lastName)) {
                return firstName;
            }
            if (Strings.isNullOrEmpty(firstName)) {
                return lastName;
            }
            return firstName + " " + lastName;
        }
    }

    private final SubjectInfo subject;

    public static CloudAuthenticationResponse parse(byte[] data) throws IOException {
        return CloudAuthenticationResponseParser.parse(data);
    }

    public CloudAuthenticationResponse(
        String organizationId,
        ApiKeyInfo apiKey,
        List<CloudAuthenticateProjectContext> contexts,
        @Nullable CloudCredentialsMetadata credentialsMetadata,
        @Nullable String type,
        @Nullable SecureString token
    ) {
        this(
            Strings.requireNonBlank(organizationId, "organization_id must not be null or empty for API keys"),
            (SubjectInfo) apiKey,
            contexts,
            credentialsMetadata,
            type,
            token
        );
    }

    public CloudAuthenticationResponse(
        @Nullable String organizationId,
        UserInfo user,
        List<CloudAuthenticateProjectContext> contexts,
        @Nullable CloudCredentialsMetadata credentialsMetadata,
        @Nullable String type,
        @Nullable SecureString token
    ) {
        this(organizationId, (SubjectInfo) user, contexts, credentialsMetadata, type, token);
    }

    public CloudAuthenticationResponse(
        String organizationId,
        ServiceAccountInfo serviceAccount,
        List<CloudAuthenticateProjectContext> contexts,
        @Nullable CloudCredentialsMetadata credentialsMetadata,
        @Nullable String type,
        @Nullable SecureString token
    ) {
        this(
            Strings.requireNonBlank(organizationId, "organization_id must not be null or empty for organization service accounts"),
            (SubjectInfo) serviceAccount,
            contexts,
            credentialsMetadata,
            type,
            token
        );
    }

    private CloudAuthenticationResponse(
        @Nullable String organizationId,
        SubjectInfo subject,
        List<CloudAuthenticateProjectContext> contexts,
        @Nullable CloudCredentialsMetadata credentialsMetadata,
        @Nullable String type,
        @Nullable SecureString token
    ) {
        this.organizationId = organizationId;
        this.subject = subject;
        this.contexts = List.copyOf(contexts);
        this.credentialsMetadata = credentialsMetadata;
        this.type = type;
        this.token = token;
    }

    @Nullable
    public String getOrganizationId() {
        return organizationId;
    }

    public List<CloudAuthenticateProjectContext> getContexts() {
        return contexts;
    }

    public CloudCredentialsMetadata getCredentialsMetadata() {
        return credentialsMetadata;
    }

    public String getPrincipal() {
        return switch (subject) {
            case ApiKeyInfo apiKey -> apiKey.id();
            case UserInfo user -> user.userId();
            case ServiceAccountInfo serviceAccount -> serviceAccount.organizationServiceAccountId();
        };
    }

    @Nullable
    public String getPrincipalDescription() {
        return switch (subject) {
            case ApiKeyInfo apiKey -> apiKey.description();
            case UserInfo user -> user.userId();
            case ServiceAccountInfo serviceAccount -> serviceAccount.organizationServiceAccountId();
        };
    }

    @Nullable
    public String getType() {
        return type;
    }

    public Subject.Type getSubjectType() {
        return switch (subject) {
            case ApiKeyInfo apiKey -> Subject.Type.CLOUD_API_KEY;
            case UserInfo user -> Subject.Type.USER;
            case ServiceAccountInfo serviceAccount -> Subject.Type.CLOUD_SERVICE_ACCOUNT;
        };
    }

    @Nullable
    public SecureString getToken() {
        return token;
    }

    public Optional<UserInfo> getUserInfo() {
        return subject instanceof UserInfo user ? Optional.of(user) : Optional.empty();
    }

    public Optional<ApiKeyInfo> getApiKeyInfo() {
        return subject instanceof ApiKeyInfo apiKey ? Optional.of(apiKey) : Optional.empty();
    }

    public Optional<ServiceAccountInfo> getServiceAccountInfo() {
        return subject instanceof ServiceAccountInfo serviceAccount ? Optional.of(serviceAccount) : Optional.empty();
    }

    @Override
    public String toString() {
        final StringBuilder sb = new StringBuilder(getClass().getSimpleName());
        sb.append('{');
        sb.append("subject=[").append(subject).append(']');
        sb.append(", organizationId=[").append(getOrganizationId()).append(']');
        sb.append(", contexts=").append(getContexts());
        sb.append(", credentialsMetadata=").append(getCredentialsMetadata());
        sb.append(", type=[").append(getType()).append(']');
        sb.append('}');
        return sb.toString();
    }
}
