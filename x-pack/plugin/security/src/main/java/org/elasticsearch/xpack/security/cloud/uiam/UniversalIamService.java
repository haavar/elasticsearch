/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.elasticsearch.ElasticsearchSecurityException;
import org.elasticsearch.action.ActionListener;
import org.elasticsearch.common.Strings;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.logging.LogManager;
import org.elasticsearch.logging.Logger;
import org.elasticsearch.node.Node;
import org.elasticsearch.rest.RestStatus;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationField;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.core.security.authc.RealmConfig;
import org.elasticsearch.xpack.core.security.authc.Subject;
import org.elasticsearch.xpack.core.security.user.User;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticateProjectContext;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;
import org.elasticsearch.xpack.security.cloud.CloudCredentialsMetadata;
import org.elasticsearch.xpack.security.cloud.CloudTokenAuthenticationRequest;
import org.elasticsearch.xpack.security.cloud.IamProjectResource;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;
import org.elasticsearch.xpack.security.cloud.response.CloudAuthenticationResponse;

import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.function.Supplier;
import java.util.stream.Stream;

import static org.elasticsearch.xpack.core.security.authc.Authentication.CredentialManagedBy.CLOUD;
import static org.elasticsearch.xpack.core.security.authc.DefaultAuthenticationFailureHandler.ACCESS_DENIED_METADATA_KEY;

/**
 * Cloud token service handles authentication of cloud API keys (Authorization: ApiKey ...) and access tokens (Authorization: Bearer jwt)
 * against the universal IAM service. It uses the {@link UniversalIamClient} to make requests to the IAM service. It calls the regional
 * UIAM service whose URL is configured via the TODO add link back
 */
public class UniversalIamService {

    protected static final Logger logger = LogManager.getLogger(UniversalIamService.class);

    protected final String nodeName;
    protected final UniversalIamClient client;
    protected final ThreadPool threadPool;
    protected final Supplier<IamProjectResource> iamProjectResourceSupplier;
    protected final Supplier<RealmConfig.RealmIdentifier> samlRealmIdentifierSupplier;
    protected final Supplier<Set<String>> excludedRolesSupplier;

    public UniversalIamService(
        Settings settings,
        UniversalIamClient client,
        ThreadPool threadPool,
        Supplier<IamProjectResource> iamProjectResourceSupplier,
        Supplier<RealmConfig.RealmIdentifier> samlRealmIdentifierSupplier,
        Supplier<Set<String>> excludedRolesSupplier
    ) {
        this.nodeName = Node.NODE_NAME_SETTING.get(settings);
        this.client = client;
        this.threadPool = threadPool;
        this.iamProjectResourceSupplier = iamProjectResourceSupplier;
        this.samlRealmIdentifierSupplier = samlRealmIdentifierSupplier;
        this.excludedRolesSupplier = excludedRolesSupplier;
    }

    public void authenticate(CloudToken token, ActionListener<Authentication> listener) {
        final IamProjectResource iamProjectResource = iamProjectResourceSupplier.get();
        final CloudTokenAuthenticationRequest authenticationRequest = new CloudTokenAuthenticationRequest(
            List.of(iamProjectResource),
            token,
            false
        );
        authenticate(authenticationRequest, iamProjectResource, listener);
    }

    /**
     * Authenticates a cloud API key against the universal IAM service.
     *
     * @param listener the listener to notify with the authentication result.
     */
    public void authenticate(
        CloudTokenAuthenticationRequest request,
        IamProjectResource iamProjectResource,
        ActionListener<Authentication> listener
    ) {
        doAuthenticate(request, iamProjectResource, ActionListener.wrap(authentication -> {
            captureAuthenticatingToken(request);
            listener.onResponse(authentication);
        }, listener::onFailure));
    }

    protected void captureAuthenticatingToken(CloudTokenAuthenticationRequest request) {
        // only for serverless
    }

    protected void doAuthenticate(
        CloudTokenAuthenticationRequest request,
        IamProjectResource iamProjectResource,
        ActionListener<Authentication> listener
    ) {
        String logPrefix = request.token().getName();
        client.authenticateProject(request, "authenticate", ActionListener.wrap(response -> {
            logger.debug("Got response from universal IAM service for authentication with {} [{}]", logPrefix, response);
            if (response.getContexts().size() != 1) {
                warnAndFailWithInternalError(
                    listener,
                    iamProjectResource.projectId(),
                    logPrefix,
                    new IllegalStateException("expected 1 authentication context, but got [" + response.getContexts().size() + "]")
                );
                return;
            }
            final CloudAuthenticateProjectContext context = response.getContexts().getFirst();
            if (false == context.project().equals(iamProjectResource)) {
                warnAndFailWithInternalError(
                    listener,
                    iamProjectResource.projectId(),
                    logPrefix,
                    new IllegalStateException(
                        "expected authentication context for project [" + iamProjectResource + "], but got [" + context.project() + "]"
                    )
                );
                return;
            }
            if (context.applicationRoles().isEmpty() || context.applicationRoles().stream().allMatch(Strings::isNullOrBlank)) {
                logger.debug(
                    "Authorization failed for {} [{}]. No roles assigned to project [{}]",
                    logPrefix,
                    response.getPrincipal(),
                    iamProjectResource
                );
                listener.onFailure(createAuthorizationException(iamProjectResource.projectId(), logPrefix));
                return;
            }
            final List<String> limitedByRoles = resolveLimitedByApplicationRoles(context);
            if (limitedByRoles != null && limitedByRoles.isEmpty()) {
                logger.debug(
                    "Authorization failed for {} [{}]. Empty limited-by roles for project [{}]",
                    logPrefix,
                    response.getPrincipal(),
                    iamProjectResource
                );
                listener.onFailure(createAuthorizationException(iamProjectResource.projectId(), logPrefix));
                return;
            }
            final Set<String> rolesToExclude = excludedRolesSupplier.get();
            final List<String> assignedRoles = excludeRoles(context.applicationRoles(), rolesToExclude);
            final List<String> effectiveLimitedByRoles = limitedByRoles == null ? null : excludeRoles(limitedByRoles, rolesToExclude);
            if (logger.isInfoEnabled()
                && (assignedRoles.size() != context.applicationRoles().size()
                    || (limitedByRoles != null && effectiveLimitedByRoles.size() != limitedByRoles.size()))) {
                final List<String> excludedRoles = Stream.concat(
                    context.applicationRoles().stream(),
                    limitedByRoles == null ? Stream.empty() : limitedByRoles.stream()
                ).filter(rolesToExclude::contains).distinct().toList();
                logger.info(
                    "Excluded roles {} from {} [{}] for project [{}]",
                    excludedRoles,
                    logPrefix,
                    response.getPrincipal(),
                    iamProjectResource
                );
            }
            final User user = new User(
                response.getPrincipal(), // username == cloud API key ID, user ID, or service account ID
                assignedRoles.toArray(new String[0]),
                response.getUserInfo().map(CloudAuthenticationResponse.UserInfo::fullName).orElse(null),
                response.getUserInfo().map(CloudAuthenticationResponse.UserInfo::email).orElse(null),
                buildUserMetadata(response),
                true
            );
            final AuthenticationResult<User> result = AuthenticationResult.success(
                user,
                buildAuthenticationMetadata(response.getOrganizationId(), context.project(), effectiveLimitedByRoles)
            );
            final Authentication authentication = buildAuthentication(request.token(), response, result);
            listener.onResponse(authentication);
        }, ex -> {
            if (ex instanceof ElasticsearchSecurityException ese) {
                logger.debug(() -> "Failed to authenticate " + logPrefix + " against universal IAM service", ex);
                listener.onFailure(createAuthenticationException(iamProjectResource.projectId(), logPrefix, ese));
            } else {
                warnAndFailWithInternalError(listener, iamProjectResource.projectId(), logPrefix, ex);
            }
        }));
    }

    /**
     * Resolves the limited-by application roles that cap the effective access of the authenticating subject. Any UIAM
     * subject type can be capped. Returns {@code null} if the subject's access is not limited. Blank role names are
     * dropped, so a non-null empty list means the subject has no effective access and callers must fail authorization
     * (fail-closed).
     */
    @Nullable
    private static List<String> resolveLimitedByApplicationRoles(CloudAuthenticateProjectContext context) {
        final List<String> limitedByApplicationRoles = context.limitedByApplicationRoles();
        if (limitedByApplicationRoles == null) {
            return null;
        }
        return limitedByApplicationRoles.stream().filter(r -> Strings.isNullOrBlank(r) == false).toList();
    }

    private static List<String> excludeRoles(List<String> roles, Set<String> excludedRoles) {
        if (excludedRoles.isEmpty()) {
            return roles;
        }
        return roles.stream().filter(role -> excludedRoles.contains(role) == false).toList();
    }

    private Authentication buildAuthentication(CloudToken token, CloudAuthenticationResponse response, AuthenticationResult<User> result) {
        final Authentication.AuthenticationType authType = token.getAuthenticationType();
        final Subject.Type subjectType = response.getSubjectType();
        final RealmConfig.RealmIdentifier realm;
        if (subjectType == Subject.Type.USER) {
            realm = samlRealmIdentifierSupplier.get();
        } else {
            realm = null;
        }
        return Authentication.newCloudAuthentication(authType, subjectType, result, nodeName, realm);
    }

    private static Map<String, Object> buildAuthenticationMetadata(
        @Nullable String organizationId,
        IamProjectResource project,
        @Nullable List<String> limitedByApplicationRoles
    ) {
        final Map<String, Object> projectMetadata;
        if (organizationId != null) {
            projectMetadata = Map.of(
                "project_type",
                project.projectType(),
                "project_id",
                project.projectId(),
                "organization_id",
                organizationId
            );
        } else {
            projectMetadata = Map.of("project_type", project.projectType(), "project_id", project.projectId());
        }
        if (limitedByApplicationRoles != null) {
            return Map.of(
                CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY,
                projectMetadata,
                CloudAuthenticationFields.MANAGED_BY,
                CLOUD.getDisplayName(),
                AuthenticationField.CLOUD_LIMITED_BY_ROLES_KEY,
                limitedByApplicationRoles
            );
        }
        return Map.of(
            CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY,
            projectMetadata,
            CloudAuthenticationFields.MANAGED_BY,
            CLOUD.getDisplayName()
        );
    }

    // TODO API key reference
    private static Map<String, Object> buildUserMetadata(final CloudAuthenticationResponse response) {
        final CloudCredentialsMetadata credentialsMetadata = response.getCredentialsMetadata();
        if (credentialsMetadata == null) {
            return Map.of();
        }
        return response.getApiKeyInfo()
            .map(apiKey -> apiKeyUserMetadata(credentialsMetadata.internal(), apiKey.description()))
            .orElse(Map.of());
    }

    private static Map<String, Object> apiKeyUserMetadata(boolean internal, @Nullable String description) {
        if (description == null) {
            return Map.of(AuthenticationField.API_KEY_INTERNAL_KEY, internal);
        } else {
            return Map.ofEntries(
                Map.entry(AuthenticationField.API_KEY_INTERNAL_KEY, internal),
                Map.entry(AuthenticationField.API_KEY_NAME_KEY, description)
            );
        }
    }

    private static void warnAndFailWithInternalError(ActionListener<?> listener, String projectId, String logPrefix, Exception ex) {
        logger.warn(() -> "Unexpected exception during " + logPrefix + " authentication", ex);
        listener.onFailure(
            new ElasticsearchSecurityException(
                Strings.format("unexpected error authenticating " + logPrefix + " for project [%s]", projectId),
                RestStatus.INTERNAL_SERVER_ERROR
            )
        );
    }

    private static ElasticsearchSecurityException createAuthenticationException(String projectId, String logPrefix) {
        return createAuthenticationException(projectId, logPrefix, null);
    }

    private static ElasticsearchSecurityException createAuthenticationException(
        String projectId,
        String tokenType,
        @Nullable ElasticsearchSecurityException ex
    ) {
        return new ElasticsearchSecurityException(
            Strings.format("failed to authenticate " + tokenType + " for project [%s]", projectId),
            RestStatus.UNAUTHORIZED,
            ex
        );
    }

    private static ElasticsearchSecurityException createAuthorizationException(String projectId, String logPrefix) {
        return createAuthorizationException(projectId, null, logPrefix);
    }

    private static ElasticsearchSecurityException createAuthorizationException(
        String projectId,
        @Nullable ElasticsearchSecurityException ex,
        String logPrefix
    ) {
        ElasticsearchSecurityException ese = new ElasticsearchSecurityException(
            Strings.format("failed to authorize " + logPrefix + " for project [%s]", projectId),
            RestStatus.FORBIDDEN,
            ex
        );
        ese.addMetadata(ACCESS_DENIED_METADATA_KEY, "true");
        return ese;
    }

}
