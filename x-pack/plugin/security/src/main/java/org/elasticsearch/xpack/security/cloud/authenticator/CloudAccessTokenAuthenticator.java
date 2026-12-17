/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.authenticator;

import org.elasticsearch.action.ActionListener;
import org.elasticsearch.action.ActionRunnable;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.telemetry.metric.MeterRegistry;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.xpack.core.security.action.Grant;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.core.security.authc.AuthenticationToken;
import org.elasticsearch.xpack.core.security.authc.CustomTokenAuthenticator;
import org.elasticsearch.xpack.security.cloud.model.CloudAccessToken;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamService;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamUtils;
import org.elasticsearch.xpack.security.metric.InstrumentedSecurityActionListener;
import org.elasticsearch.xpack.security.metric.SecurityMetrics;

import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import static org.elasticsearch.xpack.security.authc.Authenticator.extractBearerTokenFromHeader;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.CLIENT_AUTHENTICATION_HEADER;

/**
 * Authenticator of cloud (prefixed, opaque) access token in serverless environment.
 *<p>
 * The UIAM service returns SAML attributes containing access and refresh tokens to a calling service such as Kibana.
 * These tokens may be subsequently used by that service for auth, which will be verified by this authenticator.
 * <p>
 * This class implements a custom access token authenticator that calls {@link UniversalIamService} to authenticate a cloud access token.
 * The successful authentication will return user information (e.g. userid, first/last name) and information about the user's access to
 * to the current project (that is, their roles)
 */
public class CloudAccessTokenAuthenticator implements CustomTokenAuthenticator {

    private final SecurityMetrics<AuthenticationResult<Authentication>> authenticationMetrics;
    private final Supplier<? extends UniversalIamService> uiamService;
    private final ThreadPool threadPool;

    public CloudAccessTokenAuthenticator(Supplier<? extends UniversalIamService> uiamService, ThreadPool threadPool, MeterRegistry meterRegistry) {
        this(uiamService, threadPool, meterRegistry, System::nanoTime);
    }

    CloudAccessTokenAuthenticator(
        Supplier<? extends UniversalIamService> uiamService,
        ThreadPool threadPool,
        MeterRegistry meterRegistry,
        LongSupplier nanoTimeSupplier
    ) {
        this.authenticationMetrics = new SecurityMetrics<>(
            CloudSecurityMetricType.CLOUD_AUTHC_TOKEN,
            meterRegistry,
            this::buildMetricAttributes,
            nanoTimeSupplier
        );
        this.uiamService = uiamService;
        this.threadPool = threadPool;
    }

    @Override
    public boolean supports(AuthenticationToken token) {
        return token instanceof CloudAccessToken;
    }

    /**
     * Extracts a {@link CloudAccessToken} from the thread context
     *
     * @see org.elasticsearch.xpack.security.authc.Authenticator#extractBearerTokenFromHeader(ThreadContext)
     */
    @Override
    public CloudAccessToken extractToken(ThreadContext threadContext) {
        SecureString token = extractBearerTokenFromHeader(threadContext);
        if (token != null && CloudAccessToken.hasCloudPrefix(token)) {
            SecureString clientCredentials = UniversalIamUtils.getHeaderValue(threadPool.getThreadContext(), CLIENT_AUTHENTICATION_HEADER);
            return new CloudAccessToken(token, clientCredentials);
        }
        return null;
    }

    @Override
    public AuthenticationToken extractGrantAccessToken(Grant grant) {
        if (Grant.ACCESS_TOKEN_GRANT_TYPE.equalsIgnoreCase(grant.getType()) && CloudAccessToken.hasCloudPrefix(grant.getAccessToken())) {
            Grant.ClientAuthentication clientAuthentication = grant.getClientAuthentication();
            return new CloudAccessToken(grant.getAccessToken(), clientAuthentication == null ? null : clientAuthentication.value());
        }
        return null;
    }

    @Override
    public void authenticate(
        @Nullable AuthenticationToken authenticationToken,
        ActionListener<AuthenticationResult<Authentication>> listener
    ) {
        if (false == authenticationToken instanceof CloudAccessToken) {
            listener.onResponse(AuthenticationResult.notHandled());
            return;
        }
        final CloudAccessToken cloudToken = (CloudAccessToken) authenticationToken;
        var instrumentedListener = InstrumentedSecurityActionListener.wrapForAuthc(authenticationMetrics, listener);
        if (cloudToken.getClientAuthenticationSharedSecret() == null) {
            instrumentedListener.onResponse(
                AuthenticationResult.terminate("request is missing " + CLIENT_AUTHENTICATION_HEADER + " value", null)
            );
        } else {
            threadPool.generic().execute(ActionRunnable.wrap(instrumentedListener, l -> doAuthenticate(cloudToken, l)));
        }
    }

    private void doAuthenticate(CloudAccessToken cloudAccessToken, ActionListener<AuthenticationResult<Authentication>> listener) {
        uiamService.get()
            .authenticate(
                cloudAccessToken,
                listener.delegateFailureAndWrap((l, authentication) -> l.onResponse(AuthenticationResult.success(authentication)))
            );
    }

    private Map<String, Object> buildMetricAttributes(AuthenticationResult<Authentication> result) {
        return Map.of();
    }
}
