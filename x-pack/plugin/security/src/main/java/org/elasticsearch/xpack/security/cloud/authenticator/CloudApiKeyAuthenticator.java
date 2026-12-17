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
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.core.security.authc.AuthenticationToken;
import org.elasticsearch.xpack.core.security.authc.CustomAuthenticator;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;
import org.elasticsearch.xpack.security.cloud.model.CloudApiKey;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamService;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamUtils;
import org.elasticsearch.xpack.security.metric.InstrumentedSecurityActionListener;
import org.elasticsearch.xpack.security.metric.SecurityMetrics;

import java.util.Map;
import java.util.function.LongSupplier;
import java.util.function.Supplier;

import static org.elasticsearch.xpack.core.security.authc.AuthenticationField.API_KEY_INTERNAL_KEY;
import static org.elasticsearch.xpack.security.authc.Authenticator.extractApiKeyFromHeader;

/**
 * Authenticator of cloud API keys in serverless environment.
 *
 *<p>
 * This class implements the custom API key authenticator that calls the {@link UniversalIamService} to authenticate the cloud API key.
 * The successful authentication will return API key information (e.g. ID) and a list of assigned roles to the cloud API key.
 */
public class CloudApiKeyAuthenticator implements CustomAuthenticator {

    public static final String ATTRIBUTE_CLOUD_API_KEY_INTERNAL = "es_security_cloud_api_key_internal";

    private final SecurityMetrics<AuthenticationResult<Authentication>> authenticationMetrics;
    private final Supplier<? extends UniversalIamService> uiamService;
    private final ThreadPool threadPool;

    public CloudApiKeyAuthenticator(Supplier<? extends UniversalIamService> uiamService, ThreadPool threadPool, MeterRegistry meterRegistry) {
        this(uiamService, threadPool, meterRegistry, System::nanoTime);
    }

    public CloudApiKeyAuthenticator(
        Supplier<? extends UniversalIamService> uiamService,
        ThreadPool threadPool,
        MeterRegistry meterRegistry,
        LongSupplier nanoTimeSupplier
    ) {
        this.authenticationMetrics = new SecurityMetrics<>(
            CloudSecurityMetricType.CLOUD_AUTHC_API_KEY,
            meterRegistry,
            this::buildMetricAttributes,
            nanoTimeSupplier
        );
        this.uiamService = uiamService;
        this.threadPool = threadPool;
    }

    @Override
    public boolean supports(AuthenticationToken token) {
        return token instanceof CloudApiKey;
    }

    /**
     * Extracts a {@link CloudApiKey} from the given secure string if it starts with the cloud API key prefix.
     */
    @Override
    public AuthenticationToken extractToken(ThreadContext threadContext) {
        SecureString apiKeyCredentials = extractApiKeyFromHeader(threadContext);
        if (apiKeyCredentials != null) {
            if (CloudApiKey.hasCloudApiKeyPrefix(apiKeyCredentials)) {
                SecureString clientCredentials = UniversalIamUtils.getHeaderValue(
                    threadPool.getThreadContext(),
                    CloudAuthenticationFields.CLIENT_AUTHENTICATION_HEADER
                );
                return new CloudApiKey(apiKeyCredentials, clientCredentials);
            }
        }
        return null;
    }

    @Override
    public void authenticate(
        @Nullable AuthenticationToken authenticationToken,
        ActionListener<AuthenticationResult<Authentication>> listener
    ) {
        if (false == authenticationToken instanceof CloudApiKey) {
            listener.onResponse(AuthenticationResult.notHandled());
            return;
        }

        final CloudApiKey cloudApiKey = (CloudApiKey) authenticationToken;
        threadPool.generic().execute(ActionRunnable.wrap(listener, l -> doAuthenticate(cloudApiKey, l)));
    }

    protected void doAuthenticate(CloudApiKey cloudApiKey, ActionListener<AuthenticationResult<Authentication>> listener) {

        ActionListener<AuthenticationResult<Authentication>> instrumentedListener = InstrumentedSecurityActionListener.wrapForAuthc(
            authenticationMetrics,
            listener
        );

        uiamService.get()
            .authenticate(
                cloudApiKey,
                instrumentedListener.delegateFailureAndWrap(
                    (l, authentication) -> l.onResponse(AuthenticationResult.success(authentication))
                )
            );
    }

    private Map<String, Object> buildMetricAttributes(AuthenticationResult<Authentication> result) {
        if (result != null && result.getValue() != null) {
            return Map.of(
                ATTRIBUTE_CLOUD_API_KEY_INTERNAL,
                result.getValue().getAuthenticatingSubject().getUser().metadata().get(API_KEY_INTERNAL_KEY)
            );
        } else {
            return Map.of();
        }
    }
}
