/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.authenticator;

import org.elasticsearch.ElasticsearchSecurityException;
import org.elasticsearch.action.ActionListener;
import org.elasticsearch.action.support.PlainActionFuture;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.telemetry.InstrumentType;
import org.elasticsearch.telemetry.Measurement;
import org.elasticsearch.telemetry.RecordingMeterRegistry;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationField;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.core.security.authc.Subject;
import org.elasticsearch.xpack.core.security.user.User;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;
import org.elasticsearch.xpack.security.cloud.model.CloudApiKey;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamService;
import org.mockito.Mockito;

import java.util.List;
import java.util.Map;
import java.util.concurrent.CountDownLatch;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicReference;

import static org.elasticsearch.test.ActionListenerUtils.anyActionListener;
import static org.elasticsearch.xpack.security.cloud.authenticator.CloudApiKeyAuthenticator.ATTRIBUTE_CLOUD_API_KEY_INTERNAL;
import static org.hamcrest.Matchers.arrayContainingInAnyOrder;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.notNullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

public class CloudApiKeyAuthenticatorTests extends ESTestCase {

    private static final String ORGANIZATION_ID = "test-org-id";
    private static final String PROJECT_ID = "test-project-id";
    private static final String PROJECT_TYPE = "elasticsearch";
    private static final String API_KEY_ID = "test-api-key-id";
    private static final String API_KEY_NAME = "test-api-key-name";

    public void testDoAuthenticate() throws Exception {
        final List<String> roles = List.of("viewer", "editor");
        final boolean internal = randomBoolean();
        final UniversalIamService mockUiamService = mockUniversalIamService(roles, internal);
        final ThreadPool threadPool = mock(ThreadPool.class);
        final RecordingMeterRegistry registry = new RecordingMeterRegistry();

        final CloudApiKeyAuthenticator authenticator = new CloudApiKeyAuthenticator(() -> mockUiamService, threadPool, registry);
        final CloudApiKey cloudApiKey = new CloudApiKey(
            new SecureString("essu_test-api-key".toCharArray()),
            randomBoolean() ? new SecureString("shared-secret".toCharArray()) : null
        );

        final CountDownLatch latch = new CountDownLatch(1);
        final AtomicReference<AuthenticationResult<Authentication>> resultRef = new AtomicReference<>();
        final AtomicReference<Exception> exceptionRef = new AtomicReference<>();

        ActionListener<AuthenticationResult<Authentication>> dummyListener = new ActionListener<>() {
            @Override
            public void onResponse(AuthenticationResult<Authentication> result) {
                resultRef.set(result);
                latch.countDown();
            }

            @Override
            public void onFailure(Exception e) {
                exceptionRef.set(e);
                latch.countDown();
            }
        };

        authenticator.doAuthenticate(cloudApiKey, dummyListener);

        latch.await();

        if (exceptionRef.get() != null) {
            throw new AssertionError("Authentication failed with exception", exceptionRef.get());
        }

        AuthenticationResult<Authentication> result = resultRef.get();
        assertThat(result, notNullValue());
        assertThat(result.isAuthenticated(), equalTo(true));

        Authentication authentication = result.getValue();
        assertThat(authentication, notNullValue());
        assertThat(authentication.isCloudApiKey(), equalTo(true));
        assertThat(authentication.getEffectiveSubject().getUser().principal(), equalTo(API_KEY_ID));
        assertThat(authentication.getEffectiveSubject().getUser().roles(), arrayContainingInAnyOrder(roles.toArray()));
        assertThat(authentication.getEffectiveSubject().getUser().enabled(), equalTo(true));
        assertThat(
            authentication.getEffectiveSubject().getUser().metadata().get(AuthenticationField.API_KEY_INTERNAL_KEY),
            equalTo(internal)
        );
        assertThat(
            authentication.getEffectiveSubject().getUser().metadata().get(AuthenticationField.API_KEY_NAME_KEY),
            equalTo(API_KEY_NAME)
        );
        assertThat(authentication.getAuthenticatingSubject(), equalTo(authentication.getEffectiveSubject()));

        @SuppressWarnings("unchecked")
        var projectMetadata = (java.util.Map<String, Object>) authentication.getEffectiveSubject()
            .getMetadata()
            .get(CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY);
        assertThat(projectMetadata.get("project_type"), equalTo(PROJECT_TYPE));
        assertThat(projectMetadata.get("organization_id"), equalTo(ORGANIZATION_ID));
        assertThat(projectMetadata.get("project_id"), equalTo(PROJECT_ID));
        List<Measurement> measurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_API_KEY.successMetricInfo().name());
        assertThat(measurements.size(), equalTo(1));
        assertThat(measurements.get(0).value(), equalTo(1L));
        assertThat(measurements.get(0).attributes().get(ATTRIBUTE_CLOUD_API_KEY_INTERNAL), equalTo(internal));
    }

    public void testDoAuthenticateFailure() throws Exception {
        final String errorMsg = "UIAM service failed";
        final UniversalIamService mockUiamService = mockFailingUniversalIamService(errorMsg);
        final ThreadPool threadPool = mock(ThreadPool.class);
        final RecordingMeterRegistry registry = new RecordingMeterRegistry();

        final CloudApiKeyAuthenticator authenticator = new CloudApiKeyAuthenticator(() -> mockUiamService, threadPool, registry);
        final CloudApiKey cloudApiKey = new CloudApiKey(
            new SecureString("essu_test-api-key".toCharArray()),
            randomBoolean() ? new SecureString("shared-secret".toCharArray()) : null
        );

        PlainActionFuture<AuthenticationResult<Authentication>> listener = new PlainActionFuture<>();
        authenticator.doAuthenticate(cloudApiKey, listener);

        var e = expectThrows(ExecutionException.class, listener::get);
        assertThat(e.getCause(), instanceOf(ElasticsearchSecurityException.class));
        assertThat(e.getCause().getMessage(), equalTo(errorMsg));

        List<Measurement> measurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_API_KEY.failuresMetricInfo().name());
        assertThat(measurements.size(), equalTo(1));
        assertThat(measurements.get(0).value(), equalTo(1L));

    }

    private UniversalIamService mockUniversalIamService(List<String> roles, boolean internal) {
        UniversalIamService service = mock(UniversalIamService.class);
        User user = mock(User.class);
        Mockito.when(user.principal()).thenReturn(API_KEY_ID);
        Mockito.when(user.roles()).thenReturn(roles.toArray(new String[0]));
        Mockito.when(user.enabled()).thenReturn(true);
        Mockito.when(user.metadata())
            .thenReturn(Map.of(AuthenticationField.API_KEY_INTERNAL_KEY, internal, AuthenticationField.API_KEY_NAME_KEY, API_KEY_NAME));
        doAnswer(invocation -> {
            Authentication authentication = Authentication.newCloudAuthentication(
                Authentication.AuthenticationType.API_KEY,
                Subject.Type.CLOUD_API_KEY,
                AuthenticationResult.success(
                    user,
                    Map.of(
                        CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY,
                        Map.of("organization_id", ORGANIZATION_ID, "project_type", PROJECT_TYPE, "project_id", PROJECT_ID)
                    )
                ),
                "foo",
                null
            );
            @SuppressWarnings({ "unchecked" })
            var listener = (ActionListener<Authentication>) invocation.getArgument(1);
            listener.onResponse(authentication);
            return null;
        }).when(service).authenticate(any(CloudApiKey.class), anyActionListener());
        return service;
    }

    private UniversalIamService mockFailingUniversalIamService(String errorMsg) {
        UniversalIamService service = mock(UniversalIamService.class);
        doAnswer(invocation -> {
            @SuppressWarnings({ "unchecked" })
            var listener = (ActionListener<AuthenticationResult<Authentication>>) invocation.getArgument(1);
            listener.onFailure(new ElasticsearchSecurityException(errorMsg));
            return null;
        }).when(service).authenticate(any(CloudApiKey.class), anyActionListener());
        return service;
    }
}
