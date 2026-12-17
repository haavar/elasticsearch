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
import org.elasticsearch.common.util.concurrent.EsExecutors;
import org.elasticsearch.telemetry.InstrumentType;
import org.elasticsearch.telemetry.Measurement;
import org.elasticsearch.telemetry.RecordingMeterRegistry;
import org.elasticsearch.threadpool.ThreadPool;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.AuthenticationResult;
import org.elasticsearch.xpack.core.security.authc.RealmConfig;
import org.elasticsearch.xpack.core.security.authc.Subject;
import org.elasticsearch.xpack.core.security.authc.saml.SingleSpSamlRealmSettings;
import org.elasticsearch.xpack.core.security.user.User;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;
import org.elasticsearch.xpack.security.cloud.model.CloudAccessToken;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamService;

import java.util.List;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.LongSupplier;

import static org.elasticsearch.test.ActionListenerUtils.anyActionListener;
import static org.elasticsearch.xpack.core.security.authc.Authentication.CredentialManagedBy.CLOUD;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.instanceOf;
import static org.hamcrest.Matchers.notNullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.ArgumentMatchers.anyString;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;
import static org.mockito.Mockito.when;

public class CloudAccessTokenAuthenticatorTests extends CloudAuthenticatorTestBase {

    private static final String USER_ID = "test-user-id";
    private static final String USER_EMAIL = "test@example.com";
    private static final String FIRST_NAME = "John";
    private static final String LAST_NAME = "Doe";
    private static final String CLOUD_SAML_NAME = "cloud-saml-kibana";

    public void testDoAuthenticate() {
        final List<String> roles = List.of("viewer", "editor");
        final TestNanoTimeSupplier nanoTimeSupplier = new TestNanoTimeSupplier(randomLongBetween(0, 100));
        final long executionTimeInMillis = randomLongBetween(1, 500);
        final UniversalIamService mockUiamService = mockUniversalIamService(roles, nanoTimeSupplier, executionTimeInMillis);
        final ThreadPool threadPool = mockThreadPool();
        final RecordingMeterRegistry registry = new RecordingMeterRegistry();

        final CloudAccessTokenAuthenticator authenticator = new CloudAccessTokenAuthenticator(
            () -> mockUiamService,
            threadPool,
            registry,
            nanoTimeSupplier
        );
        final CloudAccessToken accessToken = new CloudAccessToken(
            new SecureString("essu_" + randomAlphanumericOfLength(5)),
            new SecureString(randomAlphanumericOfLength(10))
        );

        PlainActionFuture<AuthenticationResult<Authentication>> listener = new PlainActionFuture<>();
        authenticator.authenticate(accessToken, listener);
        AuthenticationResult<Authentication> result = listener.actionGet();

        assertBasicAuthenticationResult(result);

        Authentication authentication = result.getValue();
        assertAuthenticationType(authentication, Authentication.AuthenticationType.TOKEN);
        assertUserDetails(authentication, USER_ID, roles.toArray(new String[0]));
        assertThat(authentication.getEffectiveSubject().getUser().fullName(), equalTo(FIRST_NAME + " " + LAST_NAME));
        assertThat(authentication.getEffectiveSubject().getUser().email(), equalTo(USER_EMAIL));

        assertThat(authentication.getAuthenticatingSubject().getRealm().getName(), equalTo(CLOUD_SAML_NAME));
        assertThat(authentication.getAuthenticatingSubject().getRealm().getType(), equalTo(SingleSpSamlRealmSettings.TYPE));

        assertProjectMetadata(authentication);

        List<Measurement> successMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.successMetricInfo().name());
        assertThat(successMeasurements.size(), equalTo(1));
        assertThat(successMeasurements.get(0).value(), equalTo(1L));

        List<Measurement> failureMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.failuresMetricInfo().name());
        assertThat(failureMeasurements.size(), equalTo(0));

        List<Measurement> timeMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_HISTOGRAM, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.timeMetricInfo().name());
        assertThat(timeMeasurements.size(), equalTo(1));
        assertThat(timeMeasurements.get(0).getLong(), equalTo(executionTimeInMillis));
    }

    public void testDoAuthenticateFailure() {
        final String errorMsg = "UIAM service failed";
        final TestNanoTimeSupplier nanoTimeSupplier = new TestNanoTimeSupplier(randomLongBetween(0, 100));
        final long executionTimeInMillis = randomLongBetween(1, 500);
        final UniversalIamService mockUiamService = mockFailingUniversalIamService(errorMsg, nanoTimeSupplier, executionTimeInMillis);
        final ThreadPool threadPool = mockThreadPool();
        final RecordingMeterRegistry registry = new RecordingMeterRegistry();

        final CloudAccessTokenAuthenticator authenticator = new CloudAccessTokenAuthenticator(
            () -> mockUiamService,
            threadPool,
            registry,
            nanoTimeSupplier
        );
        final CloudAccessToken accessToken = new CloudAccessToken(
            new SecureString("essu_" + randomAlphanumericOfLength(5)),
            new SecureString(randomAlphanumericOfLength(10))
        );

        PlainActionFuture<AuthenticationResult<Authentication>> listener = new PlainActionFuture<>();
        authenticator.authenticate(accessToken, listener);

        var e = expectThrows(ExecutionException.class, listener::get);
        assertThat(e.getCause(), instanceOf(ElasticsearchSecurityException.class));
        assertThat(e.getCause().getMessage(), equalTo(errorMsg));

        List<Measurement> failureMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.failuresMetricInfo().name());
        assertThat(failureMeasurements.size(), equalTo(1));
        assertThat(failureMeasurements.get(0).value(), equalTo(1L));

        List<Measurement> successMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.successMetricInfo().name());
        assertThat(successMeasurements.size(), equalTo(0));

        List<Measurement> timeMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_HISTOGRAM, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.timeMetricInfo().name());
        assertThat(timeMeasurements.size(), equalTo(1));
        assertThat(timeMeasurements.get(0).getLong(), equalTo(executionTimeInMillis));
    }

    public void testDoAuthenticateWithMissingClientAuth() throws Exception {
        final UniversalIamService mockUiamService = mock(UniversalIamService.class);
        final ThreadPool threadPool = mockThreadPool();
        final RecordingMeterRegistry registry = new RecordingMeterRegistry();

        final CloudAccessTokenAuthenticator authenticator = new CloudAccessTokenAuthenticator(() -> mockUiamService, threadPool, registry);
        final CloudAccessToken accessToken = new CloudAccessToken(new SecureString("essu_" + randomAlphanumericOfLength(5)), null);

        PlainActionFuture<AuthenticationResult<Authentication>> listener = new PlainActionFuture<>();
        authenticator.authenticate(accessToken, listener);
        AuthenticationResult<Authentication> result = listener.actionGet();
        assertThat(result, notNullValue());
        assertThat(result.isAuthenticated(), equalTo(false));
        assertThat(result.getStatus(), equalTo(AuthenticationResult.Status.TERMINATE));
        assertThat(result.getMessage(), containsString("request is missing X-Client-Authentication value"));

        List<Measurement> successMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.successMetricInfo().name());
        assertThat(successMeasurements.size(), equalTo(0));

        List<Measurement> failureMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_COUNTER, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.failuresMetricInfo().name());
        assertThat(failureMeasurements.size(), equalTo(1));
        assertThat(failureMeasurements.get(0).value(), equalTo(1L));

        List<Measurement> timeMeasurements = registry.getRecorder()
            .getMeasurements(InstrumentType.LONG_HISTOGRAM, CloudSecurityMetricType.CLOUD_AUTHC_TOKEN.timeMetricInfo().name());
        assertThat(timeMeasurements.size(), equalTo(1));
    }

    private static ThreadPool mockThreadPool() {
        final ThreadPool threadPool = mock(ThreadPool.class);
        when(threadPool.executor(anyString())).thenReturn(EsExecutors.DIRECT_EXECUTOR_SERVICE);
        when(threadPool.generic()).thenReturn(EsExecutors.DIRECT_EXECUTOR_SERVICE);
        return threadPool;
    }

    private UniversalIamService mockUniversalIamService(
        List<String> roles,
        TestNanoTimeSupplier nanoTimeSupplier,
        long executionTimeInMillis
    ) {
        UniversalIamService service = mock(UniversalIamService.class);
        User user = mockUser(roles);
        doAnswer(invocation -> {
            nanoTimeSupplier.advanceTime(TimeUnit.MILLISECONDS.toNanos(executionTimeInMillis));
            Authentication authentication = Authentication.newCloudAuthentication(
                Authentication.AuthenticationType.TOKEN,
                Subject.Type.USER,
                AuthenticationResult.success(
                    user,
                    Map.ofEntries(
                        Map.entry(
                            CloudAuthenticationFields.AUTHENTICATING_PROJECT_METADATA_KEY,
                            Map.ofEntries(
                                Map.entry("organization_id", ORGANIZATION_ID),
                                Map.entry("project_type", PROJECT_TYPE),
                                Map.entry("project_id", PROJECT_ID)
                            )
                        ),
                        Map.entry(CloudAuthenticationFields.MANAGED_BY, CLOUD.getDisplayName())
                    )
                ),
                "foo",
                new RealmConfig.RealmIdentifier("saml", CLOUD_SAML_NAME)
            );
            @SuppressWarnings("unchecked")
            var listener = ((ActionListener<Authentication>) invocation.getArgument(1));
            listener.onResponse(authentication);
            return null;
        }).when(service).authenticate(any(CloudAccessToken.class), anyActionListener());
        return service;
    }

    private UniversalIamService mockFailingUniversalIamService(
        String errorMsg,
        TestNanoTimeSupplier nanoTimeSupplier,
        long executionTimeInMillis
    ) {
        UniversalIamService service = mock(UniversalIamService.class);
        doAnswer(invocation -> {
            nanoTimeSupplier.advanceTime(TimeUnit.MILLISECONDS.toNanos(executionTimeInMillis));
            @SuppressWarnings("unchecked")
            var listener = (ActionListener<Authentication>) invocation.getArgument(1);
            listener.onFailure(new ElasticsearchSecurityException(errorMsg));
            return null;
        }).when(service).authenticate(any(CloudAccessToken.class), anyActionListener());
        return service;
    }

    private static User mockUser(List<String> roles) {
        User user = mock(User.class);
        when(user.principal()).thenReturn(USER_ID);
        when(user.roles()).thenReturn(roles.toArray(new String[0]));
        when(user.enabled()).thenReturn(true);
        when(user.fullName()).thenReturn(FIRST_NAME + " " + LAST_NAME);
        when(user.email()).thenReturn(USER_EMAIL);
        when(user.metadata()).thenReturn(
            Map.ofEntries(Map.entry("firstName", FIRST_NAME), Map.entry("lastName", LAST_NAME), Map.entry("email", USER_EMAIL))
        );
        return user;
    }

    static class TestNanoTimeSupplier implements LongSupplier {

        private long currentTime;

        TestNanoTimeSupplier(long initialTime) {
            this.currentTime = initialTime;
        }

        public void advanceTime(long timeToAdd) {
            this.currentTime += timeToAdd;
        }

        @Override
        public long getAsLong() {
            return currentTime;
        }
    }
}
