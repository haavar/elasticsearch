/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import com.sun.net.httpserver.HttpsConfigurator;
import com.sun.net.httpserver.HttpsParameters;
import com.sun.net.httpserver.HttpsServer;

import org.apache.hc.client5.http.ConnectTimeoutException;
import org.apache.hc.client5.http.HttpHostConnectException;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient;
import org.apache.hc.core5.http.ConnectionClosedException;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.message.BasicHttpRequest;
import org.apache.hc.core5.http.message.BasicHttpResponse;
import org.apache.hc.core5.http2.H2StreamResetException;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.apache.logging.log4j.Level;
import org.elasticsearch.ElasticsearchSecurityException;
import org.elasticsearch.action.support.PlainActionFuture;
import org.elasticsearch.common.Strings;
import org.elasticsearch.common.bytes.BytesReference;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.settings.SettingsException;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.common.xcontent.XContentHelper;
import org.elasticsearch.core.CheckedConsumer;
import org.elasticsearch.core.SuppressForbidden;
import org.elasticsearch.env.Environment;
import org.elasticsearch.mocksocket.MockHttpServer;
import org.elasticsearch.test.ESTestCase;
import org.elasticsearch.test.MockLog;
import org.elasticsearch.test.http.MockRequest;
import org.elasticsearch.test.http.MockResponse;
import org.elasticsearch.test.http.MockWebServer;
import org.elasticsearch.test.rest.ObjectPath;
import org.elasticsearch.watcher.FileWatcher;
import org.elasticsearch.watcher.ResourceWatcherService;
import org.elasticsearch.xcontent.XContentBuilder;
import org.elasticsearch.xcontent.XContentFactory;
import org.elasticsearch.xcontent.json.JsonXContent;
import org.elasticsearch.xpack.core.ssl.SslSettingsLoader;
import org.elasticsearch.xpack.security.cloud.CloudGrantApiKeyRequest;
import org.elasticsearch.xpack.security.cloud.CloudTokenAuthenticationRequest;
import org.elasticsearch.xpack.security.cloud.IamProjectResource;
import org.elasticsearch.xpack.security.cloud.model.CloudAccessToken;
import org.elasticsearch.xpack.security.cloud.model.CloudApiKey;
import org.elasticsearch.xpack.security.cloud.model.CloudRequestScopedToken;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;
import org.elasticsearch.xpack.security.cloud.response.CloudAuthenticationResponse;
import org.elasticsearch.xpack.security.cloud.response.CloudGrantApiKeyResponse;
import org.junit.After;
import org.junit.Before;

import java.io.IOException;
import java.io.OutputStream;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URISyntaxException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.atomic.AtomicInteger;
import java.util.concurrent.atomic.AtomicReference;

import javax.net.ssl.SSLContext;
import javax.net.ssl.SSLHandshakeException;

import static java.nio.file.Files.setLastModifiedTime;
import static java.nio.file.attribute.FileTime.fromMillis;
import static org.elasticsearch.test.TestMatchers.throwableWithMessage;
import static org.elasticsearch.test.hamcrest.OptionalMatchers.isPresent;
import static org.hamcrest.Matchers.contains;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.empty;
import static org.hamcrest.Matchers.equalTo;
import static org.hamcrest.Matchers.hasSize;
import static org.hamcrest.Matchers.nullValue;
import static org.mockito.ArgumentMatchers.any;
import static org.mockito.Mockito.doAnswer;
import static org.mockito.Mockito.mock;

public class UniversalIamClientTests extends ESTestCase {

    private Environment env;
    private MockWebServer server;
    private final String uiamErrorResponse = """
        {
          "request_id": "4aa826576ae351f72ec395791099be34",
          "error": {
            "message": "Authentication failed",
            "type": "AUTHENTICATION.API_KEY",
            "resource": "vEfON5QWp9xDtQHzdlCM",
            "code": "0x2BAD"
          }
        }
        """;

    @Before
    public void setUpServer() throws Exception {
        env = newEnvironment();
        final Path keystorePath = getDataPath("ssl/server.p12");
        final Settings settings = Settings.builder().put("ssl.keystore.path", keystorePath).build();
        final SSLContext sslContext = SslSettingsLoader.load(settings, "ssl.", env).createSslContext();
        server = new MockWebServer(sslContext, false);
        server.start();
    }

    @After
    public void stopServer() {
        server.close();
    }

    public void testAuthenticateSingleProjectWithApiKeyAndClientAuth() throws Exception {
        verifyAuthenticateApiKey(false, new SecureString(randomAlphanumericOfLength(36).toCharArray()));
    }

    public void testAuthenticateMultipleProjectWithOpaqueAccessTokenAndClientAuth() throws Exception {
        final SecureString token = new SecureString(("essu_" + randomAlphanumericOfLength(48)).toCharArray());
        final SecureString sharedSecret = new SecureString(randomAlphanumericOfLength(24).toCharArray());

        verifyAuthenticateAccessToken(
            randomIntBetween(2, 8),
            randomIntBetween(100000000, 999999999),
            new CloudAccessToken(token, sharedSecret),
            token,
            sharedSecret
        );
    }

    public void testAuthenticateAndRetrieveRequestScopedToken() throws Exception {
        verifyAuthenticateApiKey(true, null);
    }

    private void verifyAuthenticateApiKey(boolean includeToken, SecureString sharedSecret) throws Exception {
        final String apiKeyId = randomAlphaOfLength(18);
        final String apiKeyName = randomAlphaOfLength(36);
        final String orgId = Integer.toString(randomIntBetween(100000000, 999999999));

        final String projectId = randomAlphanumericOfLength(32);
        final String projectType = randomFrom("elasticsearch", "observability", "security");
        final List<String> roles = List.of(randomAlphaOfLengthBetween(4, 12), randomAlphaOfLengthBetween(4, 12));
        final String responseToken = includeToken ? randomAlphanumericOfLength(18) : null;

        final String responseBody = apiKeyResponseBody(apiKeyId, apiKeyName, orgId, projectId, projectType, roles, responseToken);

        server.enqueue(response(200, responseBody));

        final SecureString apiKeyValue = randomApiKey();
        final CloudToken credential = new CloudApiKey(apiKeyValue, sharedSecret);
        final IamProjectResource iamProjectResource = new IamProjectResource(projectId, orgId, projectType);
        final CloudAuthenticationResponse response = tryAuthenticateProjects(
            new CloudTokenAuthenticationRequest(List.of(iamProjectResource), credential, includeToken)
        );

        assertThat(response.getOrganizationId(), equalTo(orgId));
        assertThat(response.getPrincipal(), equalTo(apiKeyId));
        assertThat(response.getContexts(), hasSize(1));
        assertThat(response.getContexts().getFirst().project(), equalTo(iamProjectResource));
        assertThat(response.getContexts().getFirst().applicationRoles(), containsInAnyOrder(roles.toArray()));

        assertThat(response.getApiKeyInfo(), isPresent());

        final MockRequest httpReq = server.takeRequest();
        if (includeToken) {
            assertThat(
                httpReq.getUri(),
                equalTo(new URI("/uiam/api/v1/authentication/_authenticate?with_limited_by=true&include_token=true"))
            );
        } else {
            assertThat(httpReq.getUri(), equalTo(new URI("/uiam/api/v1/authentication/_authenticate?with_limited_by=true")));
        }
        assertThat(httpReq.getHeaders().get("Authorization"), contains("ApiKey " + apiKeyValue));
        if (sharedSecret == null) {
            assertThat(httpReq.getHeaders().get("X-Client-Authentication"), nullValue());
        } else {
            assertThat(httpReq.getHeaders().get("X-Client-Authentication"), contains(sharedSecret.toString()));
        }
    }

    private void verifyAuthenticateAccessToken(
        int numberOfProjects,
        int userId,
        CloudToken credential,
        SecureString token,
        SecureString sharedSecret
    ) throws Exception {
        final String firstName = randomAlphaOfLength(1).toUpperCase(Locale.ROOT) + randomAlphaOfLengthBetween(1, 8);
        final String lastName = randomAlphaOfLength(1).toUpperCase(Locale.ROOT) + randomAlphaOfLengthBetween(1, 8);
        final String email = firstName + "." + lastName + "@" + randomAlphaOfLength(8) + "." + randomAlphaOfLength(2);

        final String orgId = randomBoolean() ? Integer.toString(randomIntBetween(100000000, 999999999)) : null;

        final List<IamProjectResource> projects = new ArrayList<>(numberOfProjects);
        final List<List<String>> roles = new ArrayList<>(numberOfProjects);
        final List<Map<String, Object>> contexts = new ArrayList<>(numberOfProjects);
        final String projectOrgId = Integer.toString(randomIntBetween(100000000, 999999999));
        for (int i = 0; i < numberOfProjects; i++) {
            final IamProjectResource project = new IamProjectResource(
                randomIdentifier(),
                projectOrgId,
                randomFrom("elasticsearch", "observability", "security")
            );
            projects.add(project);

            final List<String> projectRoles = randomList(0, 3, () -> randomAlphaOfLengthBetween(3, 8));
            roles.add(projectRoles);

            contexts.add(
                Map.ofEntries(
                    Map.entry("project_id", project.projectId()),
                    Map.entry("project_organization_id", project.organizationId()),
                    Map.entry("project_type", project.projectType()),
                    Map.entry("application_roles", projectRoles)
                )
            );
        }

        final Map<String, Object> responseEntries = new HashMap<>();
        responseEntries.put("type", "user");
        responseEntries.put("user_id", userId);
        responseEntries.put("email", email);
        responseEntries.put("first_name", firstName);
        responseEntries.put("last_name", lastName);
        if (orgId != null) {
            responseEntries.put("organization_id", orgId);
        }
        responseEntries.put("contexts", contexts);
        responseEntries.put(
            "credentials",
            Map.ofEntries(
                Map.entry("type", "token"),
                Map.entry("creation", "2025-04-03T02:01:00Z"),
                Map.entry("expiration", "2025-06-07T08:09:10+11:00"),
                Map.entry("internal", true)
            )
        );
        final String responseBody = toJson(responseEntries);

        server.enqueue(response(200, responseBody));

        final CloudAuthenticationResponse response = tryAuthenticateProjects(
            new CloudTokenAuthenticationRequest(projects, credential, false)
        );

        assertThat(response.getOrganizationId(), equalTo(orgId));
        assertThat(response.getPrincipal(), equalTo(String.valueOf(userId)));
        assertThat(response.getContexts(), hasSize(numberOfProjects));
        for (int i = 0; i < numberOfProjects; i++) {
            assertThat(response.getContexts().get(i).project(), equalTo(projects.get(i)));
            assertThat(response.getContexts().get(i).applicationRoles(), equalTo(roles.get(i)));
        }

        assertThat(response.getUserInfo(), isPresent());

        final MockRequest httpReq = server.takeRequest();
        assertThat(httpReq.getUri(), equalTo(new URI("/uiam/api/v1/authentication/_authenticate?with_limited_by=true")));
        assertThat(httpReq.getHeaders().get("Authorization"), contains("Bearer " + token));
        assertThat(httpReq.getHeaders().get("X-Client-Authentication"), contains(sharedSecret.toString()));

        final ObjectPath requestBody = new ObjectPath(XContentHelper.convertToMap(JsonXContent.jsonXContent, httpReq.getBody(), true));
        assertThat(requestBody.evaluateArraySize("contexts"), equalTo(numberOfProjects));
        for (int i = 0; i < numberOfProjects; i++) {
            assertThat(requestBody.evaluate("contexts." + i + ".type"), equalTo("project"));
            assertThat(requestBody.evaluate("contexts." + i + ".project_id"), equalTo(projects.get(i).projectId()));
            assertThat(requestBody.evaluate("contexts." + i + ".project_organization_id"), equalTo(projectOrgId));
            assertThat(requestBody.evaluate("contexts." + i + ".project_type"), equalTo(projects.get(i).projectType()));
        }
    }

    public void testMutualTlsWithTrustedClientCertificate() throws Exception {
        try (MockWebServer mtlsServer = startMutualTlsServer()) {
            final String apiKeyId = randomAlphaOfLength(18);
            final String orgId = Integer.toString(randomIntBetween(100000000, 999999999));
            final String projectId = randomAlphanumericOfLength(32);
            mtlsServer.enqueue(
                response(
                    200,
                    apiKeyResponseBody(apiKeyId, randomAlphaOfLength(12), orgId, projectId, "elasticsearch", List.of("viewer"), null)
                )
            );

            final CloudAuthenticationResponse response = authenticateAgainst(
                mtlsServer,
                Settings.builder()
                    .put("serverless.universal_iam_service.ssl.certificate", getDataPath("ssl/client.crt"))
                    .put("serverless.universal_iam_service.ssl.key", getDataPath("ssl/client.key"))
            );

            assertThat(response.getPrincipal(), equalTo(apiKeyId));
            assertThat(mtlsServer.requests(), hasSize(1));
        }
    }

    public void testClientRefusesToStartWithoutClientCertificate() throws Exception {
        try (MockWebServer mtlsServer = startMutualTlsServer()) {
            final SettingsException e = expectThrows(SettingsException.class, () -> authenticateAgainst(mtlsServer, Settings.builder()));
            assertThat(e.getMessage(), containsString("always use mutual TLS"));
            assertThat(e.getMessage(), containsString("serverless.universal_iam_service.ssl.certificate"));
            assertThat("nothing may be sent without a client certificate", mtlsServer.requests(), empty());
        }
    }

    public void testMutualTlsFailsWithUntrustedClientCertificate() throws Exception {
        try (MockWebServer mtlsServer = startMutualTlsServer()) {
            mtlsServer.enqueue(response(200, "{}"));

            expectThrows(
                ExecutionException.class,
                () -> authenticateAgainst(
                    mtlsServer,
                    Settings.builder()
                        .put("serverless.universal_iam_service.ssl.certificate", getDataPath("ssl/untrusted-client.crt"))
                        .put("serverless.universal_iam_service.ssl.key", getDataPath("ssl/untrusted-client.key"))
                )
            );

            assertThat("the request must not reach the server with an untrusted client certificate", mtlsServer.requests(), empty());
        }
    }

    public void testAuthenticationFailureResponse() {
        server.enqueue(response(401, uiamErrorResponse));
        final CloudToken credential = new CloudApiKey(randomApiKey(), null);
        final IamProjectResource project = new IamProjectResource(
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
        );
        final ExecutionException exception = expectThrows(
            ExecutionException.class,
            () -> tryAuthenticateProjects(new CloudTokenAuthenticationRequest(List.of(project), credential, randomBoolean()))
        );
        final var cause = asInstanceOf(ElasticsearchSecurityException.class, exception.getCause());
        assertThat(cause, throwableWithMessage("failed to authenticate cloud API key: [0x2BAD]"));
    }

    public void test500ErrorResponse() {
        server.enqueue(response(500, "Service unavailable", "text/plain"));
        final CloudToken credential = new CloudApiKey(randomApiKey(), null);
        final IamProjectResource project = new IamProjectResource(
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
        );
        final ExecutionException exception = expectThrows(
            ExecutionException.class,
            () -> tryAuthenticateProjects(new CloudTokenAuthenticationRequest(List.of(project), credential, randomBoolean()))
        );
        final var cause = asInstanceOf(IllegalStateException.class, exception.getCause());
        assertThat(cause, throwableWithMessage("Received unexpected response [500] for authentication request with cloud API key"));
    }

    public void testMalformedResponseBody() {
        server.enqueue(response(200, """
            {
                "status": "OK"
            }
            """));
        final CloudToken credential = new CloudApiKey(randomApiKey(), null);
        final IamProjectResource project = new IamProjectResource(
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
        );
        final ExecutionException exception = expectThrows(
            ExecutionException.class,
            () -> tryAuthenticateProjects(new CloudTokenAuthenticationRequest(List.of(project), credential, randomBoolean()))
        );
        final var cause = asInstanceOf(IllegalStateException.class, exception.getCause());
        assertThat(cause, throwableWithMessage("Failed to parse the response from universal IAM service"));
    }

    public void testCannotGenerateNewTokenWithRequestScopedToken() {
        final SecureString tokenValue = new SecureString(randomAlphanumericOfLength(12).toCharArray());
        final SecureString sharedSecret = new SecureString(randomAlphanumericOfLength(18).toCharArray());

        final IamProjectResource project = new IamProjectResource(
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
        );
        final ExecutionException exception = expectThrows(
            ExecutionException.class,
            () -> tryAuthenticateProjects(
                new CloudTokenAuthenticationRequest(List.of(project), new CloudRequestScopedToken(tokenValue, sharedSecret), true)
            )
        );

        final var cause = asInstanceOf(ElasticsearchSecurityException.class, exception.getCause());
        assertThat(cause, throwableWithMessage(containsString("does not support generating a request-scoped-token")));
    }

    public void testReloadOfSettings() throws Exception {
        Path tempConfigDir = createTempDir();

        final Path keystorePath = getDataPath("ssl/server.p12");
        final Settings settings = Settings.builder()
            .put("path.home", tempConfigDir.toString())
            .put("serverless.universal_iam_service.url", "https://test.example.com")
            .put("serverless.universal_iam_service.ssl.verification_mode", "none")
            .put("serverless.universal_iam_service.ssl.keystore.path", keystorePath)
            .build();

        Environment environment = new Environment(settings, tempConfigDir);

        AtomicReference<FileWatcher> capturedFileWatchers = new AtomicReference<>();

        ResourceWatcherService mockResourceWatcherService = mock(ResourceWatcherService.class);
        doAnswer(invocation -> {
            FileWatcher watcher = invocation.getArgument(0);
            capturedFileWatchers.set(watcher);
            watcher.init();
            return null;
        }).when(mockResourceWatcherService).add(any(FileWatcher.class), any(ResourceWatcherService.Frequency.class));

        try (
            UniversalIamClient client = new UniversalIamClient(
                settings,
                new ThreadContext(Settings.EMPTY),
                environment,
                mockResourceWatcherService
            )
        ) {

            assertNotNull("Certificate file watcher should be set up", capturedFileWatchers.get());

            CloseableHttpAsyncClient initialHttpClient = client.getHttpClient();
            assertNotNull("Initial HTTP client should not be null", initialHttpClient);

            // "touch" the file
            setLastModifiedTime(keystorePath, fromMillis(System.currentTimeMillis() + 2000));

            capturedFileWatchers.get().checkAndNotify();

            CloseableHttpAsyncClient reloadedHttpClient = client.getHttpClient();
            assertNotEquals("HTTP client should be recreated after SSL config reload", reloadedHttpClient, initialHttpClient);
        }
    }

    public void testReloadOfSettingsWithBadSslConfig() throws Exception {
        Path tempConfigDir = createTempDir();

        final Path originalKeystorePath = getDataPath("ssl/server.p12");
        final Path copiedKeystorePath = tempConfigDir.resolve("server-copy.p12");
        java.nio.file.Files.copy(originalKeystorePath, copiedKeystorePath);

        // Start with good settings using the copied keystore
        final Settings initialSettings = Settings.builder()
            .put("path.home", tempConfigDir.toString())
            .put("serverless.universal_iam_service.url", "https://test.example.com")
            .put("serverless.universal_iam_service.ssl.verification_mode", "none")
            .put("serverless.universal_iam_service.ssl.keystore.path", copiedKeystorePath)
            .build();

        Environment environment = new Environment(initialSettings, tempConfigDir);

        AtomicReference<FileWatcher> capturedFileWatchers = new AtomicReference<>();

        ResourceWatcherService mockResourceWatcherService = mock(ResourceWatcherService.class);
        doAnswer(invocation -> {
            FileWatcher watcher = invocation.getArgument(0);
            capturedFileWatchers.set(watcher);
            watcher.init();
            return null;
        }).when(mockResourceWatcherService).add(any(FileWatcher.class), any(ResourceWatcherService.Frequency.class));

        try (
            UniversalIamClient client = new UniversalIamClient(
                initialSettings,
                new ThreadContext(Settings.EMPTY),
                environment,
                mockResourceWatcherService
            )
        ) {

            assertNotNull("Certificate file watcher should be set up", capturedFileWatchers.get());

            CloseableHttpAsyncClient initialHttpClient = client.getHttpClient();
            assertNotNull("Initial HTTP client should not be null", initialHttpClient);

            try (var writer = java.nio.file.Files.newBufferedWriter(copiedKeystorePath)) {
                writer.write("corrupted keystore content");
            }

            capturedFileWatchers.get().checkAndNotify();

            CloseableHttpAsyncClient afterFailedReloadHttpClient = client.getHttpClient();

            assertSame("HTTP client should remain the same after failed SSL config reload", initialHttpClient, afterFailedReloadHttpClient);
        }
    }

    public void testReloadWithHttpClientCreationException() throws Exception {
        Path tempConfigDir = createTempDir();

        final Path keystorePath = getDataPath("ssl/server.p12");
        final Settings settings = Settings.builder()
            .put("path.home", tempConfigDir.toString())
            .put("serverless.universal_iam_service.url", "https://test.example.com")
            .put("serverless.universal_iam_service.ssl.verification_mode", "none")
            .put("serverless.universal_iam_service.ssl.keystore.path", keystorePath)
            .build();

        Environment environment = new Environment(settings, tempConfigDir);

        AtomicReference<FileWatcher> capturedFileWatchers = new AtomicReference<>();

        ResourceWatcherService mockResourceWatcherService = mock(ResourceWatcherService.class);
        doAnswer(invocation -> {
            FileWatcher watcher = invocation.getArgument(0);
            capturedFileWatchers.set(watcher);
            watcher.init();
            return null;
        }).when(mockResourceWatcherService).add(any(FileWatcher.class), any(ResourceWatcherService.Frequency.class));

        try (MockableUniversalIamClient client = new MockableUniversalIamClient(settings, environment, mockResourceWatcherService)) {

            assertNotNull("Certificate file watcher should be set up", capturedFileWatchers.get());

            CloseableHttpAsyncClient initialHttpClient = client.getHttpClient();
            assertNotNull("Initial HTTP client should not be null", initialHttpClient);

            client.setShouldThrowOnCreateHttpClient(true);
            setLastModifiedTime(keystorePath, fromMillis(System.currentTimeMillis() + 2000));

            capturedFileWatchers.get().checkAndNotify();

            CloseableHttpAsyncClient afterFailedReloadHttpClient = client.getHttpClient();

            // The HTTP client should remain the same as the initial one since createHttpClient threw an exception
            assertSame(
                "HTTP client should remain the same after createHttpClient exception during reload",
                initialHttpClient,
                afterFailedReloadHttpClient
            );
        }
    }

    public void testRetriesOnConnectionClosedByServer() throws Exception {
        final AtomicInteger requestCount = new AtomicInteger(0);
        final String responseBody = apiKeyResponseBody(
            randomAlphaOfLength(18),
            randomAlphaOfLength(36),
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security"),
            List.of(randomAlphaOfLengthBetween(4, 12)),
            null
        );

        withMockHttpServer(UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT, exchange -> {
            if (requestCount.incrementAndGet() == 1) {
                // simulate stale connection: close without sending a response
                exchange.close();
            } else {
                final byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
                exchange.setHeader("Content-Type", "application/json");
                exchange.sendResponse(200, body);
            }
        }, serverAddress -> {
            final Settings settings = mutualTlsClientSettings("https://" + serverAddress.getHostString() + ":" + serverAddress.getPort())
                .build();
            final CloudToken credential = new CloudApiKey(randomApiKey(), null);
            final IamProjectResource project = new IamProjectResource(
                randomIdentifier(),
                randomIdentifier(),
                randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
            );
            try (
                var client = new UniversalIamClient(settings, new ThreadContext(Settings.EMPTY), env, mock(ResourceWatcherService.class))
            ) {
                final PlainActionFuture<CloudAuthenticationResponse> future = new PlainActionFuture<>();
                client.authenticateProject(new CloudTokenAuthenticationRequest(List.of(project), credential, false), "test", future);
                future.get();
            }
            assertThat("expected 2 requests: 1 dropped + 1 retry", requestCount.get(), equalTo(2));
        });
    }

    public void testRetryStrategyRetriesAllowlistedExceptionsOnAuthenticateEndpoint() {
        HttpRequest request = new BasicHttpRequest("POST", UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT);
        for (IOException ex : List.of(
            new ConnectTimeoutException("connect timed out"),
            new ConnectionClosedException(),
            new H2StreamResetException(0, "reset"),
            new SSLHandshakeException("TLS handshake failed"),
            new HttpHostConnectException("Connect to uiam failed: Connection refused")
        )) {
            assertTrue(
                "expected retry for " + ex.getClass().getSimpleName(),
                UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(request, ex, 1, null)
            );
        }
    }

    public void testRetryStrategyRetriesAllowlistedExceptionsOnAuthenticateEndpointWithQueryParams() {
        HttpRequest request = new BasicHttpRequest(
            "POST",
            UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT + "?include_token=true&foo=bar"
        );
        assertTrue(
            UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(
                request,
                new ConnectTimeoutException("connect timed out"),
                1,
                null
            )
        );
    }

    public void testRetryStrategyDoesNotRetryNonAllowlistedIOExceptions() {
        HttpRequest request = new BasicHttpRequest("POST", UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT);
        for (IOException ex : List.of(
            new IOException("generic IO error"),
            new java.net.SocketTimeoutException("read timed out"),
            new java.net.UnknownHostException("unknown host")
        )) {
            assertFalse(
                "should not retry " + ex.getClass().getSimpleName(),
                UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(request, ex, 1, null)
            );
        }
    }

    public void testRetryStrategyDoesNotRetryOnNonAuthenticateEndpoint() {
        HttpRequest request = new BasicHttpRequest("POST", "/some/other/endpoint");
        assertFalse(
            UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(request, new ConnectTimeoutException("timed out"), 1, null)
        );
    }

    public void testRetryStrategyDoesNotRetryBeyondMaxAttempts() {
        HttpRequest request = new BasicHttpRequest("POST", UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT);
        assertFalse(
            UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(request, new ConnectTimeoutException("timed out"), 2, null)
        );
    }

    public void testRetryStrategyDoesNotRetryHttpResponses() {
        assertFalse(UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.retryRequest(new BasicHttpResponse(500), 1, null));
    }

    public void testRetryStrategyUsesFixedRetryDelay() {
        HttpRequest request = new BasicHttpRequest("POST", UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT);
        assertThat(
            UniversalIamClient.CONNECTION_ERROR_RETRY_STRATEGY.getRetryInterval(
                request,
                new ConnectTimeoutException("connect timed out"),
                1,
                null
            ),
            equalTo(TimeValue.ofMilliseconds(50))
        );
    }

    public void testConnectionReusedWithinTtl() throws Exception {
        final String responseBody = apiKeyResponseBody(
            randomAlphaOfLength(18),
            randomAlphaOfLength(36),
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security"),
            List.of(randomAlphaOfLengthBetween(4, 12)),
            null
        );
        final AtomicReference<Integer> firstPort = new AtomicReference<>();
        final AtomicReference<Integer> secondPort = new AtomicReference<>();

        withMockHttpServer(UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT, exchange -> {
            if (firstPort.get() == null) {
                firstPort.set(exchange.getRemoteAddress().getPort());
            } else {
                secondPort.set(exchange.getRemoteAddress().getPort());
            }
            final byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.setHeader("Content-Type", "application/json");
            exchange.sendResponse(200, body);
        }, serverAddress -> {
            final Settings settings = mutualTlsClientSettings("https://" + serverAddress.getHostString() + ":" + serverAddress.getPort())
                .build();
            final CloudToken credential = new CloudApiKey(randomApiKey(), null);
            final IamProjectResource project = new IamProjectResource(
                randomIdentifier(),
                randomIdentifier(),
                randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
            );
            final ConnectionConfig longTtlConfig = ConnectionConfig.custom()
                .setConnectTimeout(Timeout.ofSeconds(1))
                .setSocketTimeout(Timeout.ofSeconds(5))
                .setTimeToLive(TimeValue.ofMilliseconds(Integer.MAX_VALUE))
                .build();
            try (
                var client = new UniversalIamClient(
                    settings,
                    new ThreadContext(Settings.EMPTY),
                    env,
                    mock(ResourceWatcherService.class),
                    ignored -> longTtlConfig
                )
            ) {
                authenticate(client, project, credential);
                // wait for the connection to be released into the pool before sending a second authenticate request
                assertBusy(() -> assertThat(client.getPoolStats().getAvailable(), equalTo(1)));
                authenticate(client, project, credential);
                assertEquals("connection should be reused within TTL", firstPort.get(), secondPort.get());
            }
        });
    }

    public void testConnectionNotReusedAfterTtlExpires() throws Exception {
        final String responseBody = apiKeyResponseBody(
            randomAlphaOfLength(18),
            randomAlphaOfLength(36),
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security"),
            List.of(randomAlphaOfLengthBetween(4, 12)),
            null
        );
        final AtomicReference<Integer> firstPort = new AtomicReference<>();
        final AtomicReference<Integer> secondPort = new AtomicReference<>();

        withMockHttpServer(UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT, exchange -> {
            if (firstPort.get() == null) {
                firstPort.set(exchange.getRemoteAddress().getPort());
            } else {
                secondPort.set(exchange.getRemoteAddress().getPort());
            }
            final byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.setHeader("Content-Type", "application/json");
            exchange.sendResponse(200, body);
        }, serverAddress -> {
            final Settings settings = mutualTlsClientSettings("https://" + serverAddress.getHostString() + ":" + serverAddress.getPort())
                .build();
            final CloudToken credential = new CloudApiKey(randomApiKey(), null);
            final IamProjectResource project = new IamProjectResource(
                randomIdentifier(),
                randomIdentifier(),
                randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
            );
            final ConnectionConfig shortTtlConfig = ConnectionConfig.custom()
                .setConnectTimeout(Timeout.ofSeconds(1))
                .setSocketTimeout(Timeout.ofSeconds(5))
                .setTimeToLive(TimeValue.ofMilliseconds(1))
                .build();
            try (
                var client = new UniversalIamClient(
                    settings,
                    new ThreadContext(Settings.EMPTY),
                    env,
                    mock(ResourceWatcherService.class),
                    ignored -> shortTtlConfig
                )
            ) {
                authenticate(client, project, credential);
                try {
                    Thread.sleep(10); // wait for connection TTL to expire
                } catch (InterruptedException e) {
                    Thread.currentThread().interrupt();
                    throw new AssertionError(e);
                }
                authenticate(client, project, credential);
                assertNotEquals("connection should not be reused after TTL expires", firstPort.get(), secondPort.get());
            }
        });
    }

    public void testGrantApiKey() throws Exception {
        var keyId = randomAlphanumericOfLength(20);
        var description = "an API key";
        var key = randomIdentifier("essu_dev_");

        var responseBody = Strings.format("""
            {
                "creation_date": "2026-04-13T10:38:26.000Z",
                "description": "%s",
                "expiration_date": "2026-05-13T10:39:23.000Z",
                "id": "%s",
                "internal": true,
                "key": "%s",
                "organization_id": "123456",
                "role_assignments": {
                    "project": {
                        "elasticsearch": [
                            {
                                "all": true,
                                "organization_id": "123456",
                                "role_id": "elasticsearch-application-only"
                            }
                        ],
                        "observability": [
                            {
                                "all": false,
                                "organization_id": "123456",
                                "role_id": "observability-application-only",
                                "application_roles": [ "limited-role-123" ],
                                "project_ids": [ "987654321" ]
                            },
                            {
                                "all": false,
                                "organization_id": "123456",
                                "role_id": "observability-application-only",
                                "application_roles": [ "limited-role-456" ],
                                "project_ids": [ "654321987" ]
                            }
                        ],
                        "security": [],
                        "workplaceai": [],
                        "vectordb": []
                    }
                }
            }""", description, keyId, key);
        server.enqueue(response(200, responseBody));

        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        var request = new CloudGrantApiKeyRequest(new CloudApiKey(apiKey, sharedSecret), "an API key", null);

        try (var client = buildClient()) {
            var future = new PlainActionFuture<CloudGrantApiKeyResponse>();
            client.grantApiKey(request, future);
            var response = future.get();

            assertThat(response.creationDate(), equalTo(Instant.parse("2026-04-13T10:38:26.000Z")));
            assertThat(response.description(), equalTo(description));
            assertThat(response.expirationDate(), equalTo(Instant.parse("2026-05-13T10:39:23.000Z")));
            assertThat(response.id(), equalTo(keyId));
            assertTrue(response.internal());
            assertThat(response.key(), equalTo(key));
            assertThat(response.organizationId(), equalTo("123456"));

            assertThat(response.roleAssignments().elasticsearch(), hasSize(1));
            var esAssignment = response.roleAssignments().elasticsearch().getFirst();
            assertTrue(esAssignment.all());
            assertThat(esAssignment.roleId(), equalTo("elasticsearch-application-only"));
            assertThat(esAssignment.organizationId(), equalTo("123456"));

            assertThat(response.roleAssignments().observability(), hasSize(2));
            var obsAssignment = response.roleAssignments().observability().getFirst();
            assertFalse(obsAssignment.all());
            assertThat(obsAssignment.roleId(), equalTo("observability-application-only"));
            assertThat(obsAssignment.organizationId(), equalTo("123456"));
            assertThat(obsAssignment.applicationRoles(), contains("limited-role-123"));
            assertThat(obsAssignment.projectIds(), contains("987654321"));

            obsAssignment = response.roleAssignments().observability().get(1);
            assertFalse(obsAssignment.all());
            assertThat(obsAssignment.roleId(), equalTo("observability-application-only"));
            assertThat(obsAssignment.organizationId(), equalTo("123456"));
            assertThat(obsAssignment.applicationRoles(), contains("limited-role-456"));
            assertThat(obsAssignment.projectIds(), contains("654321987"));

            assertThat(response.roleAssignments().security(), empty());
            assertThat(response.roleAssignments().workplaceai(), empty());
            assertThat(response.roleAssignments().vectordb(), empty());
        }

        var sentRequest = server.takeRequest();
        assertThat(sentRequest.getUri(), equalTo(new URI("/uiam/api/v1/api-keys/_grant")));
        assertThat(sentRequest.getHeader("Authorization"), equalTo("ApiKey " + apiKey));
        assertThat(sentRequest.getHeader("X-Client-Authentication"), equalTo(sharedSecret.toString()));
        assertThat(sentRequest.getBody(), equalTo("""
            {"description":"an API key","internal":true,\
            "role_assignments":{"limit":{"resource":["project"],"access":["application"]}}}"""));
    }

    public void testGrantApiKeyFailureResponse() throws Exception {
        server.enqueue(response(500, uiamErrorResponse));

        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        var request = new CloudGrantApiKeyRequest(new CloudApiKey(apiKey, sharedSecret), "an API key", null);

        try (var client = buildClient()) {
            var future = new PlainActionFuture<CloudGrantApiKeyResponse>();
            client.grantApiKey(request, future);

            var e = expectThrows(ExecutionException.class, future::get);
            var cause = asInstanceOf(IllegalStateException.class, e.getCause());
            assertThat(
                cause,
                throwableWithMessage(
                    "Received unexpected response for grant API key request using cloud API key: [Authentication failed][0x2BAD]"
                )
            );
        }
    }

    public void testGrantApiKeyUnauthorizedResponse() throws Exception {
        server.enqueue(response(401, uiamErrorResponse));

        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        var request = new CloudGrantApiKeyRequest(new CloudApiKey(apiKey, sharedSecret), "an API key", null);

        try (var client = buildClient()) {
            var future = new PlainActionFuture<CloudGrantApiKeyResponse>();
            client.grantApiKey(request, future);

            var e = expectThrows(ExecutionException.class, future::get);
            var cause = asInstanceOf(ElasticsearchSecurityException.class, e.getCause());
            assertThat(cause, throwableWithMessage("failed to authenticate cloud API key: [0x2BAD]"));
        }
    }

    public void testRevokeApiKey() throws Exception {
        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        server.enqueue(response(204, ""));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<Void>();
            client.revokeApiKey(new CloudApiKey(apiKey, sharedSecret), "key-id", future);
            future.get();
        }

        var sentRequest = server.takeRequest();
        assertThat(sentRequest.getUri(), equalTo(new URI("/uiam/api/v1/api-keys/key-id")));
        assertThat(sentRequest.getHeader("Authorization"), equalTo("ApiKey " + apiKey));
        assertThat(sentRequest.getHeader("X-Client-Authentication"), equalTo(sharedSecret.toString()));
    }

    /**
     * An upstream service that obtained an internal credential signs a provenance assertion and passes it to us in
     * {@code X-Client-Authentication}. We never create or inspect it, so it must reach UIAM byte for byte.
     */
    private static SecureString randomUpstreamAssertion() {
        final String jwtLikeSegment = randomAlphanumericOfLength(40) + "-_" + randomAlphanumericOfLength(40);
        return new SecureString(("Assertion " + jwtLikeSegment + "." + jwtLikeSegment + "." + jwtLikeSegment).toCharArray());
    }

    public void testAuthenticateForwardsUpstreamAssertionUnchanged() throws Exception {
        final IamProjectResource project = new IamProjectResource(randomAlphanumericOfLength(32), randomIdentifier(), "elasticsearch");
        for (CloudToken credential : List.of(
            new CloudApiKey(randomApiKey(), randomUpstreamAssertion()),
            new CloudAccessToken(randomApiKey(), randomUpstreamAssertion())
        )) {
            server.enqueue(response(401, uiamErrorResponse));
            expectThrows(
                ExecutionException.class,
                () -> tryAuthenticateProjects(new CloudTokenAuthenticationRequest(List.of(project), credential, false))
            );

            final MockRequest sentRequest = server.takeRequest();
            assertThat(sentRequest.getHeader("Authorization"), equalTo(credential.getHeader()));
            assertThat(
                sentRequest.getHeader("X-Client-Authentication"),
                equalTo(credential.getClientAuthenticationSharedSecret().toString())
            );
            assertThat(sentRequest.getHeader("X-Client-Authentication"), containsString("Assertion "));
        }
    }

    public void testGrantApiKeyForwardsUpstreamAssertionUnchanged() throws Exception {
        final SecureString assertion = randomUpstreamAssertion();
        server.enqueue(response(401, uiamErrorResponse));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<CloudGrantApiKeyResponse>();
            client.grantApiKey(new CloudGrantApiKeyRequest(new CloudApiKey(randomApiKey(), assertion), "an API key", null), future);
            expectThrows(ExecutionException.class, future::get);
        }

        assertThat(server.takeRequest().getHeader("X-Client-Authentication"), equalTo(assertion.toString()));
    }

    public void testRevokeApiKeyForwardsUpstreamAssertionUnchanged() throws Exception {
        final SecureString assertion = randomUpstreamAssertion();
        server.enqueue(response(204, ""));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<Void>();
            client.revokeApiKey(new CloudApiKey(randomApiKey(), assertion), "key-id", future);
            future.get();
        }

        assertThat(server.takeRequest().getHeader("X-Client-Authentication"), equalTo(assertion.toString()));
    }

    public void testRevokeApiKeyWithoutClientAuthenticationHeader() throws Exception {
        server.enqueue(response(204, ""));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<Void>();
            client.revokeApiKey(new CloudApiKey(randomApiKey(), null), "key-id", future);
            future.get();
        }

        assertThat("an absent inbound header must not be invented", server.takeRequest().getHeader("X-Client-Authentication"), nullValue());
    }

    public void testRevokeApiKeyFailureResponse() throws Exception {
        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        server.enqueue(response(500, uiamErrorResponse));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<Void>();
            client.revokeApiKey(new CloudApiKey(apiKey, sharedSecret), "key-id", future);

            var e = expectThrows(ExecutionException.class, future::get);
            var cause = asInstanceOf(IllegalStateException.class, e.getCause());
            assertThat(
                cause,
                throwableWithMessage(
                    "Received unexpected response for revoke API key request using cloud API key: [Authentication failed][0x2BAD]"
                )
            );
        }

        var sentRequest = server.takeRequest();
        assertThat(sentRequest.getUri(), equalTo(new URI("/uiam/api/v1/api-keys/key-id")));
        assertThat(sentRequest.getHeader("Authorization"), equalTo("ApiKey " + apiKey));
        assertThat(sentRequest.getHeader("X-Client-Authentication"), equalTo(sharedSecret.toString()));
    }

    public void testRevokeApiKeyUnauthorizedResponse() throws Exception {
        var sharedSecret = new SecureString(randomAlphanumericOfLength(36).toCharArray());
        var apiKey = randomApiKey();
        server.enqueue(response(401, uiamErrorResponse));

        try (var client = buildClient()) {
            var future = new PlainActionFuture<Void>();
            client.revokeApiKey(new CloudApiKey(apiKey, sharedSecret), "key-id", future);

            var e = expectThrows(ExecutionException.class, future::get);
            var cause = asInstanceOf(ElasticsearchSecurityException.class, e.getCause());
            assertThat(cause, throwableWithMessage("failed to authenticate cloud API key: [0x2BAD]"));
        }

        var sentRequest = server.takeRequest();
        assertThat(sentRequest.getUri(), equalTo(new URI("/uiam/api/v1/api-keys/key-id")));
        assertThat(sentRequest.getHeader("Authorization"), equalTo("ApiKey " + apiKey));
        assertThat(sentRequest.getHeader("X-Client-Authentication"), equalTo(sharedSecret.toString()));
    }

    public void testGetPoolStats() throws Exception {
        try (var client = buildClient()) {
            var stats = client.getPoolStats();
            assertNotNull(stats);
            assertThat(stats.getMax(), equalTo(UniversalIamClient.DEFAULT_MAX_CONNECTIONS));
            assertThat(stats.getLeased(), equalTo(0));
            assertThat(stats.getPending(), equalTo(0));
            assertThat(stats.getAvailable(), equalTo(0));
        }
    }

    public void testSlowCallIsLogged() throws Exception {
        final String responseBody = apiKeyResponseBody(
            randomAlphaOfLength(18),
            randomAlphaOfLength(36),
            randomIdentifier(),
            randomIdentifier(),
            randomFrom("elasticsearch", "observability", "security"),
            List.of(randomAlphaOfLengthBetween(4, 12)),
            null
        );

        final long testThresholdMs = 10;
        withMockHttpServer(UniversalIamClient.AUTHENTICATE_PROJECTS_ENDPOINT, exchange -> {
            safeSleep(testThresholdMs + 50);
            final byte[] body = responseBody.getBytes(StandardCharsets.UTF_8);
            exchange.setHeader("Content-Type", "application/json");
            exchange.sendResponse(200, body);
        }, serverAddress -> {
            final Settings settings = mutualTlsClientSettings("https://" + serverAddress.getHostString() + ":" + serverAddress.getPort())
                .build();
            final CloudToken credential = new CloudApiKey(randomApiKey(), null);
            final IamProjectResource project = new IamProjectResource(
                randomIdentifier(),
                randomIdentifier(),
                randomFrom("elasticsearch", "observability", "security", "workplaceai", "vectordb")
            );
            try (
                var client = new UniversalIamClient(
                    settings,
                    new ThreadContext(Settings.EMPTY),
                    env,
                    mock(ResourceWatcherService.class),
                    UniversalIamClient::buildDefaultConnectionConfig,
                    testThresholdMs
                )
            ) {
                MockLog.assertThatLogger(() -> {
                    try {
                        authenticate(client, project, credential);
                    } catch (Exception e) {
                        throw new RuntimeException(e);
                    }
                },
                    UniversalIamClient.class,
                    new MockLog.PatternSeenEventExpectation(
                        "slow UIAM log",
                        UniversalIamClient.class.getCanonicalName(),
                        Level.INFO,
                        "Slow UIAM call .*"
                    )
                );
            }
        });
    }

    @FunctionalInterface
    interface TestHttpHandler {
        void handle(TestExchange exchange) throws IOException;
    }

    interface TestExchange {
        void close();

        InetSocketAddress getRemoteAddress();

        void setHeader(String name, String value);

        void sendResponse(int status, byte[] body) throws IOException;
    }

    @SuppressForbidden(reason = "wraps HttpExchange for testing")
    private static final class HttpExchangeWrapper implements TestExchange {
        private final com.sun.net.httpserver.HttpExchange exchange;

        HttpExchangeWrapper(com.sun.net.httpserver.HttpExchange exchange) {
            this.exchange = exchange;
        }

        @Override
        public void close() {
            exchange.close();
        }

        @Override
        public InetSocketAddress getRemoteAddress() {
            return exchange.getRemoteAddress();
        }

        @Override
        public void setHeader(String name, String value) {
            exchange.getResponseHeaders().set(name, value);
        }

        @Override
        public void sendResponse(int status, byte[] body) throws IOException {
            exchange.sendResponseHeaders(status, body.length);
            try (OutputStream os = exchange.getResponseBody()) {
                os.write(body);
            }
        }
    }

    @SuppressForbidden(reason = "use https server for testing connection retry and TTL behavior")
    private void withMockHttpServer(String contextPath, TestHttpHandler handler, CheckedConsumer<InetSocketAddress, Exception> testLogic)
        throws Exception {
        HttpsServer server = MockHttpServer.createHttps(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.setHttpsConfigurator(new HttpsConfigurator(mutualTlsServerSslContext()) {
            @Override
            public void configure(HttpsParameters params) {
                params.setNeedClientAuth(true);
            }
        });
        server.createContext(contextPath, exchange -> handler.handle(new HttpExchangeWrapper(exchange)));
        server.start();
        try {
            testLogic.accept(server.getAddress());
        } finally {
            server.stop(0);
        }
    }

    private static void authenticate(UniversalIamClient client, IamProjectResource project, CloudToken credential) throws Exception {
        final PlainActionFuture<CloudAuthenticationResponse> future = new PlainActionFuture<>();
        client.authenticateProject(new CloudTokenAuthenticationRequest(List.of(project), credential, false), "test", future);
        future.get();
    }

    private static String apiKeyResponseBody(
        String apiKeyId,
        String apiKeyName,
        String orgId,
        String projectId,
        String projectType,
        List<String> applicationRoles,
        String token
    ) {
        final String rolesJson = applicationRoles.stream().map(r -> "\"" + r + "\"").collect(java.util.stream.Collectors.joining(", "));
        String body = Strings.format("""
            {
              "type": "api-key",
              "api_key_id": "%s",
              "api_key_description": "%s",
              "organization_id": "%s",
              "contexts": [
                {
                  "project_id": "%s",
                  "project_organization_id": "%s",
                  "project_type": "%s",
                  "application_roles": [ %s ]
                }
              ],
              "credentials": {
                "type": "api-key",
                "creation": "2025-01-01T00:00:00Z",
                "expiration": "2025-12-31T00:00:00Z",
                "internal": false
              }
            }
            """, apiKeyId, apiKeyName, orgId, projectId, orgId, projectType, rolesJson);
        if (token != null) {
            body = body.replaceFirst("}$", ", \"token\" : \"" + token + "\" }");
        }
        return body;
    }

    private static class MockableUniversalIamClient extends UniversalIamClient {

        private boolean shouldThrow = false;

        MockableUniversalIamClient(Settings settings, Environment environment, ResourceWatcherService resourceWatcherService) {
            super(settings, new ThreadContext(Settings.EMPTY), environment, resourceWatcherService);
        }

        protected CloseableHttpAsyncClient createHttpClient(Settings settings, UniversalIamSslConfig sslConfig) {
            if (shouldThrow) {
                throw new RuntimeException("Simulated HTTP client creation failure");
            }
            return super.createHttpClient(settings, sslConfig);
        }

        public void setShouldThrowOnCreateHttpClient(boolean shouldThrow) {
            this.shouldThrow = shouldThrow;
        }
    }

    private static SecureString randomApiKey() {
        return new SecureString(("essu_" + randomAlphanumericOfLength(24)).toCharArray());
    }

    private CloudAuthenticationResponse tryAuthenticateProjects(final CloudTokenAuthenticationRequest request) throws Exception {
        try (var client = buildClient()) {
            final PlainActionFuture<CloudAuthenticationResponse> future = new PlainActionFuture<>();
            client.authenticateProject(request, "test", future);
            return future.get();
        }
    }

    /**
     * Starts a server that requires a client certificate signed by the test CA, as UIAM does when mTLS is enforced.
     */
    private MockWebServer startMutualTlsServer() throws Exception {
        final MockWebServer mtlsServer = new MockWebServer(mutualTlsServerSslContext(), true);
        mtlsServer.start();
        return mtlsServer;
    }

    private SSLContext mutualTlsServerSslContext() {
        final Settings serverSettings = Settings.builder()
            .put("ssl.keystore.path", getDataPath("ssl/server.p12"))
            .putList("ssl.certificate_authorities", getDataPath("ssl/ca.crt").toString())
            .build();
        return SslSettingsLoader.load(serverSettings, "ssl.", env).createSslContext();
    }

    /**
     * Client settings for talking to a test server: trusts the test CA and presents a client certificate signed by it,
     * because the client refuses to run without one.
     */
    private Settings.Builder mutualTlsClientSettings(String url) {
        return Settings.builder()
            .put("serverless.universal_iam_service.url", url)
            .putList("serverless.universal_iam_service.ssl.certificate_authorities", getDataPath("ssl/ca.crt").toString())
            .put("serverless.universal_iam_service.ssl.certificate", getDataPath("ssl/client.crt"))
            .put("serverless.universal_iam_service.ssl.key", getDataPath("ssl/client.key"));
    }

    private CloudAuthenticationResponse authenticateAgainst(MockWebServer target, Settings.Builder clientSslSettings) throws Exception {
        final Settings settings = Settings.builder()
            .put("serverless.universal_iam_service.url", target.getUri("/").toString())
            .putList("serverless.universal_iam_service.ssl.certificate_authorities", getDataPath("ssl/ca.crt").toString())
            .put(clientSslSettings.build())
            .build();
        final CloudToken credential = new CloudApiKey(randomApiKey(), null);
        final IamProjectResource project = new IamProjectResource(randomAlphanumericOfLength(32), randomIdentifier(), "elasticsearch");
        try (var client = new UniversalIamClient(settings, new ThreadContext(Settings.EMPTY), env, mock(ResourceWatcherService.class))) {
            final PlainActionFuture<CloudAuthenticationResponse> future = new PlainActionFuture<>();
            client.authenticateProject(new CloudTokenAuthenticationRequest(List.of(project), credential, false), "test", future);
            return future.get();
        }
    }

    private UniversalIamClient buildClient() throws URISyntaxException {
        final Settings settings = mutualTlsClientSettings(server.getUri("/").toString()).build();
        return new UniversalIamClient(settings, new ThreadContext(Settings.EMPTY), env, mock(ResourceWatcherService.class));
    }

    private MockResponse response(final int responseCode, String body) {
        return response(responseCode, body, "application/json");
    }

    private MockResponse response(final int responseCode, String body, final String contentType) {
        final MockResponse response = new MockResponse();
        response.setResponseCode(responseCode);
        response.setBody(body);
        response.addHeader("Content-Type", contentType);
        return response;
    }

    private static String toJson(Map<String, ?> map) throws IOException {
        final XContentBuilder builder = XContentFactory.jsonBuilder().map(map);
        final BytesReference bytes = BytesReference.bytes(builder);
        return bytes.utf8ToString();
    }

}
