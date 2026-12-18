/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.apache.hc.client5.http.ConnectTimeoutException;
import org.apache.hc.client5.http.HttpHostConnectException;
import org.apache.hc.client5.http.HttpRequestRetryStrategy;
import org.apache.hc.client5.http.async.methods.SimpleHttpRequest;
import org.apache.hc.client5.http.async.methods.SimpleHttpResponse;
import org.apache.hc.client5.http.config.ConnectionConfig;
import org.apache.hc.client5.http.config.TlsConfig;
import org.apache.hc.client5.http.impl.DefaultHttpRequestRetryStrategy;
import org.apache.hc.client5.http.impl.async.CloseableHttpAsyncClient;
import org.apache.hc.client5.http.impl.async.HttpAsyncClients;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManager;
import org.apache.hc.client5.http.impl.nio.PoolingAsyncClientConnectionManagerBuilder;
import org.apache.hc.core5.concurrent.FutureCallback;
import org.apache.hc.core5.http.ConnectionClosedException;
import org.apache.hc.core5.http.ContentType;
import org.apache.hc.core5.http.HttpHeaders;
import org.apache.hc.core5.http.HttpRequest;
import org.apache.hc.core5.http.HttpResponse;
import org.apache.hc.core5.http.Method;
import org.apache.hc.core5.http.protocol.HttpContext;
import org.apache.hc.core5.http2.H2StreamResetException;
import org.apache.hc.core5.http2.HttpVersionPolicy;
import org.apache.hc.core5.io.CloseMode;
import org.apache.hc.core5.net.URIBuilder;
import org.apache.hc.core5.pool.PoolConcurrencyPolicy;
import org.apache.hc.core5.pool.PoolReusePolicy;
import org.apache.hc.core5.pool.PoolStats;
import org.apache.hc.core5.util.TimeValue;
import org.apache.hc.core5.util.Timeout;
import org.apache.logging.log4j.LogManager;
import org.apache.logging.log4j.Logger;
import org.elasticsearch.ElasticsearchSecurityException;
import org.elasticsearch.action.ActionListener;
import org.elasticsearch.action.support.PlainActionFuture;
import org.elasticsearch.common.Strings;
import org.elasticsearch.common.settings.Setting;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.env.Environment;
import org.elasticsearch.rest.RestStatus;
import org.elasticsearch.transport.Transports;
import org.elasticsearch.watcher.ResourceWatcherService;
import org.elasticsearch.xcontent.ToXContent;
import org.elasticsearch.xpack.core.security.support.Exceptions;
import org.elasticsearch.xpack.security.cloud.CloudGrantApiKeyRequest;
import org.elasticsearch.xpack.security.cloud.CloudTokenAuthenticationRequest;
import org.elasticsearch.xpack.security.cloud.model.CloudApiKey;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;
import org.elasticsearch.xpack.security.cloud.response.CloudAuthenticationResponse;
import org.elasticsearch.xpack.security.cloud.response.CloudErrorResponse;
import org.elasticsearch.xpack.security.cloud.response.CloudGrantApiKeyResponse;

import java.io.Closeable;
import java.io.IOException;
import java.net.URI;
import java.net.URISyntaxException;
import java.util.HashSet;
import java.util.Set;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.function.Function;
import java.util.function.Supplier;

import javax.net.ssl.SSLHandshakeException;

import static org.elasticsearch.common.settings.Setting.timeSetting;
import static org.elasticsearch.xpack.core.security.support.Exceptions.authenticationError;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.CLIENT_AUTHENTICATION_HEADER;
import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationSettings.UNIVERSAL_IAM_SERVICE_URL_SETTING;

public class UniversalIamClient implements Closeable {

    private static final long DEFAULT_SLOW_THRESHOLD_MS = 1000;
    private static final TimeValue CONNECTION_ERROR_RETRY_DELAY = TimeValue.ofMilliseconds(50);

    public static final int DEFAULT_CONNECT_TIMEOUT_MILLIS = 1000;
    public static final int DEFAULT_SOCKET_TIMEOUT_MILLIS = 10000;
    public static final int DEFAULT_MAX_CONNECTIONS = 150;
    public static final int DEFAULT_SSL_HANDSHAKE_TIMEOUT_MINUTES = 1;
    public static final int DEFAULT_TTL_SECONDS = 60;
    public static final int DEFAULT_VALIDATE_AFTER_INACTIVITY_SECONDS = 5;

    /**
     * Retry strategy that handles transient connection errors during UIAM service rollouts.
     * <p>
     * During a Kubernetes rolling update, the endpoint removal from kube-proxy is asynchronous
     * with respect to pod termination. The UIAM preStop hook delays SIGTERM so that kube-proxy has
     * time to propagate endpoint removal, which reduces (but does not eliminate) "connection refused"
     * errors. The preStop hook cannot cover non-graceful pod deaths (e.g. OOM/crash) or heavy pod
     * churn/scaling, during which the Service ClusterIP may briefly have zero ready endpoints and
     * reject new connections. Slow kube-proxy nodes may also route traffic to a pod that is already
     * fully terminated. These conditions surface as the following transient errors:
     * <ul>
     *     <li>{@link HttpHostConnectException} — TCP {@code connect()} is actively refused (RST) or
     *     otherwise fails to establish, typically because the ClusterIP currently has no ready
     *     backend (e.g. "Connection refused", "no route to host"). The request never reaches the
     *     server, so retrying is safe.</li>
     *     <li>{@link ConnectTimeoutException} — pod is fully gone, TCP SYN goes unanswered
     *     because no process sends RST.</li>
     *     <li>{@link SSLHandshakeException} — TCP connects to a pod that is shutting down,
     *     but the TLS handshake fails because the server is closing mid-negotiation.</li>
     *     <li>{@link ConnectionClosedException} / {@link H2StreamResetException} — stale pooled
     *     connections closed by the server during graceful shutdown.</li>
     * </ul>
     * The ES always connects to regional UIAM Service's ClusterIP, this means that kube-proxy selects a
     * random backend pod per TCP connection. A retry will create a new connection that is likely to be
     * routed to a healthy pod.
     * <p>
     * Note: Retries are limited to the authenticate endpoint so that any future
     * endpoints added to this client do not accidentally inherit retry behaviour.
     */
    static final HttpRequestRetryStrategy CONNECTION_ERROR_RETRY_STRATEGY = new DefaultHttpRequestRetryStrategy(
        1,
        CONNECTION_ERROR_RETRY_DELAY
    ) {
        @Override
        public boolean retryRequest(
            final HttpRequest request,
            final IOException exception,
            final int execCount,
            final HttpContext context
        ) {
            if (exception instanceof ConnectTimeoutException
                || exception instanceof SSLHandshakeException
                || exception instanceof ConnectionClosedException
                || exception instanceof H2StreamResetException
                || exception instanceof HttpHostConnectException) {
                if (execCount <= 1 && request.getPath() != null && request.getPath().startsWith(AUTHENTICATE_PROJECTS_ENDPOINT)) {
                    logger.debug(() -> "retrying UIAM authenticate request on [" + exception.getClass().getSimpleName() + "]", exception);
                    return true;
                }
            }
            return false;
        }

        @Override
        public boolean retryRequest(final HttpResponse response, final int execCount, final HttpContext context) {
            return false;
        }

        @Override
        public TimeValue getRetryInterval(
            final HttpRequest request,
            final IOException exception,
            final int execCount,
            final HttpContext context
        ) {
            return CONNECTION_ERROR_RETRY_DELAY;
        }
    };

    public static final String SETTING_PREFIX_UIAM = "serverless.universal_iam_service.";
    public static final Setting<org.elasticsearch.core.TimeValue> CONNECT_TIMEOUT = timeSetting(
        SETTING_PREFIX_UIAM + "http.connect_timeout",
        new org.elasticsearch.core.TimeValue(DEFAULT_CONNECT_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
        Setting.Property.NodeScope
    );
    public static final Setting<org.elasticsearch.core.TimeValue> SOCKET_TIMEOUT = timeSetting(
        SETTING_PREFIX_UIAM + "http.socket_timeout",
        new org.elasticsearch.core.TimeValue(DEFAULT_SOCKET_TIMEOUT_MILLIS, TimeUnit.MILLISECONDS),
        Setting.Property.NodeScope
    );
    public static final Setting<Integer> MAX_CONNECTIONS = Setting.intSetting(
        SETTING_PREFIX_UIAM + "http.max_connections",
        DEFAULT_MAX_CONNECTIONS,
        1,
        Setting.Property.NodeScope
    );

    private static final Logger logger = LogManager.getLogger(UniversalIamClient.class);

    private static final String BASE_UIAM_PATH = "/uiam/api/v1";
    static final String AUTHENTICATE_PROJECTS_ENDPOINT = BASE_UIAM_PATH + "/authentication/_authenticate";
    private static final String GRANT_API_KEY_ENDPOINT = BASE_UIAM_PATH + "/api-keys/_grant";
    private static final String REVOKE_API_KEY_ENDPOINT = BASE_UIAM_PATH + "/api-keys/";
    private static final String INCLUDE_TOKEN_PARAM = "include_token";
    private static final String WITH_LIMITED_BY_PARAM = "with_limited_by";

    private final ThreadContext threadContext;
    private final UniversalIamSslConfig sslConfig;
    private final URI authenticateProjectUri;
    private final URI grantApiKeyUri;
    private final URI revokeApiKeyUri;
    private final Function<Settings, ConnectionConfig> connectionConfigFactory;
    private final long slowThresholdMs;
    private volatile CloseableHttpAsyncClient httpClient;
    private volatile PoolingAsyncClientConnectionManager connectionManager;
    private volatile boolean closed = false;

    @SuppressWarnings("this-escape")
    public UniversalIamClient(
        Settings settings,
        ThreadContext threadContext,
        Environment environment,
        ResourceWatcherService resourceWatcherService
    ) {
        this(
            settings,
            threadContext,
            environment,
            resourceWatcherService,
            UniversalIamClient::buildDefaultConnectionConfig,
            DEFAULT_SLOW_THRESHOLD_MS
        );
    }

    // package-private for testing
    UniversalIamClient(
        Settings settings,
        ThreadContext threadContext,
        Environment environment,
        ResourceWatcherService resourceWatcherService,
        Function<Settings, ConnectionConfig> connectionConfigFactory
    ) {
        this(settings, threadContext, environment, resourceWatcherService, connectionConfigFactory, DEFAULT_SLOW_THRESHOLD_MS);
    }

    // package-private for testing
    UniversalIamClient(
        Settings settings,
        ThreadContext threadContext,
        Environment environment,
        ResourceWatcherService resourceWatcherService,
        Function<Settings, ConnectionConfig> connectionConfigFactory,
        long slowThresholdMs
    ) {
        this.connectionConfigFactory = connectionConfigFactory;
        this.slowThresholdMs = slowThresholdMs;
        this.authenticateProjectUri = UNIVERSAL_IAM_SERVICE_URL_SETTING.get(settings).resolve(AUTHENTICATE_PROJECTS_ENDPOINT);
        this.grantApiKeyUri = UNIVERSAL_IAM_SERVICE_URL_SETTING.get(settings).resolve(GRANT_API_KEY_ENDPOINT);
        this.revokeApiKeyUri = UNIVERSAL_IAM_SERVICE_URL_SETTING.get(settings).resolve(REVOKE_API_KEY_ENDPOINT);
        this.threadContext = threadContext;
        final RefreshHttpClientRunnable refresher = new RefreshHttpClientRunnable(settings);
        this.sslConfig = new UniversalIamSslConfig(settings, environment, resourceWatcherService, refresher);
        this.httpClient = createHttpClient(settings, sslConfig);
        refresher.setHttpClient(httpClient);
    }

    static ConnectionConfig buildDefaultConnectionConfig(Settings settings) {
        return ConnectionConfig.custom()
            .setConnectTimeout(Timeout.ofMilliseconds(CONNECT_TIMEOUT.get(settings).getMillis()))
            .setSocketTimeout(Timeout.ofMilliseconds(SOCKET_TIMEOUT.get(settings).getMillis()))
            .setTimeToLive(TimeValue.ofSeconds(DEFAULT_TTL_SECONDS))
            .setValidateAfterInactivity(Timeout.ofSeconds(DEFAULT_VALIDATE_AFTER_INACTIVITY_SECONDS))
            .build();
    }

    /**
     * Sends the authentication request to the universal IAM service.
     * <p>
     * The authentication request is expected to return a 200 response containing the authenticated user information,
     * or a 401 error if the authentication fails. Every other response is considered an internal error.
     * <p>
     * Every request sets {@code with_limited_by=true} so UIAM includes limited-by fields such as
     * {@code limited_by_application_roles}.
     */
    public void authenticateProject(
        CloudTokenAuthenticationRequest request,
        String reason,
        ActionListener<CloudAuthenticationResponse> listener
    ) {
        assert Transports.assertNotTransportThread("UIAM network i/o should not happen on a transport thread");
        final URI requestUri;
        try {
            final URIBuilder uriBuilder = new URIBuilder(authenticateProjectUri).addParameter(WITH_LIMITED_BY_PARAM, "true");
            if (request.retrieveNewToken()) {
                uriBuilder.addParameter(INCLUDE_TOKEN_PARAM, "true");
            }
            requestUri = uriBuilder.build();
        } catch (URISyntaxException e) {
            // Should never happen
            throw new IllegalStateException(Strings.format("Cannot add query parameters to URI [%s]", authenticateProjectUri), e);
        }
        final CloudToken cloudToken = request.token();
        final SimpleHttpRequest httpPost = toHttpPost(requestUri, request, cloudToken);
        final String logPrefix = cloudToken.getName();
        logger.debug("Authenticating against universal IAM service [{}]", httpPost.getRequestUri());

        if (request.retrieveNewToken() && cloudToken.canGenerateRequestScopedToken() == false) {
            String message = Strings.format(
                "Request [%s] is authenticated with a %s token (%s), which does not support generating a request-scoped-token",
                request,
                cloudToken.getName(),
                cloudToken.getClass()
            );
            logger.warn(message);
            listener.onFailure(Exceptions.authenticationError(message));
            return;
        }

        final long startMs = System.currentTimeMillis();

        httpClient.execute(httpPost, new ActionListenerCallback(threadContext, ActionListener.wrap((SimpleHttpResponse result) -> {
            final long elapsedMs = System.currentTimeMillis() - startMs;
            if (elapsedMs > slowThresholdMs) {
                logger.info("Slow UIAM call [{}] ({}): {}ms, pool={}", logPrefix, reason, elapsedMs, getPoolStats());
            }
            handleResponse(result, listener, cloudToken);
        },
            ex -> listener.onFailure(
                new IllegalStateException(logPrefix + " authentication request against universal IAM service failed", ex)
            )
        )));
    }

    private void handleResponse(SimpleHttpResponse httpResponse, ActionListener<CloudAuthenticationResponse> listener, CloudToken token) {
        if (false == RestStatus.isSuccessful(httpResponse.getCode())) {
            handleUnsuccessfulResponse(httpResponse, listener, "authentication", token.getName());
            return;
        }

        final ContentType contentTypeHeader = httpResponse.getContentType();
        final String contentTypeValue = contentTypeHeader == null ? null : contentTypeHeader.getMimeType();
        if (false == ContentType.APPLICATION_JSON.getMimeType().equalsIgnoreCase(contentTypeValue)) {
            listener.onFailure(
                new IllegalStateException(
                    "unable to parse response. Content type was expected to be [application/json] but was [" + contentTypeValue + "]"
                )
            );
            return;
        }

        try {
            listener.onResponse(CloudAuthenticationResponse.parse(httpResponse.getBodyBytes()));
        } catch (Exception e) {
            listener.onFailure(new IllegalStateException("Failed to parse the response from universal IAM service", e));
        }
    }

    private static void handleUnsuccessfulResponse(
        SimpleHttpResponse httpResponse,
        ActionListener<?> listener,
        String requestType,
        String tokenType
    ) {
        CloudErrorResponse errorResponse = null;
        try {
            errorResponse = CloudErrorResponse.parse(httpResponse.getBodyBytes());
        } catch (Exception e) {
            logger.debug("Failed to parse error response, using fallback error handling", e);
        }

        if (httpResponse.getCode() == RestStatus.UNAUTHORIZED.getStatus()) {
            if (errorResponse != null) {
                String uiamCode = errorResponse.error().code();
                logger.debug(
                    "{} request using {} [{}] failed with status [{}], error type [{}], message [{}], code [{}]",
                    requestType,
                    tokenType,
                    errorResponse.requestId(),
                    httpResponse.getCode(),
                    errorResponse.error().type(),
                    errorResponse.error().message(),
                    uiamCode
                );
                ElasticsearchSecurityException ese = authenticationError("failed to authenticate " + tokenType + ": [{}]", uiamCode);
                ese.addMetadata(UniversalIamErrorCodes.AUTHENTICATION_ERROR_CODE_METADATA_KEY, uiamCode);
                listener.onFailure(ese);
            } else {
                logger.debug(
                    "{} request using {} failed with status [{}] and response [{}]",
                    requestType,
                    tokenType,
                    httpResponse.getCode(),
                    httpResponse.getBodyText()
                );
                listener.onFailure(authenticationError("failed to authenticate " + tokenType));
            }
        } else {
            // everything else is considered as unexpected (i.e. internal server error)
            if (errorResponse != null) {
                logger.warn(
                    "UIAM {} request using {} [{}] failed with unexpected status [{}], error type [{}], message [{}], code [{}]",
                    requestType,
                    tokenType,
                    errorResponse.requestId(),
                    httpResponse.getCode(),
                    errorResponse.error().type(),
                    errorResponse.error().message(),
                    errorResponse.error().code()
                );
                listener.onFailure(
                    new IllegalStateException(
                        "Received unexpected response for "
                            + requestType
                            + " request using "
                            + tokenType
                            + ": "
                            + "["
                            + errorResponse.error().message()
                            + "]["
                            + errorResponse.error().code()
                            + "]"
                    )
                );
            } else {
                logger.warn(
                    "UIAM {} {} request failed with unexpected status [{}] and response [{}]",
                    tokenType,
                    requestType,
                    httpResponse.getCode(),
                    httpResponse.getBodyText()
                );
                listener.onFailure(
                    new IllegalStateException(
                        "Received unexpected response [" + httpResponse.getCode() + "] for " + requestType + " request with " + tokenType
                    )
                );
            }
        }
    }

    public void grantApiKey(CloudGrantApiKeyRequest request, ActionListener<CloudGrantApiKeyResponse> listener) {
        assert Transports.assertNotTransportThread("UIAM network i/o should not happen on a transport thread");

        var cloudToken = request.token();
        var httpPost = toHttpPost(grantApiKeyUri, request, cloudToken);
        logger.debug("Granting API key from universal IAM service [{}]", httpPost.getRequestUri());

        httpClient.execute(httpPost, new ActionListenerCallback(threadContext, ActionListener.wrap((SimpleHttpResponse result) -> {
            if (RestStatus.isSuccessful(result.getCode()) == false) {
                handleUnsuccessfulResponse(result, listener, "grant API key", cloudToken.getName());
                return;
            }

            var contentType = result.getContentType() == null ? null : result.getContentType().getMimeType();
            if (ContentType.APPLICATION_JSON.getMimeType().equalsIgnoreCase(contentType) == false) {
                listener.onFailure(
                    new IllegalStateException(
                        "unable to parse response. Content type was expected to be [application/json] but was [" + contentType + "]"
                    )
                );
                return;
            }

            try {
                listener.onResponse(CloudGrantApiKeyResponse.parse(result.getBodyBytes()));
            } catch (Exception e) {
                listener.onFailure(new IllegalStateException("Failed to parse the response from universal IAM service", e));
            }
        },
            ex -> listener.onFailure(
                new IllegalStateException(cloudToken.getName() + " grant API key request against universal IAM service failed", ex)
            )
        )));
    }

    public void revokeApiKey(CloudApiKey apiKey, String keyId, ActionListener<Void> listener) {
        assert Transports.assertNotTransportThread("UIAM network i/o should not happen on a transport thread");

        var httpDelete = SimpleHttpRequest.create(Method.DELETE, revokeApiKeyUri.resolve(keyId));
        httpDelete.addHeader(HttpHeaders.AUTHORIZATION, apiKey.getHeader());
        if (apiKey.getClientAuthenticationSharedSecret() != null) {
            httpDelete.addHeader(CLIENT_AUTHENTICATION_HEADER, apiKey.getClientAuthenticationSharedSecret().toString());
        }

        logger.debug("Revoking API key from Universal IAM service {}", httpDelete.getRequestUri());

        httpClient.execute(httpDelete, new ActionListenerCallback(threadContext, ActionListener.wrap((SimpleHttpResponse result) -> {
            if (RestStatus.isSuccessful(result.getCode()) == false) {
                handleUnsuccessfulResponse(result, listener, "revoke API key", apiKey.getName());
                return;
            }

            listener.onResponse(null);
        },
            ex -> listener.onFailure(
                new IllegalStateException(apiKey.getName() + " revoke API key request against universal IAM service failed", ex)
            )
        )));
    }

    private static <T extends ToXContent> SimpleHttpRequest toHttpPost(URI requestUri, T request, CloudToken token) {
        final SimpleHttpRequest httpPost = SimpleHttpRequest.create(Method.POST, requestUri);
        httpPost.setBody(Strings.toString(request), ContentType.APPLICATION_JSON);
        httpPost.addHeader(HttpHeaders.AUTHORIZATION, token.getHeader());
        if (token.getClientAuthenticationSharedSecret() != null) {
            httpPost.addHeader(CLIENT_AUTHENTICATION_HEADER, token.getClientAuthenticationSharedSecret().toString());
        }
        return httpPost;
    }

    protected CloseableHttpAsyncClient createHttpClient(Settings settings, UniversalIamSslConfig sslConfig) {
        final PoolingAsyncClientConnectionManager newConnectionManager = PoolingAsyncClientConnectionManagerBuilder.create()
            .setTlsStrategy(sslConfig.getStrategy())
            .setDnsResolver(new SlowLoggingDnsResolver())
            .setPoolConcurrencyPolicy(PoolConcurrencyPolicy.STRICT)
            // FIFO leases pooled connections in rotation; LIFO leases the most recently used one.
            // UIAM sits behind a Kubernetes Service that balances *connections* evenly across pods,
            // but with LIFO and sub-millisecond-to-low-ms response times per request, the average
            // in-flight count is ~0-1, so the same connection is leased over and over and each
            // client effectively pins all of its requests to a single UIAM pod — no matter how
            // evenly its pooled connections are spread.
            .setConnPoolPolicy(PoolReusePolicy.FIFO)
            .setDefaultConnectionConfig(connectionConfigFactory.apply(settings))
            .setDefaultTlsConfig(
                TlsConfig.custom()
                    .setVersionPolicy(HttpVersionPolicy.FORCE_HTTP_1)
                    .setHandshakeTimeout(Timeout.ofMinutes(DEFAULT_SSL_HANDSHAKE_TIMEOUT_MINUTES))
                    .build()
            )
            .setMaxConnTotal(MAX_CONNECTIONS.get(settings))
            .setMaxConnPerRoute(MAX_CONNECTIONS.get(settings))
            .build();
        this.connectionManager = newConnectionManager;

        final CloseableHttpAsyncClient httpAsyncClient = HttpAsyncClients.custom()
            .setConnectionManager(newConnectionManager)
            // With a client certificate HttpClient binds each connection to the TLS principal and then refuses to reuse it for
            // requests that do not carry that state. Every request uses the same certificate, so tracking it only forces a new
            // TLS handshake per request.
            .disableConnectionState()
            .setRetryStrategy(CONNECTION_ERROR_RETRY_STRATEGY)
            .build();
        httpAsyncClient.start();
        return httpAsyncClient;
    }

    @Override
    public void close() throws IOException {
        synchronized (this) {
            if (false == closed) {
                closed = true;
                httpClient.close();
            }
        }
    }

    public static Set<Setting<?>> getSettings() {
        Set<Setting<?>> set = new HashSet<>();
        set.add(CONNECT_TIMEOUT);
        set.add(SOCKET_TIMEOUT);
        set.add(MAX_CONNECTIONS);
        return set;
    }

    static final class ActionListenerCallback implements FutureCallback<SimpleHttpResponse> {
        private final ActionListener<SimpleHttpResponse> listener;
        private final Supplier<ThreadContext.StoredContext> context;

        ActionListenerCallback(ThreadContext threadContext, ActionListener<SimpleHttpResponse> listener) {
            this.context = threadContext.newRestorableContext(true);
            this.listener = listener;
        }

        @Override
        public void completed(final SimpleHttpResponse result) {
            try (ThreadContext.StoredContext ignore = context.get()) {
                listener.onResponse(result);
            }
        }

        @Override
        public void failed(Exception e) {
            try (ThreadContext.StoredContext ignore = context.get()) {
                listener.onFailure(e);
            }
        }

        @Override
        public void cancelled() {
            this.failed(new IOException("HTTP request cancelled"));
        }
    }

    private class RefreshHttpClientRunnable implements Runnable {
        private final Settings settings;
        private final PlainActionFuture<CloseableHttpAsyncClient> clientFuture = new PlainActionFuture<>() {
            @Override
            protected boolean blockingAllowed() {
                return true;
            }
        };

        RefreshHttpClientRunnable(Settings settings) {
            this.settings = settings;
        }

        public void setHttpClient(CloseableHttpAsyncClient client) {
            assert clientFuture.isDone() == false : "http client future was already completed!";
            clientFuture.onResponse(client);
        }

        @Override
        public void run() {
            CloseableHttpAsyncClient oldClient;
            synchronized (UniversalIamClient.this) {
                if (closed) {
                    logger.debug("UniversalIamClient is closed, skipping HTTP client refresh");
                    return;
                }

                if (clientFuture.isDone() == false) {
                    // wait for setup
                    try {
                        oldClient = clientFuture.get();
                    } catch (InterruptedException ex) {
                        Thread.currentThread().interrupt();
                        return;
                    } catch (ExecutionException ex) {
                        logger.error("Failed to recreate Http Client from new settings, keeping the existing client", ex);
                        return;
                    }
                } else {
                    oldClient = httpClient;
                }

                try {
                    httpClient = createHttpClient(settings, sslConfig);
                } catch (Exception ex) {
                    logger.error("Failed to recreate Http Client from new settings, keeping the existing client", ex);
                    return;
                }

                oldClient.close(CloseMode.GRACEFUL);
            }
        }
    }

    PoolStats getPoolStats() {
        return connectionManager.getTotalStats();
    }

    /**
     * used for testing
     */
    protected CloseableHttpAsyncClient getHttpClient() {
        return httpClient;
    }
}
