/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.remotecluster;

import co.elastic.elasticsearch.test.fixtures.uiam.CosmosDbEmulatorTestContainer;
import co.elastic.elasticsearch.test.fixtures.uiam.UiamServiceTestContainer;

import com.carrotsearch.randomizedtesting.annotations.ThreadLeakFilters;

import org.elasticsearch.client.Request;
import org.elasticsearch.client.RequestOptions;
import org.elasticsearch.client.ResponseException;
import org.elasticsearch.search.SearchHit;
import org.elasticsearch.search.SearchResponseUtils;
import org.elasticsearch.test.cluster.ElasticsearchCluster;
import org.elasticsearch.test.cluster.util.resource.Resource;
import org.elasticsearch.test.fixtures.testcontainers.TestContainersThreadFilter;
import org.junit.ClassRule;
import org.junit.rules.RuleChain;
import org.junit.rules.TestRule;
import org.testcontainers.utility.MountableFile;

import java.time.Instant;
import java.util.Arrays;
import java.util.List;
import java.util.Map;
import java.util.concurrent.atomic.AtomicReference;
import java.util.stream.Collectors;

import static org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields.CLIENT_AUTHENTICATION_HEADER;
import static org.hamcrest.Matchers.containsInAnyOrder;
import static org.hamcrest.Matchers.containsString;
import static org.hamcrest.Matchers.equalTo;

@ThreadLeakFilters(filters = { TestContainersThreadFilter.class })
public class RemoteClusterSecurityCloudAuthenticationRestIT extends AbstractRemoteClusterSecurityTestCase {

    private static final AtomicReference<Map<String, Object>> API_KEY_REFERENCE = new AtomicReference<>();

    private static final String API_KEY_ACCESS = """
        {
            "search": [
              {
                  "names": ["test-index"]
              }
            ]
        }""";

    /**
     * The port UIAM serves HTTPS on. The UIAM container shares the Cosmos DB container's network, so the port is published there.
     */
    private static final int UIAM_HTTPS_PORT = 8443;

    /**
     * Plays the upstream Elastic service that obtained the internal credential and vouches for it with a signed assertion. Elasticsearch
     * only forwards the assertion to UIAM.
     */
    private static final UiamProvenanceAssertion upstreamService = new UiamProvenanceAssertion(
        "ssl/uiam-upstream.crt",
        "ssl/uiam-upstream.key"
    );

    private static final CosmosDbEmulatorTestContainer cosmosDbContainer = new CosmosDbEmulatorTestContainer();
    private static final UiamServiceTestContainer uiamContainer = new UiamServiceTestContainer(cosmosDbContainer);

    static {
        // Elasticsearch must use mutual TLS to talk to UIAM, so serve UIAM over HTTPS and trust the CA that signed the client certificate.
        cosmosDbContainer.addExposedPort(UIAM_HTTPS_PORT);
        uiamContainer.withCopyFileToContainer(MountableFile.forClasspathResource("ssl/uiam-server.crt"), "/etc/mtls/server.crt")
            .withCopyFileToContainer(MountableFile.forClasspathResource("ssl/uiam-server.key"), "/etc/mtls/server.key")
            .withCopyFileToContainer(MountableFile.forClasspathResource("ssl/uiam-ca.crt"), "/etc/mtls/ca.crt")
            .withEnv("quarkus.tls.https.key-store.pem.0.cert", "/etc/mtls/server.crt")
            .withEnv("quarkus.tls.https.key-store.pem.0.key", "/etc/mtls/server.key")
            .withEnv("quarkus.tls.https.trust-store.pem.certs", "/etc/mtls/ca.crt");

        queryCluster = ElasticsearchCluster.local()
            .name("query-cluster")
            .apply(commonClusterConfig)
            .setting("xpack.security.remote_cluster_client.ssl.enabled", "true")
            .setting("xpack.security.remote_cluster_client.ssl.certificate_authorities", "remote-cluster-ca.crt")
            .setting("serverless.universal_iam_service.enabled", "true")
            .setting("serverless.universal_iam_service.url", () -> "https://" + uiamContainer.getHost() + ":" + uiamHttpsPort())
            .setting("serverless.universal_iam_service.ssl.certificate_authorities", "uiam-ca.crt")
            .setting("serverless.universal_iam_service.ssl.certificate", "uiam-client.crt")
            .setting("serverless.universal_iam_service.ssl.key", "uiam-client.key")
            .configFile("uiam-ca.crt", Resource.fromClasspath("ssl/uiam-ca.crt"))
            .configFile("uiam-client.crt", Resource.fromClasspath("ssl/uiam-client.crt"))
            .configFile("uiam-client.key", Resource.fromClasspath("ssl/uiam-client.key"))
            .keystore("cluster.remote." + REMOTE_CLUSTER_ALIAS + ".credentials", () -> {
                if (API_KEY_REFERENCE.get() == null) {
                    final Map<String, Object> apiKeyMap = createCrossClusterAccessApiKey(API_KEY_ACCESS);
                    API_KEY_REFERENCE.set(apiKeyMap);
                }
                return (String) API_KEY_REFERENCE.get().get("encoded");
            })
            .build();

        fulfillingCluster = ElasticsearchCluster.local()
            .name("fulfilling-cluster")
            .apply(commonClusterConfig)
            .setting("remote_cluster_server.enabled", "true")
            .setting("remote_cluster.port", "0")
            .setting("xpack.security.remote_cluster_server.ssl.enabled", "true")
            .setting("xpack.security.remote_cluster_server.ssl.key", "remote-cluster.key")
            .setting("xpack.security.remote_cluster_server.ssl.certificate", "remote-cluster.crt")
            .keystore("xpack.security.remote_cluster_server.ssl.secure_key_passphrase", "remote-cluster-password")
            .build();
    }

    private static int uiamHttpsPort() {
        return cosmosDbContainer.getMappedPort(UIAM_HTTPS_PORT);
    }

    @ClassRule
    public static TestRule clusterRule = RuleChain.outerRule(cosmosDbContainer)
        .around(uiamContainer)
        .around(fulfillingCluster)
        .around(queryCluster);

    public void testRcsWithCloudAuthentication() throws Exception {
        configureRemoteCluster(false);

        var uiamAccessToken = uiamContainer.createCloudAccessToken(
            "1010902301",
            "1",
            "Test",
            "User",
            "test@example.com",
            List.of("remote_search"),
            "elastic-cloud",
            Instant.now().plusSeconds(3600),
            "elasticsearch",
            Map.of("scope", "all")
        );

        {
            var request = new Request("PUT", "/_security/role/remote_search");
            request.setJsonEntity("""
                {
                    "remote_indices": [{
                        "clusters": ["my_remote_cluster"],
                        "names": ["test-index"],
                        "privileges": ["read"]
                    }]
                }""");
            assertOK(adminClient().performRequest(request));
        }

        var index = new Request("PUT", "/test-index/_doc/1?refresh=true");
        index.setJsonEntity("""
            {"message": "hello"}""");
        assertOK(performRequestAgainstFulfillingCluster(index));

        var search = new Request("GET", "/my_remote_cluster:test-index/_search");
        search.setOptions(
            RequestOptions.DEFAULT.toBuilder()
                .addHeader("Authorization", "Bearer " + uiamAccessToken)
                .addHeader(CLIENT_AUTHENTICATION_HEADER, "Assertion " + upstreamService.signFor(uiamAccessToken))
        );
        var response = client().performRequest(search);

        var searchResponse = SearchResponseUtils.parseSearchResponse(responseAsParser(response));
        try {
            var actualIndices = Arrays.stream(searchResponse.getHits().getHits()).map(SearchHit::getIndex).collect(Collectors.toList());
            assertThat(actualIndices, containsInAnyOrder("test-index"));
        } finally {
            searchResponse.decRef();
        }
    }

    public void testRcsWithAssertionForAnotherCredentialFails() throws Exception {
        configureRemoteCluster(false);

        var uiamAccessToken = uiamContainer.createCloudAccessToken(
            "1010902301",
            "1",
            "Test",
            "User",
            "test@example.com",
            List.of("remote_search"),
            "elastic-cloud",
            Instant.now().plusSeconds(3600),
            "elasticsearch",
            Map.of("scope", "all")
        );

        var search = new Request("GET", "/my_remote_cluster:test-index/_search");
        search.setOptions(
            RequestOptions.DEFAULT.toBuilder()
                .addHeader("Authorization", "Bearer " + uiamAccessToken)
                .addHeader(CLIENT_AUTHENTICATION_HEADER, "Assertion " + upstreamService.signWithMismatchedCredentialHash(uiamAccessToken))
        );

        var response = expectThrows(ResponseException.class, () -> client().performRequest(search));

        assertThat(response.getResponse().getStatusLine().getStatusCode(), equalTo(401));
        assertThat(response.getMessage(), containsString("failed to authenticate cloud access token: [0xD6EFE1]"));
    }

    public void testRcsWithLocalOnlyRole() throws Exception {
        configureRemoteCluster(false);

        var uiamAccessToken = uiamContainer.createCloudAccessToken(
            "1010902301",
            "1",
            "Test",
            "User",
            "test@example.com",
            List.of("local_search"),
            "elastic-cloud",
            Instant.now().plusSeconds(3600),
            "elasticsearch",
            Map.of("scope", "all")
        );

        {
            var request = new Request("PUT", "/_security/role/local_search");
            request.setJsonEntity("""
                {
                    "indices": [ { "names" : [ "*" ], "privileges": [ "read" ] } ],
                    "remote_indices": []
                }""");
            assertOK(adminClient().performRequest(request));
        }

        var search = new Request("GET", "/my_remote_cluster:test-index/_search");
        search.setOptions(
            RequestOptions.DEFAULT.toBuilder()
                .addHeader("Authorization", "Bearer " + uiamAccessToken)
                .addHeader(CLIENT_AUTHENTICATION_HEADER, "Assertion " + upstreamService.signFor(uiamAccessToken))
        );
        var response = expectThrows(ResponseException.class, () -> client().performRequest(search));

        assertThat(response.getResponse().getStatusLine().getStatusCode(), equalTo(403));
        assertThat(response.getMessage(), containsString("no remote indices privileges apply for the target cluster"));
    }
}
