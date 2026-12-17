/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.common.Strings;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xcontent.ConstructingObjectParser;
import org.elasticsearch.xcontent.ObjectParser;
import org.elasticsearch.xcontent.ParseField;
import org.elasticsearch.xcontent.XContentParser;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticateProjectContext;
import org.elasticsearch.xpack.security.cloud.CloudCredentialsMetadata;

import java.io.IOException;
import java.util.List;

import static org.elasticsearch.xpack.security.cloud.uiam.UniversalIamUtils.createJsonParser;

class CloudAuthenticationResponseParser {

    private static final ParseField TYPE_FIELD = new ParseField("type");
    private static final ParseField CONTEXTS_FIELD = new ParseField("contexts");
    private static final ParseField CREDENTIALS_FIELD = new ParseField("credentials");
    private static final ParseField ORGANIZATION_ID_FIELD = new ParseField("organization_id");

    private static final ParseField API_KEY_ID_FIELD = new ParseField("api_key_id");
    private static final ParseField API_KEY_DESCRIPTION_FIELD = new ParseField("api_key_description");

    private static final ParseField USER_ID_FIELD = new ParseField("user_id");
    private static final ParseField USER_EMAIL_FIELD = new ParseField("email");
    private static final ParseField USER_FIRST_NAME_FIELD = new ParseField("first_name");
    private static final ParseField USER_LAST_NAME_FIELD = new ParseField("last_name");

    private static final ParseField ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD = new ParseField("organization_service_account_id");

    private static final ParseField TOKEN_FIELD = new ParseField("token");

    private static final ObjectParser<Builder, ?> PARSER = buildParser();

    /**
     * Construct a response object from an HTTP body ({@code data}) using a {@link ConstructingObjectParser}
     */
    static CloudAuthenticationResponse parse(byte[] data) throws IOException {
        try (XContentParser parser = createJsonParser(data)) {
            final Builder builder = PARSER.parse(parser, null);
            return builder.build();
        }
    }

    private static class Builder {
        // common
        private String type;
        private String organizationId;
        private List<CloudAuthenticateProjectContext> contexts;
        private CloudCredentialsMetadata credentials;
        private SecureString token;

        // api-key
        private String apiKeyId;
        private String apiKeyDescription;

        // user
        private Long userId;
        private String email;
        private String firstName;
        private String lastName;

        // organization service account
        private String organizationServiceAccountId;

        public void setType(String type) {
            this.type = type;
        }

        public void setOrganizationId(String organizationId) {
            this.organizationId = organizationId;
        }

        public void setContexts(List<CloudAuthenticateProjectContext> contexts) {
            this.contexts = contexts;
        }

        public void setCredentials(CloudCredentialsMetadata credentials) {
            this.credentials = credentials;
        }

        public void setToken(SecureString token) {
            this.token = token;
        }

        public void setApiKeyId(String apiKeyId) {
            this.apiKeyId = apiKeyId;
        }

        public void setApiKeyDescription(String apiKeyDescription) {
            this.apiKeyDescription = apiKeyDescription;
        }

        public void setUserId(Long userId) {
            this.userId = userId;
        }

        public void setEmail(String email) {
            this.email = email;
        }

        public void setFirstName(String firstName) {
            this.firstName = firstName;
        }

        public void setLastName(String lastName) {
            this.lastName = lastName;
        }

        public void setOrganizationServiceAccountId(String organizationServiceAccountId) {
            this.organizationServiceAccountId = organizationServiceAccountId;
        }

        public CloudAuthenticationResponse build() {
            if (type != null) {
                switch (type) {
                    case "api-key":
                        return buildApiKey();
                    case "user":
                        return buildUser();
                    case "organization-service-account":
                        return buildOrganizationServiceAccount();
                }
            }

            if (organizationServiceAccountId != null) {
                if (apiKeyId != null || userId != null) {
                    throw new IllegalArgumentException(
                        Strings.format(
                            "cloud authentication response body has [%s] = [%s], but [%s] together with [%s] or [%s] fields",
                            TYPE_FIELD,
                            type,
                            ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD,
                            API_KEY_ID_FIELD,
                            USER_ID_FIELD
                        )
                    );
                }
                return buildOrganizationServiceAccount();
            }

            if (apiKeyId != null) {
                if (userId != null) {
                    throw new IllegalArgumentException(
                        Strings.format(
                            "cloud authentication response body has [%s] = [%s], but both [%s] and [%s] fields",
                            TYPE_FIELD,
                            type,
                            API_KEY_ID_FIELD,
                            USER_ID_FIELD
                        )
                    );
                } else {
                    return buildApiKey();
                }
            } else {
                if (userId == null) {
                    throw new IllegalArgumentException(
                        Strings.format(
                            "cloud authentication response body has none of [%s], [%s] or [%s] fields (%s = [%s], %s.type is [%s])",
                            API_KEY_ID_FIELD,
                            USER_ID_FIELD,
                            ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD,
                            TYPE_FIELD,
                            type,
                            CREDENTIALS_FIELD,
                            (credentials == null ? null : credentials.type())
                        )
                    );
                } else {
                    return buildUser();
                }
            }
        }

        private CloudAuthenticationResponse buildApiKey() {
            require(organizationId, ORGANIZATION_ID_FIELD);
            require(apiKeyId, API_KEY_ID_FIELD);
            if (Strings.isNullOrBlank(apiKeyId)) {
                throw new IllegalArgumentException(
                    "field [" + API_KEY_ID_FIELD + "] has empty value [" + apiKeyId + "] in cloud authentication response"
                );
            }
            return new CloudAuthenticationResponse(
                organizationId,
                new CloudAuthenticationResponse.ApiKeyInfo(apiKeyId, apiKeyDescription),
                contexts,
                credentials,
                type,
                token
            );
        }

        private CloudAuthenticationResponse buildOrganizationServiceAccount() {
            require(organizationId, ORGANIZATION_ID_FIELD);
            require(organizationServiceAccountId, ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD);
            if (Strings.isNullOrBlank(organizationServiceAccountId)) {
                throw new IllegalArgumentException(
                    "field ["
                        + ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD
                        + "] has empty value ["
                        + organizationServiceAccountId
                        + "] in cloud authentication response"
                );
            }
            return new CloudAuthenticationResponse(
                organizationId,
                new CloudAuthenticationResponse.ServiceAccountInfo(organizationServiceAccountId),
                contexts,
                credentials,
                type,
                token
            );
        }

        private CloudAuthenticationResponse buildUser() {
            require(userId, USER_ID_FIELD);
            return new CloudAuthenticationResponse(
                organizationId,
                new CloudAuthenticationResponse.UserInfo(String.valueOf(userId), email, firstName, lastName),
                contexts,
                credentials,
                type,
                token
            );
        }

        private void require(Object value, ParseField field) {
            if (value == null) {
                throw new IllegalArgumentException("required field [" + field + "] is missing from cloud authentication response");
            }
        }
    }

    private static ObjectParser<Builder, ?> buildParser() {
        final ObjectParser<Builder, Void> parser = new ObjectParser<>("authenticate_project_response", true, Builder::new);

        // common
        parser.declareString(Builder::setType, TYPE_FIELD);
        parser.declareString(Builder::setOrganizationId, ORGANIZATION_ID_FIELD);
        parser.declareObjectArray(Builder::setContexts, (p, c) -> CloudAuthenticateProjectContext.parse(p), CONTEXTS_FIELD);
        parser.declareObject(Builder::setCredentials, (p, c) -> CloudCredentialsMetadata.parse(p), CREDENTIALS_FIELD);
        parser.declareString(Builder::setToken, str -> new SecureString(str.toCharArray()), TOKEN_FIELD);

        // api-key
        parser.declareString(Builder::setApiKeyId, API_KEY_ID_FIELD);
        parser.declareString(Builder::setApiKeyDescription, API_KEY_DESCRIPTION_FIELD);

        // user
        parser.declareLong(Builder::setUserId, USER_ID_FIELD);
        parser.declareString(Builder::setEmail, USER_EMAIL_FIELD);
        parser.declareString(Builder::setFirstName, USER_FIRST_NAME_FIELD);
        parser.declareString(Builder::setLastName, USER_LAST_NAME_FIELD);

        // organization service account
        parser.declareString(Builder::setOrganizationServiceAccountId, ORGANIZATION_SERVICE_ACCOUNT_ID_FIELD);

        return parser;
    }
}
