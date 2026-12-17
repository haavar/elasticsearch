/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.uiam;

import org.elasticsearch.common.Strings;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.common.settings.Settings;
import org.elasticsearch.common.util.concurrent.ThreadContext;
import org.elasticsearch.xcontent.XContentParser;
import org.elasticsearch.xcontent.XContentParserConfiguration;
import org.elasticsearch.xcontent.XContentType;
import org.elasticsearch.xpack.core.security.authc.Authentication;
import org.elasticsearch.xpack.core.security.authc.Authentication.CredentialManagedBy;
import org.elasticsearch.xpack.core.security.authc.RealmConfig;
import org.elasticsearch.xpack.core.security.authc.RealmSettings;
import org.elasticsearch.xpack.core.security.authc.Subject;
import org.elasticsearch.xpack.core.security.authc.saml.SingleSpSamlRealmSettings;
import org.elasticsearch.xpack.security.cloud.CloudAuthenticationFields;

import java.io.IOException;
import java.util.List;
import java.util.Map;
import java.util.Set;
import java.util.stream.Collectors;

import static org.elasticsearch.xpack.core.security.authc.saml.SamlRealmSettings.EXCLUDE_ROLES;

/**
 * Utilities for universal IAM authentication.
 */
public final class UniversalIamUtils {

    public static boolean isCloudManaged(Authentication authentication) {
        if (authentication == null) {
            return false;
        }
        if (authentication.isCloudApiKey() || authentication.isCloudServiceAccount()) {
            return true;
        }
        final Subject subject = authentication.getEffectiveSubject();
        if (subject.getType() != Subject.Type.USER) {
            return false;
        }
        final String managedBy = (String) subject.getMetadata().get(CloudAuthenticationFields.MANAGED_BY);
        if (false == CredentialManagedBy.CLOUD.getDisplayName().equalsIgnoreCase(managedBy)) {
            return false;
        }
        final String realmType = subject.getRealm().getType();
        return isSamlRealm(realmType);
    }

    public static RealmConfig.RealmIdentifier findSamlRealm(Settings settings) {
        final List<RealmConfig.RealmIdentifier> samlRealms = findUiamSamlRealms(settings);
        switch (samlRealms.size()) {
            case 0:
                throw new IllegalStateException("Cannot find SAML realm in current project");
            case 1:
                return samlRealms.getFirst();
            default:
                throw new IllegalStateException("Found multiple SAML realms [" + samlRealms + "] in current project");
        }
    }

    public static Set<String> findSamlRealmExcludedRoles(Settings settings) {
        return findUiamSamlRealms(settings).stream()
            .flatMap(realm -> EXCLUDE_ROLES.apply(realm.getType()).getConcreteSettingForNamespace(realm.getName()).get(settings).stream())
            .collect(Collectors.toUnmodifiableSet());
    }

    private static List<RealmConfig.RealmIdentifier> findUiamSamlRealms(Settings settings) {
        return RealmSettings.getRealmSettings(settings)
            .entrySet()
            .stream()
            .filter(r -> isSamlRealm(r.getKey().getType()))
            .filter(r -> hasUiamPrivateAttributes(r.getValue()))
            .map(Map.Entry::getKey)
            .toList();
    }

    private static boolean hasUiamPrivateAttributes(Settings settings) {
        if (settings.hasValue("private_attributes")) {
            final List<String> privateAttributes = settings.getAsList("private_attributes", List.of());
            return Set.copyOf(privateAttributes).containsAll(UniversalIamSamlAttributes.ALL);
        }
        return false;
    }

    private static boolean isSamlRealm(String realmType) {
        return SingleSpSamlRealmSettings.TYPE.equals(realmType); // TODO multi-project support in serverless || MultiProjectSpSamlRealmSettings.TYPE.equals(realmType);
    }

    /**
     * Creates a JSON parser with the default configuration.
     */
    public static XContentParser createJsonParser(byte[] data) throws IOException {
        return XContentType.JSON.xContent().createParser(XContentParserConfiguration.EMPTY, data);
    }

    /**
     * Gets header value from thread context. The header name is case-insensitive.
     *
     * @param threadContext contains the request headers
     * @param headerName the name of the header to look for
     * @return the secure string value of the header or null if not found
     * @throws IllegalArgumentException if multiple values are found
     */
    public static SecureString getHeaderValue(final ThreadContext threadContext, final String headerName) {
        final List<String> headerValues = threadContext.getRequestHeadersOnly()
            .entrySet()
            .stream()
            .filter(e -> headerName.equalsIgnoreCase(e.getKey()))
            .filter(e -> Strings.hasText(e.getValue()))
            .map(Map.Entry::getValue)
            .toList();
        if (headerValues.isEmpty()) {
            return null;
        } else if (headerValues.size() == 1) {
            return new SecureString(headerValues.getFirst().toCharArray());
        } else {
            throw new IllegalArgumentException("received multiple values for single-valued header [" + headerName + "]");
        }
    }
}
