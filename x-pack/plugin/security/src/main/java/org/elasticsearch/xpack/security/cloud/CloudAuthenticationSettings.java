/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.common.settings.Setting;
import org.elasticsearch.common.settings.SettingsException;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamClient;
import org.elasticsearch.xpack.security.cloud.uiam.UniversalIamSslConfig;

import java.net.URI;
import java.net.URISyntaxException;
import java.util.ArrayList;
import java.util.List;

public class CloudAuthenticationSettings {

    // TODO these need to not use "serverless" in the paths; probably need to avoid direct "UIAM" references as well

    /**
     * Setting for enabling or disabling the Universal IAM service. Defaults to disabled.
     */
    public static final Setting<Boolean> UNIVERSAL_IAM_SERVICE_ENABLED_SETTING = Setting.boolSetting(
        "serverless.universal_iam_service.enabled",
        false,
        Setting.Property.NodeScope
    );

    /**
     * Setting for controlling if SAML SSO login should return UIAM access tokens or not.
     * Defaults to true.
     */
    public static final Setting<Boolean> UNIVERSAL_IAM_SERVICE_SSO_ENABLED_SETTING = Setting.boolSetting(
        "serverless.universal_iam_service.sso.enabled",
        true,
        Setting.Property.NodeScope,
        Setting.Property.Dynamic
    );

    /**
     * The URL of the Universal IAM service that is used to authenticate universal API keys and tokens. Defaults to regional UIAM service.
     */
    public static final Setting<URI> UNIVERSAL_IAM_SERVICE_URL_SETTING = new Setting<>(
        "serverless.universal_iam_service.url",
        "https://uiam.uiam-regional.svc.cluster.local",
        s -> {
            try {
                return new URI(s);
            } catch (URISyntaxException e) {
                throw new SettingsException("Cannot parse [serverless.universal_iam_service.url] setting as a URL", e);
            }
        },
        Setting.Property.NodeScope
    );

    public static List<Setting<?>> getSettings() {
        List<Setting<?>> settings = new ArrayList<>(List.of(
            UNIVERSAL_IAM_SERVICE_ENABLED_SETTING,
            UNIVERSAL_IAM_SERVICE_SSO_ENABLED_SETTING,
            UNIVERSAL_IAM_SERVICE_URL_SETTING
        ));

        settings.addAll(UniversalIamClient.getSettings());
        settings.addAll(UniversalIamSslConfig.getSettings());

        return settings;
    }
}
