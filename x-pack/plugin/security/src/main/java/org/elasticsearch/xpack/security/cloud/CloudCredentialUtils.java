/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.common.bytes.BytesArray;
import org.elasticsearch.common.bytes.BytesReference;
import org.elasticsearch.common.io.stream.BytesStreamOutput;
import org.elasticsearch.common.settings.SecureString;
import org.elasticsearch.xpack.core.security.cloud.CloudCredential;
import org.elasticsearch.xpack.security.cloud.model.CloudToken;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.util.Arrays;
import java.util.Base64;

/**
 * Serialization helpers for converting between {@link CloudCredential} and {@link CloudToken}.
 * <p>
 * The on-wire/at-rest format is the base64-encoded {@link org.elasticsearch.common.io.stream.NamedWriteable}
 * representation of the token, held as a {@link SecureString} inside {@link CloudCredential}.
 */
public final class CloudCredentialUtils {

    private CloudCredentialUtils() {}

    public static CloudCredential serialize(CloudToken token) {
        byte[] rawBytes = null;
        byte[] encodedBytes = null;
        try (var out = new BytesStreamOutput()) {
            out.writeNamedWriteable(token);
            rawBytes = BytesReference.toBytes(out.bytes());
            encodedBytes = Base64.getEncoder().encode(rawBytes);
            var chars = new char[encodedBytes.length];
            for (var i = 0; i < encodedBytes.length; i++) {
                chars[i] = (char) encodedBytes[i];
            }
            return new CloudCredential(new SecureString(chars));
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            if (rawBytes != null) {
                Arrays.fill(rawBytes, (byte) 0);
            }
            if (encodedBytes != null) {
                Arrays.fill(encodedBytes, (byte) 0);
            }
        }
    }

    public static CloudToken deserialize(CloudCredential serialized) {
        byte[] encodedBytes = null;
        byte[] decoded = null;
        try {
            char[] chars = serialized.value().getChars();
            encodedBytes = new byte[chars.length];
            for (var i = 0; i < encodedBytes.length; i++) {
                encodedBytes[i] = (byte) chars[i];
            }
            decoded = Base64.getDecoder().decode(encodedBytes);
            return CloudToken.readFrom(new BytesArray(decoded).streamInput());
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } finally {
            if (encodedBytes != null) {
                Arrays.fill(encodedBytes, (byte) 0);
            }
            if (decoded != null) {
                Arrays.fill(decoded, (byte) 0);
            }
        }
    }
}
