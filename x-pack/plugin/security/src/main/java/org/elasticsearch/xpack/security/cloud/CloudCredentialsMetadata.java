/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud;

import org.elasticsearch.core.Nullable;
import org.elasticsearch.xcontent.ConstructingObjectParser;
import org.elasticsearch.xcontent.ParseField;
import org.elasticsearch.xcontent.XContentParser;

import java.io.IOException;
import java.time.Instant;

import static org.elasticsearch.xcontent.ConstructingObjectParser.constructorArg;
import static org.elasticsearch.xcontent.ConstructingObjectParser.optionalConstructorArg;

public record CloudCredentialsMetadata(String type, boolean internal, Instant creation, @Nullable Instant expiration) {

    private static final ParseField TYPE_FIELD = new ParseField("type");
    private static final ParseField INTERNAL_FIELD = new ParseField("internal");
    private static final ParseField CREATION_FIELD = new ParseField("creation");
    private static final ParseField EXPIRATION_FIELD = new ParseField("expiration");

    private static final ConstructingObjectParser<CloudCredentialsMetadata, Void> PARSER = buildParser();

    private static ConstructingObjectParser<CloudCredentialsMetadata, Void> buildParser() {
        final ConstructingObjectParser<CloudCredentialsMetadata, Void> parser = new ConstructingObjectParser<>(
            "credentials",
            true,
            a -> new CloudCredentialsMetadata(
                (String) a[0],  // type
                (boolean) a[1], // internal
                Instant.parse((String) a[2]), // creation
                a[3] != null ? Instant.parse((String) a[3]) : null // expiration
            )
        );
        parser.declareString(constructorArg(), TYPE_FIELD);
        parser.declareBoolean(constructorArg(), INTERNAL_FIELD);
        parser.declareString(constructorArg(), CREATION_FIELD);
        parser.declareString(optionalConstructorArg(), EXPIRATION_FIELD);
        return parser;
    }

    public static CloudCredentialsMetadata parse(XContentParser parser) throws IOException {
        return PARSER.parse(parser, null);
    }
}
