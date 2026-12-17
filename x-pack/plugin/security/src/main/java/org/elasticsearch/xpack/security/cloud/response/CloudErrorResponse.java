/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.security.cloud.response;

import org.elasticsearch.common.Strings;
import org.elasticsearch.core.Nullable;
import org.elasticsearch.xcontent.ConstructingObjectParser;
import org.elasticsearch.xcontent.ParseField;
import org.elasticsearch.xcontent.XContentParser;

import java.io.IOException;

import static org.elasticsearch.xcontent.ConstructingObjectParser.constructorArg;
import static org.elasticsearch.xcontent.ConstructingObjectParser.optionalConstructorArg;
import static org.elasticsearch.xpack.security.cloud.uiam.UniversalIamUtils.createJsonParser;

/**
 * Error response from the universal IAM service.
 *
 * @param requestId the request ID associated with the error
 * @param error     the error details containing message, type, resource, and code
 */
public record CloudErrorResponse(String requestId, ErrorDetails error) {

    private static final ParseField REQUEST_ID_FIELD = new ParseField("request_id");
    private static final ParseField ERROR_FIELD = new ParseField("error");

    private static final ConstructingObjectParser<CloudErrorResponse, Void> PARSER = buildParser();

    private static ConstructingObjectParser<CloudErrorResponse, Void> buildParser() {
        final ConstructingObjectParser<CloudErrorResponse, Void> parser = new ConstructingObjectParser<>(
            "cloud_error_response",
            true,
            a -> new CloudErrorResponse(
                (String) a[0],           // requestId
                (ErrorDetails) a[1]      // error
            )
        );
        parser.declareString(constructorArg(), REQUEST_ID_FIELD);
        parser.declareObject(constructorArg(), (p, c) -> ErrorDetails.parse(p), ERROR_FIELD);
        return parser;
    }

    /**
     * Parse a cloud error response from raw bytes.
     * The data is expected to be in JSON format.
     *
     * @param data the raw response data
     * @return the parsed CloudErrorResponse
     * @throws IOException in case of an I/O error
     */
    public static CloudErrorResponse parse(byte[] data) throws IOException {
        try (XContentParser parser = createJsonParser(data)) {
            return PARSER.parse(parser, null);
        }
    }

    /**
     * Error details contained within the error response.
     *
     * @param message  the error message
     * @param type     the error type
     * @param resource the resource associated with the error
     * @param code     the error code
     */
    public record ErrorDetails(String message, String type, @Nullable String resource, @Nullable String code) {

        private static final ParseField MESSAGE_FIELD = new ParseField("message");
        private static final ParseField TYPE_FIELD = new ParseField("type");
        private static final ParseField RESOURCE_FIELD = new ParseField("resource");
        private static final ParseField CODE_FIELD = new ParseField("code");

        private static final ConstructingObjectParser<ErrorDetails, Void> PARSER = buildErrorParser();

        private static ConstructingObjectParser<ErrorDetails, Void> buildErrorParser() {
            final ConstructingObjectParser<ErrorDetails, Void> parser = new ConstructingObjectParser<>(
                "error_details",
                true,
                a -> new ErrorDetails(
                    (String) a[0],       // message
                    (String) a[1],       // type
                    (String) a[2],       // resource
                    (String) a[3]        // code
                )
            );
            parser.declareString(constructorArg(), MESSAGE_FIELD);
            parser.declareString(constructorArg(), TYPE_FIELD);
            parser.declareString(optionalConstructorArg(), RESOURCE_FIELD);
            parser.declareString(optionalConstructorArg(), CODE_FIELD);
            return parser;
        }

        public ErrorDetails {
            Strings.requireNonBlank(message, "message must not be null or empty");
            Strings.requireNonBlank(type, "type must not be null or empty");
        }

        public static ErrorDetails parse(XContentParser parser) throws IOException {
            return PARSER.parse(parser, null);
        }
    }
}
