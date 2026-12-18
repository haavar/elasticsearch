/*
 * Copyright Elasticsearch B.V. and/or licensed to Elasticsearch B.V. under one
 * or more contributor license agreements. Licensed under the Elastic License
 * 2.0; you may not use this file except in compliance with the Elastic License
 * 2.0.
 */

package org.elasticsearch.xpack.remotecluster;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JOSEObjectType;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.JWSHeader;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.util.Base64;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;

import java.io.IOException;
import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.MessageDigest;
import java.security.PrivateKey;
import java.security.cert.CertificateFactory;
import java.security.cert.X509Certificate;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Instant;
import java.util.Date;
import java.util.List;

/**
 * Creates the signed provenance assertion that an upstream Elastic service attaches to an internal credential, as
 * {@code X-Client-Authentication: Assertion <jwt>}. In production Elasticsearch only forwards the assertion it receives, so the tests
 * play the upstream service: they sign with a service certificate that UIAM trusts and bind the assertion to the credential with the
 * {@code ath} claim.
 */
final class UiamProvenanceAssertion {

    private static final String TYPE = "uiam-provenance+jwt";
    private static final String UIAM_AUDIENCE = "spiffe://uiam.elastic.co";
    private static final long LIFETIME_SECONDS = 30;
    private static final int DNS_SAN_TYPE = 2;

    private final X509Certificate certificate;
    private final PrivateKey privateKey;

    /**
     * @param certificateResource classpath resource of the signing certificate, which must carry the identity as a DNS SAN
     * @param keyResource classpath resource of its unencrypted PKCS8 PEM key
     */
    UiamProvenanceAssertion(String certificateResource, String keyResource) {
        try {
            try (InputStream in = resource(certificateResource)) {
                this.certificate = (X509Certificate) CertificateFactory.getInstance("X.509").generateCertificate(in);
            }
            final String pem = new String(resource(keyResource).readAllBytes(), StandardCharsets.US_ASCII);
            final byte[] der = java.util.Base64.getMimeDecoder()
                .decode(pem.replace("-----BEGIN PRIVATE KEY-----", "").replace("-----END PRIVATE KEY-----", ""));
            this.privateKey = KeyFactory.getInstance("RSA").generatePrivate(new PKCS8EncodedKeySpec(der));
        } catch (IOException | GeneralSecurityException e) {
            throw new AssertionError("cannot load the assertion signing certificate and key", e);
        }
    }

    /**
     * Signs an assertion for the given credential, the bearer token or API key value that is sent in the {@code Authorization} header.
     */
    String signFor(String credential) {
        return sign(credential, hashOf(credential));
    }

    /**
     * Signs an assertion whose {@code ath} claim does not match the credential it accompanies.
     */
    String signWithMismatchedCredentialHash(String credential) {
        return sign(credential, hashOf(credential + "-another-credential"));
    }

    private String sign(String credential, String credentialHash) {
        try {
            final Instant now = Instant.now();
            final JWSHeader header = new JWSHeader.Builder(JWSAlgorithm.RS256).type(new JOSEObjectType(TYPE))
                .x509CertChain(List.of(Base64.encode(certificate.getEncoded())))
                .build();
            final JWTClaimsSet claims = new JWTClaimsSet.Builder().subject(subject())
                .audience(UIAM_AUDIENCE)
                .issueTime(Date.from(now))
                .expirationTime(Date.from(now.plusSeconds(LIFETIME_SECONDS)))
                .claim("ath", credentialHash)
                .build();
            final SignedJWT jwt = new SignedJWT(header, claims);
            jwt.sign(new RSASSASigner(privateKey));
            return jwt.serialize();
        } catch (JOSEException | GeneralSecurityException e) {
            throw new AssertionError("cannot sign the assertion", e);
        }
    }

    private String subject() throws GeneralSecurityException {
        for (List<?> san : certificate.getSubjectAlternativeNames()) {
            if (san.get(0).equals(DNS_SAN_TYPE)) {
                return (String) san.get(1);
            }
        }
        throw new AssertionError("the signing certificate has no DNS SAN to use as the assertion subject");
    }

    /**
     * UIAM binds an assertion to a credential with the unpadded base64url SHA-256 of the credential value.
     */
    private static String hashOf(String credential) {
        try {
            final byte[] digest = MessageDigest.getInstance("SHA-256").digest(credential.getBytes(StandardCharsets.UTF_8));
            return java.util.Base64.getUrlEncoder().withoutPadding().encodeToString(digest);
        } catch (GeneralSecurityException e) {
            throw new AssertionError(e);
        }
    }

    private static InputStream resource(String name) {
        final InputStream in = UiamProvenanceAssertion.class.getResourceAsStream("/" + name);
        if (in == null) {
            throw new AssertionError("missing test resource [" + name + "]");
        }
        return in;
    }
}
