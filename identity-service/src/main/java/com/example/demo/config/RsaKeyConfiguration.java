package com.example.demo.config;

import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.KeyUse;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.proc.SecurityContext;
import org.springframework.beans.factory.annotation.Qualifier;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.context.annotation.Bean;
import org.springframework.context.annotation.Configuration;
import org.springframework.context.annotation.Primary;
import org.springframework.core.io.Resource;
import org.springframework.core.io.ResourceLoader;
import org.springframework.security.oauth2.jwt.JwtEncoder;
import org.springframework.security.oauth2.jwt.NimbusJwtEncoder;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.security.KeyFactory;
import java.security.GeneralSecurityException;
import java.security.Signature;
import java.security.interfaces.RSAPrivateKey;
import java.security.interfaces.RSAPublicKey;
import java.security.spec.PKCS8EncodedKeySpec;
import java.security.spec.X509EncodedKeySpec;
import java.util.Base64;

@Configuration
public class RsaKeyConfiguration {
    @Bean
    @Primary
    RSAKey signingKey(ResourceLoader loader,
            @Value("${app.jwt.private-key-path}") String privatePath,
            @Value("${app.jwt.public-key-path}") String publicPath,
            @Value("${app.jwt.key-id}") String keyId) throws Exception {
        RSAPrivateKey privateKey = loadPrivateKey(loader.getResource(privatePath));
        RSAPublicKey publicKey = loadPublicKey(loader.getResource(publicPath));
        validateKeyPair(privateKey, publicKey);
        return new RSAKey.Builder(publicKey).privateKey(privateKey)
                .keyID(keyId).keyUse(KeyUse.SIGNATURE).algorithm(JWSAlgorithm.RS256).build();
    }

    @Bean
    RSAKey publicSigningKey(@Qualifier("signingKey") RSAKey signingKey) {
        return signingKey.toPublicJWK();
    }

    @Bean
    JwtEncoder jwtEncoder(@Qualifier("signingKey") RSAKey signingKey) {
        JWKSource<SecurityContext> source = new ImmutableJWKSet<>(new JWKSet(signingKey));
        return new NimbusJwtEncoder(source);
    }

    static void validateKeyPair(RSAPrivateKey privateKey, RSAPublicKey publicKey) {
        if (privateKey == null || publicKey == null
                || privateKey.getModulus().bitLength() < 2048
                || publicKey.getModulus().bitLength() < 2048
                || !privateKey.getModulus().equals(publicKey.getModulus())) {
            throw new IllegalStateException("JWT RSA key pair is invalid or smaller than 2048 bits.");
        }

        try {
            byte[] challenge = "library-management-platform-rsa-key-check"
                    .getBytes(StandardCharsets.UTF_8);
            Signature signer = Signature.getInstance("SHA256withRSA");
            signer.initSign(privateKey);
            signer.update(challenge);
            byte[] proof = signer.sign();

            Signature verifier = Signature.getInstance("SHA256withRSA");
            verifier.initVerify(publicKey);
            verifier.update(challenge);
            if (!verifier.verify(proof)) {
                throw new IllegalStateException(
                        "JWT_PRIVATE_KEY_PATH and JWT_PUBLIC_KEY_PATH do not contain a matching RSA key pair.");
            }
        } catch (GeneralSecurityException exception) {
            throw new IllegalStateException("Unable to validate the configured JWT RSA key pair.", exception);
        }
    }

    private RSAPrivateKey loadPrivateKey(Resource resource) throws Exception {
        return (RSAPrivateKey) KeyFactory.getInstance("RSA")
                .generatePrivate(new PKCS8EncodedKeySpec(decodePem(resource, "PRIVATE KEY")));
    }

    private RSAPublicKey loadPublicKey(Resource resource) throws Exception {
        return (RSAPublicKey) KeyFactory.getInstance("RSA")
                .generatePublic(new X509EncodedKeySpec(decodePem(resource, "PUBLIC KEY")));
    }

    private byte[] decodePem(Resource resource, String label) throws IOException {
        String pem;
        try (var input = resource.getInputStream()) {
            pem = new String(input.readAllBytes(), StandardCharsets.UTF_8);
        }
        String begin = "-----BEGIN " + label + "-----";
        String end = "-----END " + label + "-----";
        if (!pem.contains(begin) || !pem.contains(end)) {
            throw new IllegalStateException("Expected PEM key with header " + begin);
        }
        String body = pem.replace(begin, "").replace(end, "").replaceAll("\\s", "");
        return Base64.getDecoder().decode(body);
    }
}
