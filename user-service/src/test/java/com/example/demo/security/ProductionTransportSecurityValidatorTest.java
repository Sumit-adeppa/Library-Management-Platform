package com.example.demo.security;

import org.junit.jupiter.api.Test;
import static org.junit.jupiter.api.Assertions.*;

class ProductionTransportSecurityValidatorTest {
    private static final String HTTPS_EUREKA = "https://eureka.internal/eureka/";
    private static final String DATABASE = "jdbc:postgresql://db.internal:5432/library_users?sslmode=verify-full";
    private static final String KEYSTORE = "file:/run/secrets/user.p12";

    private ProductionTransportSecurityValidator validator(
            String jdbcUrl, String hikariSslMode, String flywayUrl, String flywaySslMode,
            String hikariFactory, String hikariFactoryArg, String hikariHostnameVerifier,
            String flywayFactory, String flywayFactoryArg, String flywayHostnameVerifier,
            boolean smtpEnabled, boolean smtpRequired, boolean smtpHostnameCheck,
            int smtpConnectTimeout, int smtpReadTimeout, int smtpWriteTimeout) {
        return new ProductionTransportSecurityValidator(
                "production", HTTPS_EUREKA, true, KEYSTORE, true, false, jdbcUrl,
                smtpEnabled, smtpRequired, smtpHostnameCheck, smtpConnectTimeout, smtpReadTimeout, smtpWriteTimeout,
                hikariSslMode, flywayUrl, flywaySslMode,
                hikariFactory, hikariFactoryArg, hikariHostnameVerifier,
                flywayFactory, flywayFactoryArg, flywayHostnameVerifier);
    }

    @Test void allowsLocalDevelopmentDefaults() {
        assertDoesNotThrow(() -> new ProductionTransportSecurityValidator(
                "development", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_users", false, false, false, 0, 0, 0,
                "", "", "", "", "", "", "", "", ""));
    }

    @Test void rejectsProductionWithoutPostgresCertificateVerification() {
        assertThrows(IllegalStateException.class, () -> validator(
                "jdbc:postgresql://db.internal:5432/library_users?sslmode=require", "", "", "",
                "", "", "", "", "", "", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsProductionWithoutVerifiedSmtpStartTlsAndTimeouts() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "", "", "", "", "",
                true, false, false, 0, 0, 0));
    }

    @Test void rejectsContradictoryHikariSslModeOverride() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "disable", "", "", "", "", "", "", "", "",
                true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsFlywayUrlWithoutVerifiedPostgresTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "jdbc:postgresql://db.internal:5432/library_users?sslmode=disable", "",
                "", "", "", "", "", "", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsFlywayDriverPropertyThatDowngradesTls() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "disable", "", "", "", "", "", "",
                true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsCustomHikariSslFactory() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "org.postgresql.ssl.NonValidatingFactory", "", "",
                "", "", "", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsHikariHostnameVerifierOverride() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "", "com.example.AcceptAllHostnameVerifier",
                "", "", "", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsFlywaySslFactoryOverride() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "", "",
                "org.postgresql.ssl.NonValidatingFactory", "", "", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsFlywayHostnameVerifierOverride() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "", "", "", "",
                "com.example.AcceptAllHostnameVerifier", true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsHikariAndFlywaySslFactoryArgumentOverrides() {
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "custom-trust-config", "", "", "", "",
                true, true, true, 5000, 10000, 10000));
        assertThrows(IllegalStateException.class, () -> validator(
                DATABASE, "", "", "", "", "", "", "", "custom-trust-config", "",
                true, true, true, 5000, 10000, 10000));
    }

    @Test void acceptsProductionOnlyWithVerifiedDatabaseAndSmtpTransport() {
        assertDoesNotThrow(() -> validator(
                DATABASE, "", "", "", "", "", "", "", "", "",
                true, true, true, 5000, 10000, 10000));
    }

    @Test void rejectsUrlSslFactoryAndHostnameVerifierParametersIncludingEncodedNames() {
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslfactory=org.postgresql.ssl.NonValidatingFactory"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslhostnameverifier=com.example.AcceptAll"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&%73slfactory=org.postgresql.ssl.NonValidatingFactory"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslfactory"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslfactoryarg=custom"));
    }

    @Test void recognizesOnlySingleVerifyFullPostgresSslMode() {
        assertTrue(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&connectTimeout=3"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=require"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?sslmode=verify-full&sslmode=disable"));
        assertFalse(ProductionTransportSecurityValidator.usesPostgresVerifyFull(
                "jdbc:postgresql://db:5432/library?%73slmode=verify-full&sslmode=disable"));
    }
    @Test void rejectsUnknownEnvironment() {
        assertThrows(IllegalStateException.class, () -> new ProductionTransportSecurityValidator(
                "staging", "http://localhost:8761/eureka/", false, "", false, true,
                "jdbc:postgresql://localhost:5432/library_users", false, false, false, 0, 0, 0,
                "", "", "", "", "", "", "", "", ""));
    }

}
