package testes;

import com.nimbusds.jose.*;
import com.nimbusds.jose.crypto.MACSigner;
import com.nimbusds.jose.crypto.RSASSASigner;
import com.nimbusds.jose.jwk.JWKSet;
import com.nimbusds.jose.jwk.RSAKey;
import com.nimbusds.jose.jwk.gen.RSAKeyGenerator;
import com.nimbusds.jose.jwk.source.ImmutableJWKSet;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jwt.*;
import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;
import server.AuthenticatedUser;
import server.GoogleTokenValidator;
import server.TokenValidationException;
import server.TokenValidationException.Reason;
import java.nio.charset.StandardCharsets;
import java.time.*;
import java.util.*;

/** Chaves geradas no proprio teste: nenhum token real nem acesso ao Google. */
class GoogleTokenValidatorTest {
    private static final String CLIENT_ID = "app-de-teste.apps.googleusercontent.com";
    private static final Instant NOW = Instant.parse("2026-01-15T12:00:00Z");

    private static RSAKey googleKey;
    private static RSAKey attackerKey;
    private GoogleTokenValidator validator;

    @BeforeAll
    static void generateKeys() throws JOSEException {
        googleKey = new RSAKeyGenerator(2048).keyID("chave-1").generate();
        // Mesmo identificador, outra chave privada.
        attackerKey = new RSAKeyGenerator(2048).keyID("chave-1").generate();
    }

    @BeforeEach
    void createValidator() {
        validator = new GoogleTokenValidator(CLIENT_ID,
                new ImmutableJWKSet<SecurityContext>(new JWKSet(googleKey.toPublicJWK())),
                Clock.fixed(NOW, ZoneOffset.UTC));
    }

    @Test
    void validTokenYieldsIdentity() throws Exception {
        for (String issuer : List.of("accounts.google.com", "https://accounts.google.com"))
            assertEquals(new AuthenticatedUser("123456", "pessoa@example.com"),
                    validator.validate(sign(claims().issuer(issuer))));
        assertEquals("123456", validator.validate(sign(claims().claim("azp", CLIENT_ID))).googleSub());
    }

    @Test
    void unverifiedEmailIsNotExposed() throws Exception {
        for (Object verified : Arrays.asList(false, null, "true"))
            assertNull(validator.validate(sign(claims().claim("email_verified", verified))).email());
        assertNull(validator.validate(sign(claims().claim("email", null))).email());
    }

    @Test
    void signatureFromAnotherKeyIsRejected() throws Exception {
        assertRejected(Reason.SIGNATURE, sign(attackerKey, claims()));
    }

    @Test
    void alteredContentIsRejected() throws Exception {
        String[] original = sign(claims()).split("\\.");
        String[] other = sign(claims().subject("outra-pessoa")).split("\\.");
        assertRejected(Reason.SIGNATURE, original[0] + "." + other[1] + "." + original[2]);
    }

    @Test
    void unknownKeyIdIsRejected() throws Exception {
        assertRejected(Reason.SIGNATURE,
                sign(new RSAKeyGenerator(2048).keyID("chave-2").generate(), claims()));
    }

    @Test
    void otherAlgorithmsAreRejected() throws Exception {
        // Confusao de algoritmo: HMAC usando a chave publica como segredo.
        var hmac = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.HS256).keyID("chave-1").build(),
                claims().build());
        hmac.sign(new MACSigner(googleKey.toRSAPublicKey().getEncoded()));
        assertRejected(Reason.SIGNATURE, hmac.serialize());
        var rs512 = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS512).keyID("chave-1").build(),
                claims().build());
        rs512.sign(new RSASSASigner(googleKey));
        assertRejected(Reason.SIGNATURE, rs512.serialize());
        assertRejected(Reason.MALFORMED, new PlainJWT(claims().build()).serialize());
    }

    @Test
    void malformedInputIsRejected() {
        String notJson = Base64.getUrlEncoder().encodeToString("texto".getBytes(StandardCharsets.UTF_8));
        for (String token : Arrays.asList(null, "", "abc", "a.b.c", "a.b.c.d.e",
                notJson + "." + notJson + "." + notJson, "a".repeat(16_385)))
            assertRejected(Reason.MALFORMED, token);
    }

    @Test
    void otherIssuersAreRejected() throws Exception {
        assertRejected(Reason.ISSUER, sign(claims().issuer("https://accounts.google.com.example")));
        assertRejected(Reason.ISSUER, sign(claims().issuer(null)));
    }

    @Test
    void otherAudiencesAreRejected() throws Exception {
        assertRejected(Reason.AUDIENCE, sign(claims().audience("outra-aplicacao")));
        assertRejected(Reason.AUDIENCE, sign(claims().audience((String) null)));
        assertRejected(Reason.AUDIENCE, sign(claims().audience(List.of(CLIENT_ID, "outra-aplicacao"))));
        assertRejected(Reason.AUDIENCE, sign(claims().claim("azp", "outra-aplicacao")));
    }

    @Test
    void expirationAllowsOnlySmallClockSkew() throws Exception {
        validator.validate(sign(claims().expirationTime(at(-59))));
        assertRejected(Reason.EXPIRED, sign(claims().expirationTime(at(-60))));
    }

    @Test
    void issueTimeMustBeRecentAndNotFuture() throws Exception {
        validator.validate(sign(claims().issueTime(at(60))));
        validator.validate(sign(claims().issueTime(at(-660))));
        assertRejected(Reason.ISSUED_AT, sign(claims().issueTime(at(61))));
        assertRejected(Reason.ISSUED_AT, sign(claims().issueTime(at(-661))));
        assertRejected(Reason.ISSUED_AT, sign(claims().notBeforeTime(at(61))));
    }

    @Test
    void requiredClaimsMustExist() throws Exception {
        assertRejected(Reason.CLAIMS, sign(claims().expirationTime(null)));
        assertRejected(Reason.CLAIMS, sign(claims().issueTime(null)));
        assertRejected(Reason.CLAIMS, sign(claims().subject(null)));
        assertRejected(Reason.CLAIMS, sign(claims().subject(" ")));
        assertRejected(Reason.CLAIMS, sign(claims().subject("1".repeat(256))));
    }

    @Test
    void unavailableKeysRejectTheToken() throws Exception {
        var offline = new GoogleTokenValidator(CLIENT_ID, (selector, context) -> {
            throw new KeySourceException("sem rede");
        }, Clock.fixed(NOW, ZoneOffset.UTC));
        String token = sign(claims());
        assertEquals(Reason.KEYS_UNAVAILABLE,
                assertThrows(TokenValidationException.class, () -> offline.validate(token)).reason());
    }

    @Test
    void failuresDoNotRevealTheToken() throws Exception {
        String token = sign(claims().audience("outra-aplicacao"));
        var failure = assertThrows(TokenValidationException.class, () -> validator.validate(token));
        assertNull(failure.getCause());
        assertFalse(failure.getMessage().contains(token));
        assertFalse(failure.getMessage().contains("pessoa@example.com"));
    }

    @Test
    void clientIdIsMandatory() {
        for (String clientId : Arrays.asList(null, "", " "))
            assertThrows(IllegalArgumentException.class, () -> new GoogleTokenValidator(clientId));
    }

    private static JWTClaimsSet.Builder claims() {
        return new JWTClaimsSet.Builder()
                .issuer("https://accounts.google.com")
                .audience(CLIENT_ID)
                .subject("123456")
                .claim("email", "pessoa@example.com")
                .claim("email_verified", true)
                .issueTime(at(-5))
                .expirationTime(at(3600));
    }

    private static Date at(long secondsFromNow) {
        return Date.from(NOW.plusSeconds(secondsFromNow));
    }

    private static String sign(JWTClaimsSet.Builder claims) throws JOSEException {
        return sign(googleKey, claims);
    }

    private static String sign(RSAKey key, JWTClaimsSet.Builder claims) throws JOSEException {
        var token = new SignedJWT(new JWSHeader.Builder(JWSAlgorithm.RS256).keyID(key.getKeyID()).build(),
                claims.build());
        token.sign(new RSASSASigner(key));
        return token.serialize();
    }

    private void assertRejected(Reason reason, String token) {
        assertEquals(reason,
                assertThrows(TokenValidationException.class, () -> validator.validate(token)).reason());
    }
}
