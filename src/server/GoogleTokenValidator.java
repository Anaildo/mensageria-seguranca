package server;

import com.nimbusds.jose.JOSEException;
import com.nimbusds.jose.JWSAlgorithm;
import com.nimbusds.jose.KeySourceException;
import com.nimbusds.jose.jwk.source.JWKSource;
import com.nimbusds.jose.jwk.source.JWKSourceBuilder;
import com.nimbusds.jose.proc.BadJOSEException;
import com.nimbusds.jose.proc.JWSVerificationKeySelector;
import com.nimbusds.jose.proc.SecurityContext;
import com.nimbusds.jose.util.DefaultResourceRetriever;
import com.nimbusds.jwt.JWTClaimsSet;
import com.nimbusds.jwt.SignedJWT;
import com.nimbusds.jwt.proc.DefaultJWTProcessor;
import java.net.MalformedURLException;
import java.net.URI;
import java.text.ParseException;
import java.time.Clock;
import java.time.Duration;
import java.time.Instant;
import java.util.Date;
import java.util.List;
import java.util.Set;
import server.TokenValidationException.Reason;

/** Valida o ID Token do Google no servidor. Uma instancia pode ser usada por varias conexoes. */
public final class GoogleTokenValidator {
    private static final String GOOGLE_KEYS = "https://www.googleapis.com/oauth2/v3/certs";
    private static final Set<String> ISSUERS = Set.of("accounts.google.com", "https://accounts.google.com");
    /** Limite do campo AUTH proposto em TP4-CONTRATOS.md. */
    private static final int MAX_ID_TOKEN = 16_384;
    /** Tolerancia para diferenca entre os relogios do servidor e do Google. */
    private static final Duration CLOCK_SKEW = Duration.ofSeconds(60);
    /** O cliente faz login imediatamente antes de conectar; tokens antigos sao recusados. */
    private static final Duration MAX_AGE = Duration.ofMinutes(10);

    private final String clientId;
    private final Clock clock;
    private final DefaultJWTProcessor<SecurityContext> processor = new DefaultJWTProcessor<>();

    /** Configuracao de producao: chaves publicas obtidas do Google, com cache. */
    public GoogleTokenValidator(String clientId) {
        this(clientId, googleKeys(), Clock.systemUTC());
    }

    /** Permite substituir as chaves e o relogio nos testes. */
    public GoogleTokenValidator(String clientId, JWKSource<SecurityContext> keys, Clock clock) {
        if (clientId == null || clientId.isBlank())
            throw new IllegalArgumentException("Defina GOOGLE_CLIENT_ID (ver docs/google-token-validation.md)");
        this.clientId = clientId;
        this.clock = clock;
        // Somente RS256: o algoritmo nunca e escolhido pelo token recebido.
        processor.setJWSKeySelector(new JWSVerificationKeySelector<>(JWSAlgorithm.RS256, keys));
        // Os claims sao conferidos em validate(), com o relogio injetado e motivo especifico.
        processor.setJWTClaimsSetVerifier((claims, context) -> {
        });
    }

    private static JWKSource<SecurityContext> googleKeys() {
        try {
            var retriever = new DefaultResourceRetriever(5000, 5000, 100_000);
            return JWKSourceBuilder.<SecurityContext>create(URI.create(GOOGLE_KEYS).toURL(), retriever)
                    .retrying(true)
                    .build();
        } catch (MalformedURLException e) {
            throw new IllegalStateException(e);
        }
    }

    /** Devolve a identidade somente se a assinatura e todos os claims forem validos. */
    public AuthenticatedUser validate(String idToken) throws TokenValidationException {
        JWTClaimsSet claims = verifySignature(idToken);
        if (claims.getIssuer() == null || !ISSUERS.contains(claims.getIssuer()))
            throw rejected(Reason.ISSUER, "Emissor nao aceito");
        // Audiencia unica: um token compartilhado com outra aplicacao tambem e recusado.
        if (!List.of(clientId).equals(claims.getAudience()))
            throw rejected(Reason.AUDIENCE, "Audiencia nao aceita");
        Object authorizedParty = claims.getClaim("azp");
        if (authorizedParty != null && !clientId.equals(authorizedParty))
            throw rejected(Reason.AUDIENCE, "Parte autorizada nao aceita");
        verifyTimes(claims);
        String subject = claims.getSubject();
        if (subject == null || subject.isBlank() || subject.length() > 255)
            throw rejected(Reason.CLAIMS, "Identificador do usuario ausente ou invalido");
        // O e-mail so e confiavel quando o Google afirma te-lo verificado.
        String email = Boolean.TRUE.equals(claims.getClaim("email_verified"))
                && claims.getClaim("email") instanceof String value && !value.isBlank() ? value : null;
        return new AuthenticatedUser(subject, email);
    }

    private JWTClaimsSet verifySignature(String idToken) throws TokenValidationException {
        if (idToken == null || idToken.length() > MAX_ID_TOKEN)
            throw rejected(Reason.MALFORMED, "ID Token ausente ou grande demais");
        try {
            // As excecoes de leitura nao sao anexadas: podem citar o conteudo do token.
            SignedJWT token = SignedJWT.parse(idToken);
            return processor.process(token, null);
        } catch (ParseException e) {
            throw rejected(Reason.MALFORMED, "ID Token mal formado");
        } catch (KeySourceException e) {
            throw new TokenValidationException(Reason.KEYS_UNAVAILABLE, "Chaves do Google indisponiveis", e);
        } catch (BadJOSEException | JOSEException e) {
            throw rejected(Reason.SIGNATURE, "Assinatura nao verificada");
        }
    }

    private void verifyTimes(JWTClaimsSet claims) throws TokenValidationException {
        Instant now = clock.instant();
        Date expiration = claims.getExpirationTime();
        Date issuedAt = claims.getIssueTime();
        if (expiration == null || issuedAt == null)
            throw rejected(Reason.CLAIMS, "Datas obrigatorias ausentes");
        if (!now.isBefore(expiration.toInstant().plus(CLOCK_SKEW)))
            throw rejected(Reason.EXPIRED, "ID Token expirado");
        if (issuedAt.toInstant().isAfter(now.plus(CLOCK_SKEW))
                || issuedAt.toInstant().isBefore(now.minus(MAX_AGE).minus(CLOCK_SKEW)))
            throw rejected(Reason.ISSUED_AT, "Momento de emissao nao aceito");
        Date notBefore = claims.getNotBeforeTime();
        if (notBefore != null && notBefore.toInstant().isAfter(now.plus(CLOCK_SKEW)))
            throw rejected(Reason.ISSUED_AT, "ID Token ainda nao e valido");
    }

    private static TokenValidationException rejected(Reason reason, String message) {
        return new TokenValidationException(reason, message);
    }
}
