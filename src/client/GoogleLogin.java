package client;

import client.GoogleLoginException.Reason;
import com.nimbusds.jose.util.JSONObjectUtils;
import java.io.IOException;
import java.net.URI;
import java.net.URLEncoder;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.text.ParseException;
import java.time.Duration;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.Locale;
import java.util.Map;
import java.util.function.Consumer;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Login Google para aplicativo Desktop: OAuth 2.0 Authorization Code + PKCE (OpenID Connect).
 *
 * <p>Devolve o ID Token sem valida-lo. Assinatura e claims sao responsabilidade do servidor, que
 * nao deve confiar em nenhuma identidade informada pelo cliente.
 */
public final class GoogleLogin {
    public static final String SCOPES = "openid email profile";

    private static final URI AUTHORIZATION_ENDPOINT = URI.create("https://accounts.google.com/o/oauth2/v2/auth");
    private static final URI TOKEN_ENDPOINT = URI.create("https://oauth2.googleapis.com/token");
    private static final Duration LOGIN_TIMEOUT = Duration.ofMinutes(3);
    private static final Duration HTTP_TIMEOUT = Duration.ofSeconds(15);
    /** Limite do campo AUTH proposto em TP4-CONTRATOS.md. */
    private static final int MAX_ID_TOKEN = 16_384;
    private static final Pattern JWT = Pattern.compile("[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+\\.[A-Za-z0-9_-]+");
    private static final Pattern OAUTH_ERROR = Pattern.compile("[a-z_]{1,40}");

    private final String clientId;
    private final String clientSecret;
    private final URI authorizationEndpoint;
    private final URI tokenEndpoint;
    private final Consumer<URI> browser;
    private final Duration timeout;
    private final SecureRandom random = new SecureRandom();

    /** Permite substituir os enderecos e o navegador nos testes; a aplicacao usa fromEnvironment. */
    public GoogleLogin(String clientId, String clientSecret, URI authorizationEndpoint, URI tokenEndpoint,
            Consumer<URI> browser, Duration timeout) throws GoogleLoginException {
        if (clientId == null || clientId.isBlank() || clientSecret == null || clientSecret.isBlank())
            throw new GoogleLoginException(Reason.CONFIGURATION,
                    "Defina GOOGLE_CLIENT_ID e GOOGLE_CLIENT_SECRET (ver docs/google-login.md)");
        boolean loopback = "http".equals(tokenEndpoint.getScheme()) && "127.0.0.1".equals(tokenEndpoint.getHost());
        if (!"https".equals(tokenEndpoint.getScheme()) && !loopback)
            throw new GoogleLoginException(Reason.CONFIGURATION, "O endereco de tokens deve usar HTTPS");
        this.clientId = clientId;
        this.clientSecret = clientSecret;
        this.authorizationEndpoint = authorizationEndpoint;
        this.tokenEndpoint = tokenEndpoint;
        this.browser = browser;
        this.timeout = timeout;
    }

    /** Configuracao de producao, lida das variaveis de ambiente. */
    public static GoogleLogin fromEnvironment(Consumer<String> display) throws GoogleLoginException {
        return new GoogleLogin(System.getenv("GOOGLE_CLIENT_ID"), System.getenv("GOOGLE_CLIENT_SECRET"),
                AUTHORIZATION_ENDPOINT, TOKEN_ENDPOINT, url -> openBrowser(url, display), LOGIN_TIMEOUT);
    }

    /** Abre o navegador, aguarda o usuario e devolve o ID Token. Bloqueia ate o fim ou o prazo. */
    public String login() throws GoogleLoginException {
        String state = randomValue();
        String verifier = randomValue();
        try (var callback = new OAuthCallbackServer(state)) {
            URI redirect = callback.redirectUri();
            var query = new LinkedHashMap<String, String>();
            query.put("response_type", "code");
            query.put("client_id", clientId);
            query.put("redirect_uri", redirect.toString());
            query.put("scope", SCOPES);
            query.put("state", state);
            query.put("code_challenge", challenge(verifier));
            query.put("code_challenge_method", "S256");
            // Permite escolher contas diferentes ao demonstrar dois clientes na mesma maquina.
            query.put("prompt", "select_account");
            browser.accept(URI.create(authorizationEndpoint + "?" + form(query)));
            return exchange(callback.await(timeout), verifier, redirect);
        } catch (IOException e) {
            throw new GoogleLoginException(Reason.NETWORK, "Nao foi possivel abrir o callback local", e);
        }
    }

    private String exchange(String code, String verifier, URI redirect) throws GoogleLoginException {
        var body = new LinkedHashMap<String, String>();
        body.put("grant_type", "authorization_code");
        body.put("code", code);
        body.put("code_verifier", verifier);
        body.put("client_id", clientId);
        body.put("client_secret", clientSecret);
        body.put("redirect_uri", redirect.toString());
        var request = HttpRequest.newBuilder(tokenEndpoint)
                .timeout(HTTP_TIMEOUT)
                .header("Content-Type", "application/x-www-form-urlencoded")
                .POST(HttpRequest.BodyPublishers.ofString(form(body)))
                .build();
        HttpResponse<String> response;
        try (var http = HttpClient.newBuilder().connectTimeout(HTTP_TIMEOUT).build()) {
            response = http.send(request, HttpResponse.BodyHandlers.ofString());
        } catch (IOException e) {
            throw new GoogleLoginException(Reason.NETWORK, "Falha de rede ao trocar o codigo por tokens", e);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GoogleLoginException(Reason.INTERRUPTED, "Login interrompido", e);
        }
        return idToken(response);
    }

    private static String idToken(HttpResponse<String> response) throws GoogleLoginException {
        // A resposta contem tokens: nao anexar o corpo nem a ParseException a falha.
        String token = null;
        String error = null;
        try {
            var json = JSONObjectUtils.parse(response.body());
            token = JSONObjectUtils.getString(json, "id_token");
            error = JSONObjectUtils.getString(json, "error");
        } catch (ParseException e) {
            // Tratado abaixo como resposta sem ID Token.
        }
        if (response.statusCode() != 200)
            throw new GoogleLoginException(Reason.TOKEN_EXCHANGE,
                    "Troca do codigo recusada: HTTP " + response.statusCode()
                            + (error != null && OAUTH_ERROR.matcher(error).matches() ? " (" + error + ")" : ""));
        if (token == null || token.length() > MAX_ID_TOKEN || !JWT.matcher(token).matches())
            throw new GoogleLoginException(Reason.TOKEN_EXCHANGE, "Resposta sem um ID Token utilizavel");
        return token;
    }

    /** 32 bytes aleatorios em Base64URL: 43 caracteres, o minimo aceito para o code_verifier. */
    private String randomValue() {
        byte[] bytes = new byte[32];
        random.nextBytes(bytes);
        return base64Url(bytes);
    }

    private static String challenge(String verifier) {
        try {
            return base64Url(MessageDigest.getInstance("SHA-256")
                    .digest(verifier.getBytes(StandardCharsets.US_ASCII)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 indisponivel", e);
        }
    }

    private static String base64Url(byte[] bytes) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(bytes);
    }

    private static String form(Map<String, String> fields) {
        return fields.entrySet().stream()
                .map(e -> URLEncoder.encode(e.getKey(), StandardCharsets.UTF_8) + "="
                        + URLEncoder.encode(e.getValue(), StandardCharsets.UTF_8))
                .collect(Collectors.joining("&"));
    }

    private static void openBrowser(URI url, Consumer<String> display) {
        display.accept("[login] Conclua o login no navegador. Se ele nao abrir, acesse:\n" + url);
        String os = System.getProperty("os.name").toLowerCase(Locale.ROOT);
        // Sem shell intermediario: os "&" da URL nao sao interpretados.
        ProcessBuilder command = os.startsWith("windows")
                ? new ProcessBuilder("rundll32", "url.dll,FileProtocolHandler", url.toString())
                : new ProcessBuilder(os.startsWith("mac") ? "open" : "xdg-open", url.toString());
        try {
            command.redirectOutput(ProcessBuilder.Redirect.DISCARD)
                    .redirectError(ProcessBuilder.Redirect.DISCARD)
                    .start();
        } catch (IOException e) {
            display.accept("[login] Nao foi possivel abrir o navegador automaticamente");
        }
    }

    /** Execucao isolada para testar o login real, sem servidor de mensageria. */
    public static void main(String[] args) {
        try {
            String token = fromEnvironment(System.out::println).login();
            System.out.println("[login] ID Token recebido (" + token.length() + " caracteres; nao exibido)");
        } catch (GoogleLoginException e) {
            System.err.println("[login] " + e.reason() + ": " + e.getMessage());
            System.exit(1);
        }
    }
}
