package testes;

import client.GoogleLogin;
import client.GoogleLoginException;
import client.GoogleLoginException.Reason;
import com.sun.net.httpserver.HttpServer;
import org.junit.jupiter.api.*;
import static org.junit.jupiter.api.Assertions.*;
import java.io.*;
import java.net.*;
import java.net.http.*;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.*;
import java.util.function.Consumer;

/** Google e navegador simulados em loopback: nenhum teste usa a rede externa ou credenciais reais. */
class GoogleLoginTest {
    private static final String ID_TOKEN = "cabecalho.conteudo.assinatura";
    private static final URI AUTHORIZATION = URI.create("https://accounts.example/auth");

    private HttpServer tokenServer;
    private URI tokenEndpoint;
    private int status = 200;
    private String response = "{\"access_token\":\"acesso\",\"id_token\":\"" + ID_TOKEN + "\"}";
    private final List<Map<String, String>> tokenRequests = new ArrayList<>();
    private final List<Map<String, String>> authorizations = new ArrayList<>();

    @BeforeEach
    void startTokenServer() throws IOException {
        tokenServer = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        tokenServer.createContext("/token", exchange -> {
            try (exchange) {
                tokenRequests.add(parse(new String(exchange.getRequestBody().readAllBytes(), StandardCharsets.UTF_8)));
                byte[] body = response.getBytes(StandardCharsets.UTF_8);
                exchange.sendResponseHeaders(status, body.length);
                exchange.getResponseBody().write(body);
            }
        });
        tokenServer.start();
        tokenEndpoint = URI.create("http://127.0.0.1:" + tokenServer.getAddress().getPort() + "/token");
    }

    @AfterEach
    void stopTokenServer() {
        tokenServer.stop(0);
    }

    @Test
    void returnsIdTokenUsingPkce() throws Exception {
        assertEquals(ID_TOKEN, login(approve()).login());

        var authorization = authorizations.getFirst();
        assertEquals("code", authorization.get("response_type"));
        assertEquals("id-de-teste", authorization.get("client_id"));
        assertEquals("openid email profile", authorization.get("scope"));
        assertEquals("S256", authorization.get("code_challenge_method"));
        assertFalse(authorization.containsKey("client_secret"));
        assertFalse(authorization.containsKey("code_verifier"));

        var request = tokenRequests.getFirst();
        assertEquals("authorization_code", request.get("grant_type"));
        assertEquals("codigo+de/teste", request.get("code"));
        assertEquals("segredo-de-teste", request.get("client_secret"));
        assertEquals(authorization.get("redirect_uri"), request.get("redirect_uri"));
        String verifier = request.get("code_verifier");
        assertTrue(verifier.matches("[A-Za-z0-9_-]{43,128}"));
        assertEquals(authorization.get("code_challenge"), Base64.getUrlEncoder().withoutPadding().encodeToString(
                MessageDigest.getInstance("SHA-256").digest(verifier.getBytes(StandardCharsets.US_ASCII))));

        // O callback local deixa de existir ao fim do login.
        assertThrows(UncheckedIOException.class, () -> get(authorization.get("redirect_uri")));
    }

    @Test
    void eachLoginUsesNewStateAndVerifier() throws Exception {
        var login = login(approve());
        login.login();
        login.login();
        assertNotEquals(authorizations.get(0).get("state"), authorizations.get(1).get("state"));
        assertNotEquals(tokenRequests.get(0).get("code_verifier"), tokenRequests.get(1).get("code_verifier"));
    }

    @Test
    void cancellationIsReported() throws Exception {
        assertFails(Reason.CANCELLED, callback(state -> "error=access_denied&state=" + state));
    }

    @Test
    void otherAuthorizationErrorsAreReported() throws Exception {
        assertFails(Reason.AUTHORIZATION, callback(state -> "error=invalid_scope&state=" + state));
    }

    @Test
    void invalidCallbacksNeverReachTokenEndpoint() throws Exception {
        List<java.util.function.UnaryOperator<String>> queries = List.of(
                state -> "code=abc&state=outro",
                state -> "code=abc",
                state -> "error=access_denied&state=outro",
                state -> "state=" + state,
                state -> "code=&state=" + state,
                state -> "code=a&code=b&state=" + state);
        for (var query : queries)
            assertFails(Reason.INVALID_CALLBACK, callback(query));
    }

    @Test
    void unrelatedPathsDoNotEndLogin() throws Exception {
        var token = login(url -> {
            var authorization = parse(url.getRawQuery());
            String redirect = authorization.get("redirect_uri");
            assertEquals(404, get(redirect.replace("/callback", "/favicon.ico")));
            assertEquals(404, get(redirect + "extra?state=outro"));
            approve().accept(url);
        }).login();
        assertEquals(ID_TOKEN, token);
    }

    @Test
    void loginTimesOutWithoutCallback() throws Exception {
        var login = new GoogleLogin("id-de-teste", "segredo-de-teste", AUTHORIZATION, tokenEndpoint,
                url -> {
                }, Duration.ofMillis(200));
        assertEquals(Reason.TIMEOUT, assertThrows(GoogleLoginException.class, login::login).reason());
    }

    @Test
    void refusedCodeExchangeIsReportedWithoutResponseBody() throws Exception {
        status = 400;
        response = "{\"error\":\"invalid_grant\",\"error_description\":\"detalhe sensivel\"}";
        var failure = assertFails(Reason.TOKEN_EXCHANGE, approve());
        assertTrue(failure.getMessage().contains("invalid_grant"));
        assertFalse(failure.getMessage().contains("detalhe sensivel"));
    }

    @Test
    void responsesWithoutUsableIdTokenAreRejected() throws Exception {
        for (String body : List.of("nao e json", "{\"access_token\":\"acesso\"}", "{\"id_token\":123}",
                "{\"id_token\":\"sem-pontos\"}", "{\"id_token\":\"a.b." + "c".repeat(16_384) + "\"}")) {
            response = body;
            assertNull(assertFails(Reason.TOKEN_EXCHANGE, approve()).getCause());
        }
    }

    @Test
    void networkFailureIsReported() throws Exception {
        tokenServer.stop(0);
        assertFails(Reason.NETWORK, approve());
    }

    @Test
    void incompleteOrInsecureConfigurationIsRejected() {
        for (String[] credentials : new String[][] { { null, "s" }, { " ", "s" }, { "id", null }, { "id", "" } })
            assertEquals(Reason.CONFIGURATION, assertThrows(GoogleLoginException.class, () -> new GoogleLogin(
                    credentials[0], credentials[1], AUTHORIZATION, tokenEndpoint, url -> {
                    }, Duration.ofSeconds(1))).reason());
        assertEquals(Reason.CONFIGURATION, assertThrows(GoogleLoginException.class, () -> new GoogleLogin(
                "id", "s", AUTHORIZATION, URI.create("http://tokens.example/token"), url -> {
                }, Duration.ofSeconds(1))).reason());
    }

    private GoogleLogin login(Consumer<URI> browser) throws GoogleLoginException {
        return new GoogleLogin("id-de-teste", "segredo-de-teste", AUTHORIZATION, tokenEndpoint, browser,
                Duration.ofSeconds(10));
    }

    private GoogleLoginException assertFails(Reason reason, Consumer<URI> browser) throws GoogleLoginException {
        var login = login(browser);
        var failure = assertThrows(GoogleLoginException.class, login::login);
        assertEquals(reason, failure.reason());
        if (reason != Reason.TOKEN_EXCHANGE && reason != Reason.NETWORK)
            assertTrue(tokenRequests.isEmpty());
        return failure;
    }

    private Consumer<URI> approve() {
        return callback(state -> "code=codigo%2Bde%2Fteste&state=" + state);
    }

    /** Navegador simulado: devolve ao callback a query montada a partir do state recebido. */
    private Consumer<URI> callback(java.util.function.UnaryOperator<String> query) {
        return url -> {
            var authorization = parse(url.getRawQuery());
            authorizations.add(authorization);
            get(authorization.get("redirect_uri") + "?" + query.apply(authorization.get("state")));
        };
    }

    private static int get(String url) {
        try (var http = HttpClient.newHttpClient()) {
            return http.send(HttpRequest.newBuilder(URI.create(url)).timeout(Duration.ofSeconds(5)).build(),
                    HttpResponse.BodyHandlers.discarding()).statusCode();
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        } catch (InterruptedException e) {
            throw new IllegalStateException(e);
        }
    }

    private static Map<String, String> parse(String query) {
        Map<String, String> values = new HashMap<>();
        for (String pair : query.split("&")) {
            String[] parts = pair.split("=", 2);
            values.put(parts[0], URLDecoder.decode(parts[1], StandardCharsets.UTF_8));
        }
        return values;
    }
}
