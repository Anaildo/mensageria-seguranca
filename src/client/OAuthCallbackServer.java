package client;

import client.GoogleLoginException.Reason;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
import java.io.IOException;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.net.URI;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Duration;
import java.util.HashMap;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.ExecutionException;
import java.util.concurrent.TimeUnit;
import java.util.concurrent.TimeoutException;

/** Servidor HTTP temporario, restrito ao loopback, que recebe o retorno do Google. */
final class OAuthCallbackServer implements AutoCloseable {
    private static final String PATH = "/callback";

    private final HttpServer server;
    private final byte[] expectedState;
    private final CompletableFuture<String> code = new CompletableFuture<>();
    private boolean answered;

    OAuthCallbackServer(String state) throws IOException {
        expectedState = state.getBytes(StandardCharsets.UTF_8);
        // Porta 0: o sistema escolhe uma porta livre, aceita pelo Google em apps Desktop.
        server = HttpServer.create(new InetSocketAddress(InetAddress.getByName("127.0.0.1"), 0), 0);
        server.createContext("/", this::handle);
        server.start();
    }

    URI redirectUri() {
        return URI.create("http://127.0.0.1:" + server.getAddress().getPort() + PATH);
    }

    /** Aguarda o primeiro retorno em /callback e devolve o codigo de autorizacao. */
    String await(Duration timeout) throws GoogleLoginException {
        try {
            return code.get(timeout.toMillis(), TimeUnit.MILLISECONDS);
        } catch (TimeoutException e) {
            throw new GoogleLoginException(Reason.TIMEOUT, "Tempo esgotado aguardando o login no navegador");
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new GoogleLoginException(Reason.INTERRUPTED, "Login interrompido", e);
        } catch (ExecutionException e) {
            throw (GoogleLoginException) e.getCause();
        }
    }

    private void handle(HttpExchange exchange) throws IOException {
        try (exchange) {
            // Outros caminhos (ex.: /favicon.ico) nao encerram o login.
            if (answered || !PATH.equals(exchange.getRequestURI().getPath())
                    || !"GET".equals(exchange.getRequestMethod())) {
                exchange.sendResponseHeaders(404, -1);
                return;
            }
            answered = true;
            String received = null;
            GoogleLoginException failure = null;
            try {
                received = authorizationCode(exchange.getRequestURI().getRawQuery());
            } catch (GoogleLoginException e) {
                failure = e;
            }
            try {
                respond(exchange, failure == null);
            } finally {
                // Completa depois de responder, para o navegador receber a pagina antes do close().
                if (failure == null)
                    code.complete(received);
                else
                    code.completeExceptionally(failure);
            }
        }
    }

    private String authorizationCode(String query) throws GoogleLoginException {
        Map<String, String> parameters = parse(query);
        String state = parameters.get("state");
        // O state e conferido antes de qualquer outro campo, inclusive "error".
        if (state == null || !MessageDigest.isEqual(expectedState, state.getBytes(StandardCharsets.UTF_8)))
            throw invalid("Retorno rejeitado: state ausente ou divergente");
        String error = parameters.get("error");
        if ("access_denied".equals(error))
            throw new GoogleLoginException(Reason.CANCELLED, "Login cancelado pelo usuario");
        if (error != null)
            throw new GoogleLoginException(Reason.AUTHORIZATION, "O Google recusou a autorizacao");
        String received = parameters.get("code");
        if (received == null || received.isEmpty())
            throw invalid("Retorno sem codigo de autorizacao");
        return received;
    }

    private static Map<String, String> parse(String query) throws GoogleLoginException {
        Map<String, String> parameters = new HashMap<>();
        if (query == null)
            return parameters;
        for (String pair : query.split("&")) {
            int separator = pair.indexOf('=');
            String name = separator < 0 ? pair : pair.substring(0, separator);
            String value = separator < 0 ? "" : pair.substring(separator + 1);
            try {
                if (parameters.put(URLDecoder.decode(name, StandardCharsets.UTF_8),
                        URLDecoder.decode(value, StandardCharsets.UTF_8)) != null)
                    throw invalid("Retorno com parametro repetido");
            } catch (IllegalArgumentException e) {
                throw invalid("Retorno mal formado");
            }
        }
        return parameters;
    }

    private static GoogleLoginException invalid(String message) {
        return new GoogleLoginException(Reason.INVALID_CALLBACK, message);
    }

    private static void respond(HttpExchange exchange, boolean success) throws IOException {
        byte[] page = ("<!DOCTYPE html><meta charset=\"utf-8\"><title>Mensageria</title><p>"
                + (success ? "Autorização recebida." : "Não foi possível concluir o login.")
                + " Volte ao terminal.</p>").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "text/html; charset=utf-8");
        exchange.getResponseHeaders().set("Cache-Control", "no-store");
        exchange.getResponseHeaders().set("Connection", "close");
        exchange.sendResponseHeaders(success ? 200 : 400, page.length);
        exchange.getResponseBody().write(page);
    }

    @Override
    public void close() {
        server.stop(0);
    }
}
