package client;

/** Falha controlada do login Google. As mensagens nunca incluem codigo, tokens ou segredos. */
public final class GoogleLoginException extends Exception {
    private static final long serialVersionUID = 1L;

    public enum Reason {
        /** Client ID ou client secret ausentes. */
        CONFIGURATION,
        /** O usuario recusou o acesso na tela do Google. */
        CANCELLED,
        /** Ninguem concluiu o login dentro do prazo. */
        TIMEOUT,
        /** Retorno sem state, com state divergente ou sem codigo. */
        INVALID_CALLBACK,
        /** O Google devolveu um erro diferente de cancelamento. */
        AUTHORIZATION,
        /** A troca do codigo foi recusada ou nao trouxe um ID Token. */
        TOKEN_EXCHANGE,
        /** Falha de rede ou de abertura do callback local. */
        NETWORK,
        /** A espera foi interrompida. */
        INTERRUPTED
    }

    private final Reason reason;

    GoogleLoginException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    GoogleLoginException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
