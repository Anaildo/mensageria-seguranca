package server;

/** ID Token recusado. As mensagens nunca incluem o token nem o conteudo dos claims. */
public final class TokenValidationException extends Exception {
    private static final long serialVersionUID = 1L;

    public enum Reason {
        /** Ausente, grande demais ou que nao e um JWT assinado. */
        MALFORMED,
        /** Algoritmo nao aceito, chave desconhecida ou assinatura incorreta. */
        SIGNATURE,
        /** Emissor diferente do Google. */
        ISSUER,
        /** Token emitido para outra aplicacao. */
        AUDIENCE,
        /** Prazo de validade encerrado. */
        EXPIRED,
        /** Emitido no futuro, antigo demais ou ainda nao valido. */
        ISSUED_AT,
        /** Claim obrigatorio ausente ou com tipo incorreto. */
        CLAIMS,
        /** Nao foi possivel obter as chaves do Google; o token e recusado. */
        KEYS_UNAVAILABLE
    }

    private final Reason reason;

    TokenValidationException(Reason reason, String message) {
        super(message);
        this.reason = reason;
    }

    TokenValidationException(Reason reason, String message, Throwable cause) {
        super(message, cause);
        this.reason = reason;
    }

    public Reason reason() {
        return reason;
    }
}
