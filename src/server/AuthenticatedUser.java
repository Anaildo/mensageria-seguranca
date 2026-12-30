package server;

/**
 * Identidade extraida de um ID Token ja validado.
 *
 * @param googleSub identificador estavel do usuario no Google (claim sub); use-o como chave
 * @param email     endereco verificado pelo Google, ou null se ausente ou nao verificado
 */
public record AuthenticatedUser(String googleSub, String email) {
}
