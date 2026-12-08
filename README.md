# Mensageria segura — Trabalho Prático 4

Aplicação Java de terminal para mensageria entre múltiplos clientes. O servidor encaminha mensagens cifradas entre participantes; o TP4 acrescenta TLS 1.3 ao transporte e autenticação Google via OAuth 2.0 / OpenID Connect.

## Como funciona

1. O cliente realiza login Google no navegador e recebe um ID Token.
2. Cliente e servidor estabelecem TLS 1.3, com verificação da cadeia de confiança e do hostname.
3. O cliente envia o token pelo canal TLS. O servidor valida assinatura e claims e só permite o registro após autenticação.
4. Os clientes mantêm a mensageria do TP3: X25519, HKDF-SHA256, AES-128-GCM, números de sequência e proteção contra replay.

O servidor atua como relay e não recebe as chaves E2E das conversas. O UUID identifica uma sessão de mensageria; o Client ID OAuth identifica o aplicativo Google. O `sub` retornado após validação identifica o usuário Google.

## Requisitos

- JDK 21 ou superior e Maven; o projeto inclui o auxiliar `scripts/maven.ps1`.
- Internet para dependências, login Google e consulta das chaves públicas Google.
- Para execução real: credenciais OAuth Desktop e certificado TLS válido com cadeia confiável, hostname correspondente e chave RSA compatível com TP3.
- No Windows, use os terminais PowerShell integrados do VS Code. Não é necessário Bash.

## Compilar e testar

No PowerShell, dentro da pasta do projeto:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B test
```

Os testes automatizados usam dados e certificados temporários e não exigem credenciais Google reais. A última execução local teve 39 testes, sem falhas. O roteiro completo, com comandos para servidor e clientes, está em [TP4-TESTES.md](TP4-TESTES.md).

## Documentação

- [Roteiro de testes e demonstração](TP4-TESTES.md): execução, resultados esperados, replay, adulteração, framing e registro sem autenticação.
- [Domínio e certificados](TP4-DOMINIO-E-CERTIFICADOS.md): Duck DNS, Let's Encrypt, win-acme, arquivos PFX/P12, certificado público e `hosts`.
- [Configuração TLS](TP4-TLS.md): requisitos do certificado e execução.
- [Contratos e protocolo](TP4-CONTRATOS.md): formato de autenticação e pontos de integração.
- [Login Google](docs/google-login.md) e [validação do ID Token](docs/google-token-validation.md): configuração OAuth, escopos, erros e testes.

Os caminhos de exemplo no roteiro de testes refletem o computador usado na demonstração e devem ser ajustados em outras máquinas. O arquivo `hosts` também é configuração local e não é distribuído com o projeto.

## Arquivos sensíveis e limites

Não versione certificados com chave privada (`.pfx` ou `.p12`), senhas, client secret, tokens ou credenciais de serviços. As pastas `certs/`, `target/` e ferramentas locais estão ignoradas pelo Git. O certificado público do servidor deve ser entregue aos clientes por canal confiável para a conferência adicional do handshake TP3.

A demonstração real usou dois clientes na mesma máquina e a mesma conta Google; acesso entre máquinas diferentes ainda não foi verificado. O fluxo OIDC não usa nonce, de modo que um token capturado poderia ser reapresentado durante sua janela de aceitação. O certificado usado na demonstração vence em 7 de março de 2027 e sua renovação exige atenção manual.
