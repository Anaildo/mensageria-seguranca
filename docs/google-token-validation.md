# Validação do ID Token do Google (servidor)

O servidor só pode confiar na identidade devolvida por `GoogleTokenValidator`,
nunca em `sub` ou e-mail enviados pelo cliente. Este módulo é independente de
`ServerMain`; a integração será feita em outra etapa.

## Uso pela aplicação

Crie **uma instância** na inicialização do servidor e reutilize-a em todas as
conexões, para aproveitar o cache das chaves.

```java
var validator = new GoogleTokenValidator(System.getenv("GOOGLE_CLIENT_ID"));

try {
    AuthenticatedUser user = validator.validate(idToken);
    // AUTH_OK; associar user.googleSub() e user.email() à sessão
} catch (TokenValidationException e) {
    // AUTH_ERROR genérico e fechar a conexão; registrar somente e.reason()
}
```

O servidor precisa apenas do `GOOGLE_CLIENT_ID`, o **mesmo** usado pelo cliente.
O client secret não é usado aqui. Sem o Client ID, o construtor lança
`IllegalArgumentException`.

`AuthenticatedUser.email()` é `null` quando o e-mail não existe ou
`email_verified` não é verdadeiro. Use `googleSub()` como identificador do
usuário, porque o e-mail pode mudar.

O servidor precisa de acesso HTTPS a `www.googleapis.com`. Não registre o ID
Token em logs.

## O que é verificado

| Item | Regra |
| --- | --- |
| Tamanho e formato | JWT assinado, com no máximo 16.384 caracteres |
| Assinatura | Somente `RS256`, com as chaves de `https://www.googleapis.com/oauth2/v3/certs` |
| `iss` | `accounts.google.com` ou `https://accounts.google.com` |
| `aud` | Exatamente o Client ID da aplicação |
| `azp` | Se presente, igual ao Client ID |
| `exp` | Obrigatório e não expirado |
| `iat` | Obrigatório, não futuro e emitido há no máximo 10 minutos |
| `nbf` | Se presente, não futuro |
| `sub` | Obrigatório, com até 255 caracteres |
| `email_verified` | Precisa ser `true` para o e-mail ser repassado |
| `nonce` | Não é usado pelo login e não é exigido |

Datas têm tolerância de 60 segundos para diferença de relógio. Mantenha o
relógio do servidor sincronizado.

## Motivos de recusa

| `reason()` | Situação |
| --- | --- |
| `MALFORMED` | Ausente, grande demais ou que não é um JWT assinado |
| `SIGNATURE` | Algoritmo não aceito, chave desconhecida ou assinatura incorreta |
| `ISSUER` | Emissor diferente do Google |
| `AUDIENCE` | Token de outra aplicação |
| `EXPIRED` | Validade encerrada |
| `ISSUED_AT` | Emitido no futuro, antigo demais ou ainda não válido |
| `CLAIMS` | Claim obrigatório ausente |
| `KEYS_UNAVAILABLE` | Chaves do Google não obtidas; o token é recusado |

## Limitação

Sem `nonce`, um ID Token capturado poderia ser reapresentado ao servidor durante
sua janela de aceitação (até cerca de 11 minutos). O token trafega somente dentro
do túnel TLS e não é gravado, o que reduz esse risco, mas não o elimina.

## Testes automatizados

`src/testes/GoogleTokenValidatorTest.java` gera as próprias chaves RSA e usa um
relógio fixo, sem token real nem acesso ao Google.

```sh
mvn -B test
```

## Conferir com um login real

Com `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` definidos (ver
[google-login.md](google-login.md)), compile e abra o `jshell`:

```sh
mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
jshell --class-path "target/classes:$(cat target/classpath.txt)"
```

No Windows (PowerShell):

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -q compile dependency:build-classpath "-Dmdep.outputFile=target/classpath.txt"
jshell --class-path "target/classes;$((Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim())"
```

Cole a linha abaixo. Ela faz o login e imprime apenas a identidade validada, sem
exibir o token:

```java
System.out.println(new server.GoogleTokenValidator(System.getenv("GOOGLE_CLIENT_ID")).validate(client.GoogleLogin.fromEnvironment(System.out::println).login()));
```

Saia com `/exit`.
