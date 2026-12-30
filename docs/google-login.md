# Login Google (OAuth 2.0 / OpenID Connect)

O cliente obtém um ID Token do Google pelo fluxo **Authorization Code + PKCE**,
com callback local em `127.0.0.1`. Este módulo é independente do servidor de
mensageria; a integração com `ClientMain` será feita em outra etapa.

## Configuração no Google Cloud

1. Acesse <https://console.cloud.google.com/> e crie (ou escolha) um projeto.
2. Abra **Google Auth Platform** e preencha a tela de consentimento (nome do
   app e e-mail de suporte), com público **Externo**.
3. Enquanto o app estiver em modo de teste, adicione em **Público-alvo >
   Usuários de teste** todas as contas que vão fazer login, inclusive as duas da
   demonstração.
4. Em **Clientes > Criar cliente**, escolha o tipo **App para computador**
   (Desktop).
5. Copie o **Client ID** e o **Client secret** no momento da criação.

Não é preciso cadastrar URI de redirecionamento: clientes Desktop aceitam
`http://127.0.0.1:<porta>` com qualquer porta.

## Credenciais

| Variável | Conteúdo | Sigilo |
| --- | --- | --- |
| `GOOGLE_CLIENT_ID` | Identificador da aplicação | Não é segredo; o servidor o usará como `aud` esperado |
| `GOOGLE_CLIENT_SECRET` | Segredo do cliente Desktop | Não vai para o Git |

O Google exige o `client_secret` na troca do código mesmo em apps Desktop com
PKCE. Como ele precisa estar em cada máquina que executa o cliente, o Google não
o trata como confidencial nesse tipo de app, e a proteção do fluxo vem do PKCE.
Ainda assim, envie-o à outra pessoa da dupla por canal privado e não o coloque
no repositório. O servidor não precisa dele.

O Client ID do Google não tem relação com o UUID de sessão do TP3.

## Testar o login real

Linux/macOS:

```sh
export GOOGLE_CLIENT_ID='...apps.googleusercontent.com'
export GOOGLE_CLIENT_SECRET='...'
mvn -q compile dependency:build-classpath -Dmdep.outputFile=target/classpath.txt
java -cp "target/classes:$(cat target/classpath.txt)" client.GoogleLogin
```

Windows (PowerShell):

```powershell
$env:GOOGLE_CLIENT_ID = '...apps.googleusercontent.com'
$env:GOOGLE_CLIENT_SECRET = '...'
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -q compile dependency:build-classpath "-Dmdep.outputFile=target/classpath.txt"
java -cp "target/classes;$((Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim())" client.GoogleLogin
```

O navegador abre na escolha de conta. Se não abrir, copie o endereço exibido no
terminal e acesse-o **na mesma máquina**. Ao final, o terminal informa apenas o
tamanho do ID Token; o token não é exibido nem gravado.

## Uso pela aplicação

```java
try {
    String idToken = GoogleLogin.fromEnvironment(System.out::println).login();
    // enviar em AUTH, dentro do túnel TLS
} catch (GoogleLoginException e) {
    System.out.println(e.reason() + ": " + e.getMessage());
}
```

`login()` bloqueia por até 3 minutos. Faça o login **antes** de conectar ao
servidor, porque a conexão tem prazo de 15 segundos.

| `reason()` | Situação |
| --- | --- |
| `CONFIGURATION` | Variáveis de ambiente ausentes |
| `CANCELLED` | Usuário recusou o acesso |
| `TIMEOUT` | Login não concluído no prazo (inclui fechar o navegador) |
| `INVALID_CALLBACK` | `state` ausente ou divergente, ou retorno sem código |
| `AUTHORIZATION` | Outro erro devolvido pelo Google |
| `TOKEN_EXCHANGE` | Troca recusada ou resposta sem ID Token |
| `NETWORK` | Falha de rede ou ao abrir o callback local |
| `INTERRUPTED` | Thread interrompida durante a espera |

## Decisões de segurança

- Escopos: `openid email profile`.
- `state` e `code_verifier` são aleatórios (32 bytes) e novos a cada tentativa;
  o desafio usa `S256`.
- O callback escuta somente em `127.0.0.1`, aceita um único retorno e é fechado
  ao fim do login.
- Apenas o ID Token é devolvido. Access token e refresh token são descartados.
- Código, tokens e segredo não aparecem em logs nem em mensagens de erro.
- O cliente **não valida** o ID Token. A validação de assinatura e claims é do
  servidor.
- **`nonce` não é usado.** Assim o contrato `login()` / `validate(idToken)` de
  `TP4-CONTRATOS.md` permanece válido. O validador do servidor não deve exigir
  o claim.

## Testes automatizados

`src/testes/GoogleLoginTest.java` simula o Google e o navegador em loopback, sem
rede externa nem credenciais reais.

```sh
mvn -B test
```

Os testes não substituem um login real com o Client ID configurado.

## Dependência adicionada

`com.nimbusds:nimbus-jose-jwt:10.11`, usada aqui para ler a resposta de tokens e,
na próxima etapa, para validar o ID Token. Com ela, a execução precisa incluir a
biblioteca no classpath, como nos comandos acima; `java -cp target/classes`
deixará de bastar quando o login for integrado ao cliente.
