# TP4 — roteiro de testes no Windows

Este roteiro usa **terminais PowerShell**, inclusive os terminais integrados do
VS Code (Terminal → Novo Terminal). Não é necessário Bash. Nos exemplos abaixo,
cada bloco deve ser executado no terminal indicado. Os comandos `listar`, `enviar`
e `demo-*` são digitados dentro do aplicativo, não no prompt `PS`.

## O que já foi verificado

Em 7/12/2026, nesta máquina: login Google real, conexão local por TLS com o
certificado Let's Encrypt, dois clientes com a mesma conta, troca de mensagens
nos dois sentidos, rejeição de replay e adulteração e fechamento de um registro
sem autenticação. Não foi comprovado acesso de outra máquina ou rede, nem uma
apresentação com duas contas Google diferentes. Os testes automatizados usam
servidores locais, certificados temporários e, quando indicado, verificador de
token simulado; eles não substituem o teste real.

## Preparação — terminal de compilação

Requer JDK 21 ou superior, Maven acessível pelo `scripts/maven.ps1`, internet
para baixar dependências quando ausentes e, para login real, navegador e acesso
Google. O servidor precisa de HTTPS para as chaves públicas Google. O exemplo
assume o mesmo computador Windows e que o arquivo `hosts` já aponta
`mensageria-tp4.duckdns.org` para `127.0.0.1`. Veja `TP4-DOMINIO-E-CERTIFICADOS.md`.

```powershell
Set-Location 'C:\Users\anail\tab_segurança\mensageria-seguranca'
java -version
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -q compile dependency:build-classpath "-Dmdep.outputFile=target/classpath.txt"
```

Esperado na suíte: `BUILD SUCCESS`, nenhuma falha ou erro. Na última execução:
39 testes. A suíte cobre login simulado, validação de JWT, framing, E2E, TLS e
ordem da autenticação. Não exige conta Google real nem o certificado de entrega.
O classpath é lido como UTF-8 porque o caminho do projeto contém acento.

## Terminal 1 — servidor

O arquivo `certs/server-letsencrypt.p12` deve existir, conter a cadeia e a chave
RSA sob o alias `server`, e estar protegido pela senha escolhida na importação.
Cada terminal novo tem suas próprias variáveis de ambiente.

```powershell
Set-Location 'C:\Users\anail\tab_segurança\mensageria-seguranca'
$env:GOOGLE_CLIENT_ID = '613583954056-a71uebege2rp708nb31no9c4rrurahqe.apps.googleusercontent.com'
$senhaServidor = Read-Host 'Senha do server-letsencrypt.p12' -AsSecureString
$credencialServidor = [System.Management.Automation.PSCredential]::new('server', $senhaServidor)
$env:MENSAGERIA_STORE_PASSWORD = $credencialServidor.GetNetworkCredential().Password
$classpath = (Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim()
java -cp "target/classes;$classpath" server.ServerMain 5050 certs/server-letsencrypt.p12
```

Esperado: `[servidor] TCP ouvindo na porta 5050`. Deixe aberto para os testes.
Uma mensagem de falha pede verificar Client ID, senha, caminho e porta disponível.

## Terminais 2 e 3 — clientes A e B

Abra dois terminais PowerShell separados no VS Code. Execute o bloco abaixo em
**cada um**. Ao solicitar o secret, cole-o sem enviá-lo no chat; ele não aparece
na digitação. A senha é o `GOOGLE_CLIENT_SECRET`, não a senha do PFX.

```powershell
Set-Location 'C:\Users\anail\tab_segurança\mensageria-seguranca'
$env:GOOGLE_CLIENT_ID = '613583954056-a71uebege2rp708nb31no9c4rrurahqe.apps.googleusercontent.com'
$segredoGoogle = Read-Host 'Client secret Google' -AsSecureString
$credencialGoogle = [System.Management.Automation.PSCredential]::new('oauth', $segredoGoogle)
$env:GOOGLE_CLIENT_SECRET = $credencialGoogle.GetNetworkCredential().Password
$classpath = (Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim()
java -cp "target/classes;$classpath" client.ClientMain mensageria-tp4.duckdns.org 5050 certs/server-letsencrypt.crt
```

No navegador, selecione a conta Google e conclua a autorização. O login ocorre
antes de conectar, pois pode demorar mais que o timeout do servidor. Esperado:
`Servidor autenticado. Seu UUID: ...` e, após ambos entrarem, `Participante
disponivel`. É possível usar a mesma conta em duas sessões; para demonstrar duas
pessoas, testar também duas contas distintas. Não compartilhe a URL completa de
autorização, código de callback, tokens ou secret.

## Mensagens nos dois sentidos

Em A, digite `listar`; copie o UUID de B e execute no próprio cliente A:

```text
enviar UUID-DE-B Ola B, teste do cliente A
```

Em B, confirme a mensagem, digite `listar` e envie para o UUID de A:

```text
enviar UUID-DE-A Ola A, mensagem recebida
```

Substitua os marcadores pelos UUIDs reais, sem `< >`. Cada destinatário deve
mostrar o texto do outro; o servidor registra eventos e tamanhos, não o texto.
O teste demonstra o fluxo de mensageria, mas o log sozinho não prova segurança
contra servidor malicioso. O aviso de envio não é confirmação de entrega.

## Replay

Após uma mensagem normal de A para B, execute em A:

```text
demo-replay
```

Esperado em B: `Rejeitada: replay`, sem entregar novamente o texto. Isso testa
o controle de sequência no destinatário. A repetição pode aparecer como relay no
servidor, que não decifra a mensagem.

## Adulteração

Em A, com o UUID real de B:

```text
demo-adulterar UUID-DE-B texto que nao deve ser entregue
```

Esperado em B: `Rejeitada: autenticacao GCM falhou (adulteracao)` e ausência do
texto. Uma mensagem normal seguinte deve continuar funcionando. O teste mostra
que alterar o frame invalida a autenticação AES-GCM no destinatário.

## Framing inválido

Em A:

```text
demo-framing
```

O servidor deve encerrar A; B mostra `Participante saiu`. B deve permanecer
conectado. Se A continuar aguardando entrada, pressione Enter. Reabra A seguindo
o bloco de cliente; ele recebe novo UUID. Esse teste verifica o isolamento de
uma conexão que envia um comprimento inválido.

## Registro sem autenticação

Com o servidor aberto, abra um quarto PowerShell e execute somente estas linhas:

```powershell
Set-Location 'C:\Users\anail\tab_segurança\mensageria-seguranca'
$classpath = (Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim()
jshell --class-path "target/classes;$classpath"
```

**Espere aparecer `jshell>`**. Só então cole nele estas linhas Java:

```java
var socket = (javax.net.ssl.SSLSocket) javax.net.ssl.SSLSocketFactory.getDefault().createSocket("mensageria-tp4.duckdns.org", 5050);
socket.setSoTimeout(5000);
var chave = crypto.Crypto.ephemeral();
var registro = comum.Wire.typed(comum.Wire.REGISTER, comum.Wire.pack(out -> { comum.Wire.uuid(out, java.util.UUID.randomUUID()); out.write(crypto.Crypto.raw(chave.getPublic())); }));
comum.Wire.write(socket.getOutputStream(), registro);
socket.getInputStream().read();
```

Esperado: resultado `-1`, indicando fechamento pelo servidor. Isso demonstra
rejeição de `REGISTER` antes de `AUTH`; não é teste de token vencido. Digite
`/exit` no jshell. Não cole o código Java no prompt `PS`.

## Testes automatizados individuais

No terminal de compilação, na raiz do projeto:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B '-Dtest=GoogleLoginTest' test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B '-Dtest=GoogleTokenValidatorTest' test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B '-Dtest=SecurityTest' test
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B '-Dtest=TcpSecurityTest' test
```

Respectivamente: fluxo de login simulado, validação de assinatura e claims com
chaves de teste, criptografia/framing, e integração TLS/protocolo/relay. O teste
de rede injeta uma identidade simulada para o fluxo válido; também testa rejeição
de token malformado com o validador Google real, sem login real. O antigo teste
de três processos ainda precisa ser adaptado ao login integrado.

## Encerrar e preparar outra máquina

Digite `sair` em cada cliente e pressione `Ctrl+C` no servidor. As variáveis de
ambiente desaparecem ao fechar seus terminais. Em outra máquina, ajuste o caminho
do projeto, obtenha as dependências e o certificado público por canal confiável.
O `hosts` local mostrado aqui não configura acesso remoto; rede, DNS e firewall
precisam ser planejados separadamente. Nunca copie a chave privada para clientes.
