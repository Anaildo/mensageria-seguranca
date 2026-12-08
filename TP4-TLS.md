# TLS no Trabalho Prático 4

O cliente e o servidor exigem TLS 1.3 antes do protocolo TP3. O cliente verifica
a cadeia de certificados com os certificados confiáveis padrão da JVM e verifica
o hostname informado na conexão. A assinatura RSA-PSS e o certificado confiado
explicitamente pelo cliente continuam no handshake TP3.

O protocolo exige autenticação Google depois do TLS e antes de registrar a
sessão. Em 7/12/2026, a integração foi verificada manualmente com login real e
certificado Let's Encrypt em dois clientes na mesma máquina. Os testes
automatizados usam dados e certificados de teste; acesso externo ainda não foi
verificado. Veja `TP4-TESTES.md` para o roteiro completo.

## Certificado para a entrega

Será necessário um domínio acessível e um certificado válido do Let's Encrypt
para esse hostname, com chave **RSA de pelo menos 2048 bits** (a assinatura do
TP3 ainda usa RSA). Obtenha e renove o certificado de acordo com o procedimento
da autoridade certificadora e mantenha a chave privada apenas no servidor.

O servidor espera um PKCS12 com a chave privada e a cadeia completa, sob o
alias `server`. Por exemplo, com OpenSSL instalado, após obter os arquivos:

```powershell
# Configure MENSAGERIA_STORE_PASSWORD de forma segura antes de executar.
openssl pkcs12 -export -name server -inkey privkey.pem -in fullchain.pem -out certs/server.p12 -passout env:MENSAGERIA_STORE_PASSWORD
```

Confira o resultado com `keytool -list -v -keystore certs/server.p12` e
verifique alias, chave RSA, validade e cadeia. O arquivo PKCS12 não deve ser
compartilhado. O cliente também precisa do certificado público **do servidor**
em PEM ou DER para a verificação adicional da assinatura TP3; por exemplo, o
`cert.pem` da emissão pode ser distribuído por canal confiável como
`certs/server.crt`. Na renovação, atualize o PKCS12 e distribua o novo
certificado público: a verificação TP3 compara o certificado integralmente.

O script antigo `scripts/certificado.ps1` gera certificado autoassinado do TP3:
ele não fornece um certificado Let's Encrypt e não deve ser usado para a entrega.

## Execução com certificado válido

Compile e teste:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -B test
```

Gere o classpath das dependências no Windows:

```powershell
powershell -NoProfile -ExecutionPolicy Bypass -File scripts/maven.ps1 -q compile dependency:build-classpath "-Dmdep.outputFile=target/classpath.txt"
$classpath = "target/classes;$((Get-Content -Raw -Encoding UTF8 target/classpath.txt).Trim())"
```

No servidor, configure `GOOGLE_CLIENT_ID` e a senha do PKCS12 na variável
`MENSAGERIA_STORE_PASSWORD` e execute:

```powershell
java -cp $classpath server.ServerMain 5050 certs/server.p12
```

No cliente, configure `GOOGLE_CLIENT_ID` e `GOOGLE_CLIENT_SECRET` conforme
`docs/google-login.md`, use o hostname presente no certificado e o certificado
público conferido para o handshake TP3:

```powershell
java -cp $classpath client.ClientMain seu-dominio.example 5050 certs/server.crt
```

Substitua o exemplo pelo hostname real. Conectar pelo IP, por `localhost` ou
por outro nome não listado no certificado deve falhar. Não desative a validação
TLS nem altere o truststore padrão para a demonstração exigida.

## Testes locais

Os testes geram um certificado temporário para `localhost` e configuram confiança
isolada nos processos de teste. Eles verificam TLS 1.3, rejeição de TLS 1.2,
hostname incorreto e certificado não confiável, além da regressão do TP3. O
certificado temporário não comprova a emissão ou instalação de Let's Encrypt;
essa instalação foi verificada separadamente no teste manual local.
