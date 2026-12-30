# TP4 — domínio, TLS e certificados

## Por que fizemos essa preparação

O domínio `mensageria-tp4.duckdns.org` é o nome usado pelo cliente para encontrar
o servidor e conferir se o certificado pertence a esse nome. Duck DNS fornece
o registro DNS; não é o servidor da mensageria. O servidor é a aplicação Java
que, nesta demonstração, rodou no próprio computador Windows.

O Let's Encrypt é a autoridade certificadora. Ela emitiu um certificado para
o domínio depois de verificar seu controle. O certificado público informa o
nome e a chave pública do servidor e possui uma cadeia de assinaturas; a chave
privada correspondente permanece no servidor. A JVM verifica a cadeia de
confiança e o nome durante o TLS. A implementação também mantém a conferência
do certificado público e a assinatura RSA do handshake do TP3.

## A ordem da emissão que usamos

1. Criamos o subdomínio no Duck DNS e usamos o win-acme no Windows para solicitar
   um certificado Let's Encrypt com chave RSA.
2. Escolhemos validação `dns-01` manual. O win-acme mostrou um valor temporário
   para `_acme-challenge.mensageria-tp4.duckdns.org`; publicamos o valor TXT na
   API do Duck DNS usando o token privado da conta e confirmamos a consulta DNS.
3. O Let's Encrypt confirmou o TXT e emitiu o certificado. O PFX foi salvo em
   `Downloads/mensageria-tp4.duckdns.org.pfx`, protegido por senha.
4. Com `keytool`, importamos a chave e a cadeia para
   `certs/server-letsencrypt.p12`, com alias `server`, e exportamos somente o
   certificado público para `certs/server-letsencrypt.crt`.
5. O certificado inspecionado tinha RSA de 3072 bits, cadeia de três certificados
   e validade até **7 de março de 2027**. A emissão foi real; a conexão foi
   testada apenas localmente neste computador.

O token do Duck DNS permite alterar registros da conta: não o coloque em
comandos compartilhados, capturas, arquivos do repositório ou mensagens. O TXT
é um desafio temporário e diferente do token de acesso. O win-acme mostrou que
o TXT foi removido, mas no modo manual essa mensagem não confirma remoção na
API; o registro pode ser limpo manualmente com cuidado depois da emissão.

## O arquivo aberto no Bloco de Notas: `hosts`

O Bloco de Notas foi apenas o editor usado para alterar
`C:\Windows\System32\drivers\etc\hosts`. Acrescentamos uma linha própria:

```text
127.0.0.1 mensageria-tp4.duckdns.org
```

Ela faz **este Windows** resolver o domínio para ele mesmo, permitindo testar o
nome correto do certificado sem depender de acesso ao IP público pelo roteador.
O arquivo não é do projeto, não deve ser versionado e não é distribuído. Para
desfazer após os testes, abra-o como administrador e remova **apenas essa linha**;
salve sem alterar as demais. Assim o nome volta a seguir a resolução DNS normal.
Se necessário, execute `ipconfig /flushdns` depois. Ao removê-la, os comandos
locais deste roteiro deixam de funcionar até haver outra resolução adequada.

## Arquivos e confidencialidade

| Item | Função | Tratamento |
| --- | --- | --- |
| PFX em Downloads | Original emitido, com chave privada e cadeia | Manter privado; não versionar |
| `certs/server-letsencrypt.p12` | Chave privada e cadeia para servidor Java | Manter privado e protegido; ignorado pelo Git |
| `certs/server-letsencrypt.crt` | Certificado público conferido pelo cliente TP3 | Pode ser distribuído por canal confiável; pasta `certs` é ignorada |
| `certs/server.p12` / `server.crt` | Arquivos anteriores de teste TP3 | Não confundir com o certificado Let's Encrypt |
| PDF de termos do Let's Encrypt | Documento de termos aberto pelo win-acme | Não é certificado nem arquivo necessário ao programa |
| `target/` e `.tools/` | Compilação e ferramentas/dependências locais | Não versionar; estão ignorados |

Não apagar ou sobrescrever arquivos existentes sem conferir sua função. Não
publicar senhas, chave privada, PFX/P12, client secret, tokens ou códigos OAuth.
O Client ID OAuth é público. Se uma credencial foi exposta, providenciar sua
rotação pelo responsável pela conta quando houver acesso.

## Renovação e acesso externo

O win-acme apontou renovação a partir de 1º/02/2027 e o certificado vence em
7/03/2027. A tarefa agendada não foi registrada por falta de privilégios e o
DNS manual não renova sozinho. Será necessário emitir/renovar, atualizar o P12
com alias `server`, distribuir o novo certificado público e testar novamente;
o cliente compara o certificado TP3 integralmente, por isso a renovação exige
atualizar o `.crt` do cliente.

Outro computador não usa automaticamente o `hosts` desta máquina. Para acesso
externo são necessários DNS apontando ao endereço certo, rede acessível e
configuração adequada de roteador/firewall; isso ainda não foi testado. TLS
protege o transporte, mas não elimina todos os metadados de rede.
