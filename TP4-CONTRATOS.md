# TP4 — contratos propostos para trabalho paralelo

Estado: AUTH implementado e ligado às classes Google. Foi realizado teste real
local com uma conta em duas sessões e certificado Let's Encrypt. Teste em duas
máquinas e com contas diferentes ainda não foi realizado.

## Responsabilidades

Nara entrega os módulos independentes de login Google e validação do ID Token,
seus testes, documentação e dependências. A integração com `ClientMain`,
`ServerMain` e `Wire`, assim como TLS e o protocolo de rede, fica com a outra
integrante. Nenhum módulo deve registrar tokens ou segredos em logs.

## Chamadas Java propostas

```java
// Pacote client. Configuração e construção ainda serão acordadas.
String idToken = googleLogin.login();

// Pacote server. Configuração e construção ainda serão acordadas.
AuthenticatedUser user = googleTokenValidator.validate(idToken);

// Tipo de dados proposto: identidade obtida somente do token validado.
record AuthenticatedUser(String googleSub, String email) {}
```

`login()` retorna o ID Token, não o access token, ou sinaliza erro/cancelamento
de forma controlada. `validate()` só retorna após validar assinatura e claims;
rejeita qualquer token inválido ou cuja validação não possa ser concluída.
`googleSub` é obrigatório; `email` pode ser `null` e só deve ser fornecido como
confiável quando `email_verified` for verdadeiro. Acordar tipos de exceção,
construtores, configurações, biblioteca e dependências antes da integração.

O identificador OAuth da aplicação Google é configuração compartilhada pelo
login e pelo validador, que o usa como audiência esperada. O UUID v4 do TP3 é
outro identificador: representa a sessão de mensageria, gerado pelo cliente.

**Nonce OIDC:** se o login utilizar nonce, a assinatura acima é insuficiente.
É necessário combinar previamente um fluxo que disponibilize ao servidor um
valor esperado e confiável, vinculado à tentativa de login, para comparar com o
claim validado. Apenas enviar ao servidor um nonce escolhido pelo cliente junto
com o token não estabelece essa vinculação. A eventual alteração da ordem das
mensagens e da assinatura do validador deve ser acordada antes de implementar.
O `state` e o PKCE continuam sendo responsabilidades do fluxo de login.

## Protocolo de rede proposto

Os módulos da Nara não precisam codificar frames nem abrir a conexão de
mensageria. A aplicação chamará os módulos e cuidará do transporte.

1. O cliente obtém o ID Token pelo login Google.
2. Cliente e servidor estabelecem TLS 1.3; o cliente valida cadeia e hostname.
3. Cliente envia `AUTH` com o ID Token dentro do túnel TLS.
4. O servidor valida o token; envia `AUTH_OK` ou `AUTH_ERROR`.
5. Somente após `AUTH_OK`, o cliente envia `REGISTER` e o TP3 segue com
   `WELCOME`, `PEERS` e mensagens E2E.

A ordem acima pressupõe que não seja necessário um desafio de nonce do servidor;
se houver, a dupla deve ajustar o fluxo antes de considerá-lo definitivo.

Cada frame mantém o padrão existente de `Wire`: inteiro de 4 bytes em ordem de
rede com o tamanho do conteúdo, seguido por um byte de tipo e o corpo. Tipos
implementados:

| Tipo | Valor | Corpo |
| --- | --- | --- |
| `AUTH` | 6 | comprimento de 4 bytes seguido de 1 a 16.384 bytes UTF-8 do ID Token |
| `AUTH_OK` | 7 | vazio |
| `AUTH_ERROR` | 8 | vazio |

O limite geral do frame permanece 65.536 bytes. Comprimentos inválidos,
codificação UTF-8 inválida, campos extras e mensagens fora de ordem são
rejeitados. Falha de autenticação resulta em erro genérico quando possível e
fechamento da conexão. `REGISTER` antecipado não cria sessão nem disponibiliza
participantes. Após um `REGISTER` válido, o servidor associa o UUID à identidade
retornada pelo validador; nunca aceita `sub` ou e-mail fornecidos livremente pelo
cliente. Falhas de rede e encerramento não garantem a entrega de `AUTH_ERROR`.

## TLS e dados para testes reais

O requisito final é TLS 1.3, certificado válido do Let's Encrypt, verificação de
hostname e cadeia confiável padrão no cliente. Hostname, porta e procedimentos
de execução serão comunicados quando definidos. Testes automatizados locais
podem usar autoridade de teste isolada; isso não substitui o certificado exigido
na entrega. A assinatura RSA e o modelo E2E existentes continuam necessários.

## Informações que Nara deve repassar

- Antes de fixar o contrato: uso de nonce, tipo de falhas, configuração,
  assinaturas e dependências Maven previstas.
- Para configurar a integração: OAuth Client ID da aplicação Desktop, escopos,
  callback e instruções de execução. O OAuth Client ID não é segredo.
- Ao entregar cada módulo: arquivos e pacotes, instruções de uso, testes e
  resultados; para o validador, regras de `iat`, `email_verified` e nonce.

Não compartilhar ID Tokens reais, refresh tokens, segredos, senhas, chave
privada TLS ou arquivos PKCS12 sensíveis. Um validador simulado pode existir
nos testes, mas não deve ser oferecido como alternativa de autenticação em
produção.
