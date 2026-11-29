# Lógica de negócio, concorrência, webhooks, APIs modernas e fail-open

Esta referência cobre três frentes que scanners sintáticos quase nunca pegam, mas que geram dano
financeiro e vazamento direto em produção: **Insecure Design / lógica de negócio (OWASP A06:2025)**,
**tratamento inseguro de exceções / fail-open (OWASP A10:2025)** e **integrações/APIs modernas**
(webhooks, GraphQL, WebSockets, Server Actions).

---

## 1. Condições de corrida (Race Conditions / TOCTOU) e falta de idempotência

O padrão clássico de falha **Time-of-Check to Time-of-Use (TOCTOU)**: o código lê um estado no
banco (`if (saldo >= valor)` ou `if (!cupom.usado)`), faz processamento intermediário, e só depois
atualiza o registro — sem lock pessimista, sem constraint atômica e sem chave de idempotência.
Duas ou dez requisições paralelas passam pelo `if` ao mesmo tempo.

### O que procurar
- Resgate de cupom/voucher, saque, transferência, baixa de estoque, consumo de cota/crédito, criação
  de assinatura/trial ou voto/like onde há `SELECT` seguido de `UPDATE`/`INSERT` sem transação com
  lock (`SELECT ... FOR UPDATE`) nem `UPDATE` condicional atômico (`WHERE saldo >= :valor`).
- Endpoints financeiros, de cobrança ou de disparo externo sem `Idempotency-Key` (reenvio de rede
  ou clique duplo duplica pagamento/pedido).
- Transação de banco aberta **durante** chamada HTTP externa (além de segurar lock, se a chamada
  externa suceder e o commit local falhar — ou vice-versa — o estado diverge).
- **Vazamento de Estado Global entre Requisições Concorrentes (Serverless / Node / Octane / Swoole):**
  guardar `currentUser`, `currentTenantId`, headers de `axios` compartilhado ou cliente de banco
  mutável em variável global/singleton de módulo fora do escopo da requisição! Em containers *warm*
  (AWS Lambda, Vercel/Cloudflare Workers, Node longo, Laravel Octane), a Requisição B lê a sessão ou
  o `tenant_id` da Requisição A sob tráfego simultâneo.
- **Paginação sem teto no servidor (`?limit=9999999`):** permite que uma única chamada autenticada
  raspe a base inteira ou derrube o processo por exaustão de memória (OOM).

### Critério
- **FAIL:** operação de saldo/estoque/cupom/limite/pagamento permite uso múltiplo sob requisições
  simultâneas por ausência de atomicidade/lock.
- **WARN:** há transação padrão (`READ COMMITTED`), mas a lógica depende de leitura prévia em memória
  sem `FOR UPDATE`, `SERIALIZABLE` ou `UPDATE` condicional com checagem de `affectedRows`.
- **PASS:** mutação atômica no banco (`UPDATE ... WHERE condicao` conferindo linhas afetadas,
  constraint `UNIQUE`, ou `SELECT ... FOR UPDATE`) + chave de idempotência em operações financeiras.

---

## 2. Bypass de fluxo de negócio e confiança em valores do cliente

### O que procurar
- **Preço, desconto, frete, taxa ou papel vindos do body:** checkout/pedido que aceita `valorTotal`,
  `precoUnitario` ou `desconto` enviado pelo frontend em vez de recalcular no servidor a partir do
  catálogo.
- **Quantidades negativas, zero, `NaN` ou `Infinity`:** `quantidade: -5` invertendo débito em
  crédito, ou `0.00001` explorando arredondamento de ponto flutuante (`float` em vez de inteiros em
  centavos / `DECIMAL`).
- **Pulo de etapa (multi-step workflow bypass):** wizard de onboarding, aprovação ou checkout onde
  chamar diretamente `POST /pedido/confirmar` conclui a operação sem ter passado por pagamento ou
  validação documental.

### Critério
- **FAIL:** servidor confia em valor monetário/desconto enviado pelo cliente, aceita negativos para
  inverter operação, ou permite concluir fluxo pulando etapa obrigatória.
- **PASS:** preços e regras calculados exclusivamente no servidor em `DECIMAL`/centavos inteiros;
  máquina de estados valida a transição no backend (`status_atual -> proximo_status`).

---

## 3. Tratamento inseguro de exceções — Fail-Open (OWASP A10:2025)

Quando algo falha (timeout no serviço de permissão, Redis de rate limit fora do ar, parse inválido,
erro no validador), o sistema **libera** a passagem em vez de **negar**.

### O que procurar
- Blocos `try { verificarPermissao() } catch (e) { log(e) }` sem `return`/`throw` — a execução
  continua após o `catch` e entrega o recurso.
- Middleware que esquece `return` após `res.status(401).json(...)` e segue executando o código
  abaixo (ou chama `next()` dentro do `catch`).
- Rate limit, blacklist de JWT, antifraude ou checagem de saldo que, em caso de timeout/erro de
  rede, assume `"permitido"` em rotas críticas.
- Comparações frouxas de tipo (`==` no PHP/JS antigo, truthiness ambígua onde `0`, `""`, `[]` ou
  `null` contornam validação).

### Critério
- **FAIL:** exceção ou retorno inesperado em autenticação, autorização, cobrança ou validação faz o
  fluxo seguir adiante (*fail-open*).
- **WARN:** *fail-open* deliberado em serviço auxiliar (ex.: rate limit em falha do Redis) sem
  alerta nem fallback local em rotas sensíveis (login/reset/saque).
- **PASS:** toda verificação de segurança é *fail-closed* (nega por padrão em erro/timeout) e
  encerra explicitamente o fluxo (`return` / `throw`).

---

## 4. Webhooks e integrações server-to-server

Endpoints de webhook (gateways de pagamento, WhatsApp/mensageria, GitHub, automações) são rotas
HTTP públicas por definição: o provedor externo precisa alcançá-las pela internet.

### O que procurar
- **Sem verificação criptográfica de origem:** endpoint confia apenas em "URL secreta", User-Agent,
  ou campo `status: "paid"` no JSON sem validar assinatura HMAC/assinatura assimétrica do provedor.
- **HMAC calculado sobre `JSON.stringify(req.body)` em vez do `rawBody`:** reserializar muda espaços/
  ordem de chaves, quebra assinaturas legítimas ou abre brechas de parser differential.
- **Comparação de assinatura com `===` / `==`:** vulnerável a timing attack; exige comparação em
  tempo constante (`crypto.timingSafeEqual`, `hash_equals`, `hmac.compare_digest`).
- **Sem proteção contra Replay Attack:** não valida o header de timestamp (ex.: janela máxima de 5
  minutos) nem registra o `event_id` único como já processado — um payload legítimo capturado ou
  reenviado credita o pedido duas vezes.
- **Confiança cega no payload para ações críticas:** quando o provedor suporta, ou o webhook não
  traz assinatura forte, confirmar o estado consultando a API oficial do provedor por `id`.

### Critério
- **FAIL:** webhook que altera estado/pagamento sem validar assinatura criptográfica (ou credencial
  forte equivalente), ou que processa o mesmo `event_id` repetidamente gerando duplicidade.
- **WARN:** valida assinatura, mas usa comparação comum (`===`), não checa janela de timestamp, ou
  calcula sobre body reserializado.
- **PASS:** HMAC/assinatura sobre `rawBody` + comparação em tempo constante + janela de timestamp +
  idempotência por `event_id` único no banco.

---

## 5. Superfícies modernas: GraphQL, WebSockets e Server Actions / RSC

### a) GraphQL
- **Autorização só na borda HTTP:** `/graphql` exige login, mas os *resolvers* internos e relações
  aninhadas (`usuario -> empresa -> faturas`) não checam posse/papel por nó.
- **Sem limite de profundidade/complexidade/batching:** query aninhada circular (`a { b { a { b } } }`)
  derruba o servidor (DoS), ou array de 1.000 mutations de login num único POST burla o rate limit
  por requisição HTTP.
- **Introspection e sugestões de campo abertas em produção** sem necessidade pública.

### b) WebSockets / tempo real (Socket.IO, WS puro, SSE)
- **CSWSH (Cross-Site WebSocket Hijacking):** handshake autenticado por cookie sem validar o header
  `Origin` — qualquer página maliciosa abre WS autenticado em nome da vítima.
- **Autorização só na conexão:** valida o token no `connect`, mas aceita eventos/inscrições em salas
  (`joinRoom("tenant_999")`) sem validar se o usuário pertence àquela sala/tenant, ou mantém conexão
  viva indefinidamente após revogação da sessão.

### c) Server Actions / RPC implícito (Next.js `'use server'`, Remix actions, Livewire, tRPC)
- **Tratar função `'use server'` como função interna:** toda função exportada com `'use server'` vira
  um **endpoint POST público** invocável diretamente via `curl` com qualquer argumento, mesmo que o
  botão esteja escondido na tela. Deve validar sessão, papel, tenant e schema (ex.: Zod) **dentro**
  da própria action.
- **Vazamento em RSC / Flight / Props de página (`getServerSideProps` / Livewire):** passar o objeto
  inteiro do banco (`user` com `password_hash`, `totp_secret`, `internal_notes`) de um Server
  Component para um Client Component — o framework serializa todos os campos no payload entregue ao
  navegador, mesmo os que a UI não exibe.

### Critério
- **FAIL:** Server Action / resolver GraphQL / handler WS executando mutação ou leitura sensível sem
  autenticar e autorizar internamente; WS por cookie sem validar `Origin`; objeto com segredo/hash
  serializado no payload de página/RSC.
- **WARN:** GraphQL sem limite de profundidade/batching ou introspection exposta em produção.
- **PASS:** autorização por action/resolver/evento + schema estrito + DTO de saída explícito +
  `Origin` e limites de custo/batching ativos.

---

## Resumo

| Falha | Sinal no código | Defesa primária |
|---|---|---|
| Race condition / TOCTOU | `SELECT` + `if` + `UPDATE` separado em saldo/cupom | `UPDATE` atômico condicional, `FOR UPDATE`, `Idempotency-Key` |
| Bypass de negócio | Preço no `req.body`; `float` em dinheiro; pulo de etapa | Cálculo server-side em centavos/`DECIMAL`; máquina de estados |
| Fail-open (A10:2025) | `catch` que só loga e segue; middleware sem `return` | *Fail-closed*: negar e encerrar fluxo em qualquer exceção |
| Webhook inseguro | Sem HMAC, body reserializado, sem `event_id` único | HMAC no `rawBody` + `timingSafeEqual` + timestamp + `event_id` |
| GraphQL / WS / RSC | `'use server'` sem auth interna; RSC passando model cru | Auth/schema dentro da action/resolver; DTO de saída; `Origin` no WS |
