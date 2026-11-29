# Checklist de segurança para revisão de PR

Versão curta do plugin `seguranca-web-completa`, desenhada para revisor automático de PR e CI. Cada
item só é achado com `arquivo:linha` e o trecho que prova. Para segredos expostos, cite apenas
`arquivo:linha` e o tipo da chave — **jamais cole o valor do segredo**.

## Bloqueia o merge

1. **Rota, Server Action ou resolver sem autenticação/autorização no servidor.** Endpoint não-público,
   função `'use server'`, resolver GraphQL ou evento WebSocket executando leitura/mutação sensível sem
   validar sessão e papel no backend (esconder botão no front não conta).
2. **BOLA / IDOR ou vazamento Multi-Tenant.** Busca, update, delete ou vínculo de FK por `id` sem
   filtrar pelo `user_id`/`tenant_id` da sessão autenticada; ou leitura de `tenant_id`/`empresa_id`
   direto do `body`/query/header sem comprovar que o usuário pertence àquele tenant.
3. **Mass assignment na entrada ou segredo na saída (BOPLA).** `create`/`update` recebendo `req.body`
   cru onde cabem `role`, `is_admin`, `tenant_id`, `saldo`; ou API/RSC serializando `password_hash`,
   `mfa_secret`, tokens ou chaves internas para o cliente.
4. **Injeção (SQL, NoSQL, comando OS, SSTI, XXE, desserialização).** Variável concatenada/interpolada
   em SQL (`whereRaw`, `DB::raw`, `$queryRawUnsafe`, template string em `.query`), filtro Mongo com
   objeto cru sem validar tipo primitivo, comando de shell com input (`exec`, `shell_exec`, `eval`),
   `unserialize`/`pickle`/`yaml.load` inseguro, ou XML com entidades externas ativas.
5. **XSS ou Open Redirect.** `dangerouslySetInnerHTML`, `v-html`, `{!! !!}`, `innerHTML` ou template
   sem escape recebendo dado não sanitizado; `<a href={urlUsuario}>` sem bloquear `javascript:`/`data:`;
   redirect pós-login/OAuth sem restringir a caminho relativo seguro (`/rota`, nunca `//dominio`).
6. **SSRF.** Servidor fazendo `fetch`/HTTP/PDF para URL controlada por usuário sem allowlist ou sem
   bloquear faixas internas IPv4/IPv6 (`127.0.0.0/8`, `169.254.169.254`, `::1`, `fc00::/7`), redirects
   e DNS rebinding.
7. **Upload executável, Zip Slip ou Path Traversal.** Upload sem validar magic bytes reais, mantendo
   nome do cliente, caindo em pasta executável ou servindo `.svg`/`.html` inline na mesma origem;
   extração de `.zip`/`.tar` sem validar confinamento entrada a entrada; leitura de arquivo com input
   sem `realpath` confinado a `baseDir + sep`.
8. **Race condition (TOCTOU) ou confiança em preço do cliente.** `SELECT` + `if` + `UPDATE` separado
   em saldo, cupom, estoque ou limite sem `UPDATE` condicional atômico/`FOR UPDATE`/`Idempotency-Key`;
   ou checkout confiando em preço/desconto enviado pelo frontend.
9. **Webhook sem assinatura criptográfica ou vulnerável a replay.** Endpoint de webhook alterando
   pagamento/estado sem validar HMAC sobre o `rawBody` com `timingSafeEqual`, janela de timestamp e
   unicidade de `event_id`.
10. **Fail-open em segurança.** `catch` ou middleware de auth/permissão/validação que loga erro ou
    esquece `return` e permite que a requisição siga adiante.
11. **Segredo exposto no código, `.env` ou bundle client-side.** Chave privada, senha, token ou
    segredo em `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` (exige remoção **e** rotação imediata).
12. **CI/CD ou container exposto.** `${{ github.event.* }}` interpolado direto em `run:` no GitHub
    Actions, `pull_request_target` fazendo checkout de PR externo, ou `docker-compose.yml` publicando
    porta de banco/Redis em `0.0.0.0` (`"5432:5432"` em vez de `"127.0.0.1:5432:5432"`).
13. **IA / Agente violando a Trifecta ou RAG cross-tenant.** Agente combinando dado privado + entrada
    não confiável + mutação/egress (incluindo imagem Markdown externa) sem gate determinístico/HITL;
    ou busca vetorial RAG sem filtro obrigatório de `tenant_id` nos metadados.

## Atenção (não bloqueia isolado, mas registre)

- Falta de rate limit por IP+conta em rota nova de login, OTP, reset ou ação cara.
- Rota privada retornando PII sem `Cache-Control: private, no-store`.
- `X-Forwarded-For` lido sem `trust proxy` restrito; PII/token gravado em log; erro 500 vazando stack.
- Action de CI terceira sem pinagem por commit SHA; `Dockerfile` rodando como `root`.

## Como escrever o achado

```text
[BLOQUEIA] src/routes/cupons.ts:34: Duplo resgate de cupom por condição de corrida (TOCTOU)
Trecho: const c = await db.cupom.findUnique(...); if (!c.usado) await db.cupom.update(...)
Impacto: 10 requisições paralelas passam pelo if antes do primeiro update e aplicam o desconto 10 vezes.
Correção: faça UPDATE condicional atômico (WHERE codigo = :cod AND usado_em IS NULL) checando linhas afetadas.
```
