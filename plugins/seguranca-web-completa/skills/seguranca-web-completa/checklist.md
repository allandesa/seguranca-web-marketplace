# Checklist de segurança para revisão de PR

Versão curta do plugin `seguranca-web-completa`, desenhada para revisor automático de PR e CI. Cada
item só é achado com `arquivo:linha` e o trecho que prova. Para segredos expostos, cite apenas
`arquivo:linha` + o tipo da chave — **jamais cole o valor do segredo**.

> **Proporcionalidade e Gate Anti-Falso-Positivo (`fp-check`):** respeite o porte real do projeto.
> **Não cobre** RBAC nem IDOR entre usuários em sistema mono-usuário; **não cobre** `tenant_id`/RLS em
> sistema single-tenant; **não aponte** chave pública por design (`pk_live_*`, `ANON_KEY` com RLS ativo),
> falta de token CSRF em API puramente Bearer sem cookies, nem tagged templates parametrizados
> (`` prisma.$queryRaw`... ${id}` ``). Veja `references/calibracao-complexidade-e-fp.md`.

## Bloqueia o merge

1. **Rota, Server Action ou resolver sem autenticação/autorização compatível com o porte.** Endpoint
   não-público, função `'use server'`, resolver GraphQL ou evento WebSocket executando leitura/mutação
   sensível sem validar sessão (e papel, quando o sistema possui múltiplos perfis) no backend.
2. **BOLA / IDOR ou vazamento Multi-Tenant (quando multi-usuário / SaaS).** Busca, update, delete ou
   vínculo de FK por `id` sem filtrar pelo `user_id`/`tenant_id` da sessão autenticada; ou leitura de
   `tenant_id`/`empresa_id` direto do `body`/query/header sem comprovar vínculo na sessão.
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
8. **Race condition (TOCTOU) ou confiança em preço/telemetria do cliente.** `SELECT` + `if` + `UPDATE`
   separado em saldo, cupom, estoque ou limite sem `UPDATE` condicional atômico/`FOR UPDATE`/
   `Idempotency-Key`; ou servidor confiando em preço, horário do dispositivo ou `biometriaOk: true`
   vindo do app/front.
9. **Webhook sem assinatura criptográfica ou vulnerável a replay.** Endpoint de webhook alterando
   pagamento/estado sem validar HMAC sobre o `rawBody` com `timingSafeEqual`, janela de timestamp e
   unicidade de `event_id`.
10. **Fail-open ou Default Inseguro.** `catch`/middleware que loga erro ou esquece `return` e deixa a
    requisição seguir; ou `process.env.JWT_SECRET || "default"` subindo em produção com segredo fixo.
11. **Brute force de OTP ou sessão vulnerável a roubo.** Código OTP/2FA sem limite de tentativas no
    próprio desafio (permitindo brute force com IPs rotativos); ou mutação crítica (troca de senha/
    chave de saque) sem exigir reautenticação recente (*step-up*) em sistemas críticos.
12. **Segredo exposto no código, `.env` ou bundle client-side.** Chave privada, senha, token ou
    segredo em `NEXT_PUBLIC_*`/`VITE_*`/`REACT_APP_*` (exige remoção **e** rotação imediata).
13. **CI/CD, IA em CI ou container exposto.** `${{ github.event.* }}` interpolado direto em `run:`,
    `pull_request_target` fazendo checkout de PR externo, agente de IA em CI lendo PR/issue externa com
    segredos/shell, ou `docker-compose.yml` publicando banco/Redis em `0.0.0.0` (`"5432:5432"`).
14. **IA / Agente violando a Trifecta ou RAG cross-tenant.** Agente combinando dado privado + entrada
    não confiável + mutação/egress (incluindo imagem Markdown externa) sem gate determinístico/HITL;
    ou busca vetorial RAG sem filtro obrigatório de `tenant_id` nos metadados.

## Atenção (não bloqueia isolado, mas registre)

- Oráculos expostos para agentes de IA/scanners em produção (`productionBrowserSourceMaps: true`,
  introspection GraphQL aberta, stack trace/schema detalhado em erro).
- Falta de rate limit por conta+IP em login/reset; rota privada sem `Cache-Control: private, no-store`.
- `X-Forwarded-For` lido sem `trust proxy` restrito; PII/token em log; `Dockerfile` rodando como `root`.

## Como escrever o achado

```text
[BLOQUEIA] src/routes/cupons.ts:34: Duplo resgate de cupom por condição de corrida (TOCTOU)
Trecho: const c = await db.cupom.findUnique(...); if (!c.usado) await db.cupom.update(...)
Impacto: 10 requisições paralelas passam pelo if antes do primeiro update e aplicam o desconto 10 vezes.
Correção: faça UPDATE condicional atômico (WHERE codigo = :cod AND usado_em IS NULL) checando linhas afetadas.
```

<!-- radar-evo:c24ae82b-75e4-4f81-82c0-96b004d81437 -->
### 🛡️ Radar Sentinela (cisa_kev) — Evoluir seguranca-web-completa: N-able MailAssure (SpamExperts) Server-Side Request Forgery (SSRF) Vulnerability

- **Referência:** `CVE-2026-134624` (https://nvd.nist.gov/vuln/detail/CVE-2026-134624)
- **Resumo:** O que é: N-able MailAssure (SpamExperts) contains a server-side request forgery vulnerability in the LDAP synchronization connection check that allows an authenticated API user to connect to arbitrary internal hosts and ports, determine which are reachable, and send crafted data to internal services.

Pacote afetado: mailassure.

O que faremos na Skill (seguranca-web-completa): adicionar regra de verificação preventiva contra este padrão durante revisões de PR e auditorias do Aegis.
- **Diretriz / Check adicionado:**
- **Padrão de risco (CVE-2026-134624):** N-able MailAssure (SpamExperts) contains a server-side request forgery vulnerability in the LDAP synchronization connection check that allows an authenticated API user to connect to arbitrary internal hosts and ports, determine which are reachable, and send crafted data to internal services.
- **Check obrigatório em auditoria/revisão:** Validar controles preventivos e teste de regressão contra este vetor.
- **Auditoria:** `planHash=c16f308b063ff1b5` (aprovado pelo operador; nunca mergeado automaticamente)
