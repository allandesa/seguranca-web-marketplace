# Controle de acesso, multi-tenancy, autenticação, OAuth e sessão

Controle de acesso quebrado permanece no topo do **OWASP Top 10:2025 (A01)** e do **OWASP API
Security Top 10 (API1 BOLA, API3 BOPLA, API5 BFLA)**. Autenticação e autorização precisam acontecer
**no servidor, em toda requisição**, amarradas à identidade e ao tenant da sessão autenticada.

Princípio-guia: **o servidor nunca confia no cliente.** Qualquer checagem apenas no frontend é UX,
não segurança.

---

## 1. Autenticação ausente ou cobertura inconsistente

### O que procurar
- Rotas HTTP, Server Actions (`'use server'`), jobs disparáveis por HTTP ou endpoints administrativos
  executando leitura/mutação sensível sem exigir sessão/token válido.
- Middleware de auth aplicado rota a rota (*opt-in*) em vez de global (*default-deny*), deixando a
  rota recém-criada aberta por esquecimento.
- APIs internas, métricas, filas/painéis (Bull Board, Horizon, Swagger/GraphiQL, Actuator, phpinfo)
  assumindo que "ninguém conhece a URL".

### Critério
- **FAIL:** rota/action não-pública acessível sem autenticação verificada no servidor.
- **WARN:** auth presente, mas aplicada manualmente rota a rota com risco alto de omissão.
- **PASS:** política *default-deny* no servidor, liberando apenas rotas explicitamente públicas.

---

## 2. BOLA / IDOR (Insecure Direct Object Reference)

O usuário está autenticado, mas acessa ou altera recurso de **outro usuário** trocando o identificador
(`GET /pedidos/123` → `124`, ou mudando `userId` num `PUT`/`DELETE`).

### O que procurar
- Busca ou mutação por `id`/`uuid`/`slug` (`WHERE id = :id`) sem amarrar `AND user_id = :sessaoUserId`
  ou política equivalente de posse.
- Proteção presente no `GET`, mas esquecida no `PUT`, `PATCH`, `DELETE` ou em sub-recursos
  (`POST /pedidos/:id/anexos` aceitando `pedido_id` alheio).
- Relacionamentos por chave estrangeira enviada no body: ao criar um registro, o usuário passa
  `enderecoId` ou `cartaoId` pertencente a terceiros e o sistema vincula/exibe os dados.

### Critério
- **FAIL:** leitura, alteração, exclusão ou vínculo de recurso alheio trocando identificador.
- **WARN:** checagem presente em parte dos verbos ou ausente em FKs secundárias.
- **PASS:** toda operação e FK recebida valida posse/permissão no servidor (UUID sozinho **não** é
  defesa — apenas reduz enumeração sequencial).

---

## 3. Isolamento Multi-Tenant (SaaS / B2B)

Em sistemas multi-empresa/multi-organização, um único furo de escopo expõe dados entre clientes
concorrentes — o pior cenário de incidente em SaaS.

### O que procurar
- **`tenant_id` / `organization_id` / `empresa_id` lido do `req.body`, query string, header solto
  (`X-Tenant-Id`) sem validar se o usuário autenticado pertence àquele tenant.** Se o usuário faz
  parte da Empresa A e envia `empresaId: B`, o backend deve negar (403) ou derivar o tenant ativo
  diretamente da sessão assinada.
- **Queries sem filtro de tenant:** repositórios, relatórios, buscas globais, autocomplete ou exports
  que filtram por `status` ou `id` e esquecem `AND tenant_id = :tenantDaSessao`.
- **Cache, filas e storage compartilhados sem prefixo de tenant:** chave Redis `cache:dashboard:mensal`
  (entrega o dashboard do Tenant A para o Tenant B); paths S3 previsíveis sem validação de tenant.
- **Ausência de defesa em profundidade no banco:** falta de Row-Level Security (RLS no PostgreSQL) ou
  global scope obrigatório quando toda a aplicação compartilha as mesmas tabelas.

### Critério
- **FAIL crítico:** qualquer leitura, escrita, cache ou download que permita atravessar a fronteira
  entre tenants.
- **WARN:** isolamento depende 100% de lembrar `WHERE tenant_id = ?` manualmente em centenas de
  queries sem helper central nem RLS, ou aceita header de tenant validado de forma inconsistente.
- **PASS:** `tenant_id` resolvido/validado na sessão do servidor + imposto sistematicamente em
  queries, FKs, cache, jobs e storage (idealmente reforçado por RLS).

---

## 4. RBAC / BFLA (Escalação vertical) e BOPLA (Mass Assignment + Exposição na saída)

### O que procurar
- **BFLA (Broken Function Level Authorization):** ações administrativas ou financeiras verificam só
  que o usuário está logado, sem validar papel/permissão específica (`admin`, `financeiro:aprovar`).
- **Mass Assignment na entrada (OWASP API3):** `update(req.body)` persistindo `role`, `is_admin`,
  `permissions`, `tenant_id`, `saldo` ou `plano` enviados pelo cliente.
- **Exposição excessiva de dados na saída (OWASP API3 / BOPLA):** endpoint ou serializer devolvendo o
  model inteiro do banco (`password_hash`, `reset_token`, `mfa_secret`, CPF de terceiros, notas
  internas) confiando que o frontend só vai mostrar `nome` e `email`.

### Critério
- **FAIL:** ação privilegiada sem checagem de papel no servidor; atributo sensível gravável via
  mass assignment; segredo/hash/PII indevida trafegando no JSON de resposta.
- **WARN:** RBAC binário grosseiro onde o domínio exige segregação por módulo/ação.
- **PASS:** permissão verificada por ação no servidor + allowlist explícita de campos na entrada **e**
  DTO/select explícito na saída.

---

## 5. Trust no frontend

### O que procurar
- Papel/permissões lidos de `localStorage`/cookie não assinado para liberar telas ou decisões críticas.
- Guards apenas no roteador SPA (React Router, Vue Router, Angular Guards) sem enforcement na API.

### Critério
- **FAIL:** autorização decidida no cliente sem revalidação server-side.
- **PASS:** servidor decide e impõe; frontend consulta sessão validada (`/me`) apenas para UX.

---

## 6. Robustez de login, recuperação de conta e MFA (OWASP A07:2025)

### O que procurar
- **Brute force / credential stuffing:** login, OTP/2FA e reset de senha sem rate limit por IP **e**
  por conta (um código 2FA de 6 dígitos sem rate limit nem expiração de tentativas cai em minutos).
- **Política de senha:** alinhar ao **NIST SP 800-63B** — exigir comprimento mínimo (≥ 8, ideal ≥ 12
  para admins), permitir frases longas até ≥ 64 chars sem truncar silenciosamente (atenção ao limite
  de 72 bytes do bcrypt!), checar contra senhas vazadas e **não** impor regras arcaicas de troca a
  cada 90 dias.
- **Enumeração de contas:** diferenças de mensagem ou de tempo (rodar bcrypt dummy quando o e-mail
  não existe para manter tempo constante) em login e "esqueci minha senha".
- **Reset de senha e Host Header Poisoning:** token curto/previsível, reutilizável, não invalidando
  sessões antigas após troca de senha, ou montando o link de reset a partir do header `Host` /
  `X-Forwarded-Host` da requisição (`https://<host-do-atacante>/reset?token=...`).

### Critério
- **FAIL:** login/OTP/reset sem rate limit; link de reset montado com `Host` não confiável; token de
  reset previsível ou reutilizável.
- **WARN:** enumeração de usuário clara ou sessões ativas mantidas após redefinição de senha/credencial.
- **PASS:** rate limit por IP+conta em login/OTP/reset; link de reset com `APP_URL` fixo de env;
  token CSPRNG de uso único e expiração curta; revogação de sessões ao trocar senha.

---

## 7. OAuth2, OIDC, SSO e Open Redirect

### O que procurar
- **Ausência de `state` ou PKCE no fluxo OAuth:** sem `state` criptograficamente aleatório amarrado à
  sessão do navegador, o callback sofre login CSRF / vínculo forçado de conta do atacante.
- **Validação frouxa de `redirect_uri` e Open Redirect:** parâmetros `?next=`, `?redirect=`,
  `?returnUrl=` ou `redirect_uri` validados com `startsWith`/`includes`/regex fraca (ex.:
  `https://meusite.com.atacante.com` ou `//atacante.com`), permitindo phishing ou vazamento de
  `code`/token OAuth via Referer/fragmento.
- **Account takeover por e-mail não verificado (Pre-Account Takeover / Social Login):** vincular
  automaticamente um login OAuth/SAML a uma conta local existente pelo e-mail **sem** conferir
  `email_verified === true` no provedor, ou quando já existia conta criada sem verificação de posse.
- **Validação incompleta de ID Token / SAML:** aceitar JWT sem validar assinatura contra JWKS oficial,
  `iss` (emissor), `aud` (client_id exato) e `exp`.

### Critério
- **FAIL:** OAuth sem `state`; Open Redirect em login/callback; vínculo automático de conta sem
  `email_verified`; `id_token` sem validar assinatura/`iss`/`aud`.
- **PASS:** `state` + PKCE ativos; redirects restritos a caminhos relativos internos (`/path`,
  rejeitando `//` e esquemas externos) ou allowlist exata; validação completa de `iss`/`aud`/`exp`/
  `email_verified`.

---

## 8. Sessão, cookies, JWT e CSRF

### O que procurar
- **Armazenamento:** token de sessão/refresh em `localStorage` (exposto a qualquer XSS) em vez de
  cookie `HttpOnly; Secure; SameSite=Lax/Strict`.
- **Revogação real:** logout só apaga no cliente; JWT stateless aceito apenas pela assinatura sem
  checar revogação/versão de token/usuário desativado.
- **Configuração de JWT e injeção de Header (`jku` / `x5u` / `jwk` / `kid`):** segredo fraco; não
  fixar `algorithms` (aceitando `alg: none` ou confusão `RS256` → `HS256`); confiar em `jku`/`x5u`/
  `jwk` vindos no próprio header do token (o atacante assina com sua chave privada e manda a chave
  pública junto no JWT!); usar `header.kid` direto em `fs.readFile` (`../../dev/null` assinado com
  string vazia) ou query SQL sem allowlist.
- **Bypass de MFA por Token Parcial e falhas de Passkey/WebAuthn:**
  - Etapa 1 (senha) emite um JWT usando **o mesmo segredo e `aud`** do token final, mudando só
    `mfaPending: true`, e as rotas de API checam apenas `jwt.verify()` esquecendo de barrar tokens
    pré-MFA!
  - WebAuthn/Passkeys sem `challenge` aleatório de uso único no servidor, sem validar `origin` e
    `rpId` exatos, ou mantendo rota paralela de senha/SMS fraca que contorna a Passkey obrigatória.
- **URLs Assinadas (Signed URLs) com escopo incompleto:** assinar apenas `?expires=...` sem incluir
  no HMAC o **verbo HTTP + caminho/ID exato do recurso + `tenant_id`**, permitindo trocar `file=a.pdf`
  por `file=backup.sql` ou trocar `GET` por `PUT`/`DELETE` reaproveitando a assinatura válida.
- **Session fixation e CSRF:** não regenerar sessão no login; mutações autenticadas por cookie sem
  token anti-CSRF / `SameSite` + verificação de `Origin`.

### Critério
- **FAIL:** JWT com segredo fraco/hardcoded ou `alg` irrestrito; mutação por cookie vulnerável a CSRF;
  usuário banido/demitido mantendo acesso indefinido.
- **WARN:** token de sessão em `localStorage`; expiração excessiva sem rotação.
- **PASS:** cookie `HttpOnly`+`Secure`+`SameSite`; revogação efetiva; `algorithms` fixos; anti-CSRF e
  regeneração de sessão no login.
