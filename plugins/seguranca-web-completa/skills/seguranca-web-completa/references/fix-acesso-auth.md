# Correção — controle de acesso, multi-tenancy, OAuth e sessão

Padrões + critérios + bateria obrigatória de testes de regressão. Princípio invariante: **o servidor
decide e impõe identidade, tenant e permissão; o cliente apenas exibe.**

---

## 1. Auth *default-deny* no servidor

**Padrão:** registrar autenticação globalmente por padrão e declarar rotas públicas em uma allowlist
explícita e auditável. Rota nova esquecida nasce fechada (*fail-safe*), nunca aberta.
```js
const ROTAS_PUBLICAS = new Set(["POST /auth/login", "GET /health"]);
app.use((req, res, next) => {
  if (ROTAS_PUBLICAS.has(`${req.method} ${req.path}`)) return next();
  return exigirAutenticacao(req, res, next);
});
```

**Critério:** nenhuma rota não-pública responde sem sessão/token válido verificado no servidor.

---

## 2. Anti-BOLA/IDOR e Isolamento Multi-Tenant estrito

**Padrão A — Derivar `userId` e `tenantId` exclusivamente da sessão autenticada:**
Nunca ler `tenantId` de `req.body`/`req.query` sem validar vínculo ativo do usuário naquele tenant.
Toda query de leitura, atualização, exclusão e checagem de FK carrega o escopo composto.
```sql
-- Toda busca/mutação amarra recurso + tenant (e dono, quando aplicável)
SELECT id, total_centavos, status
  FROM pedidos
 WHERE id = :pedidoId
   AND tenant_id = :sessaoTenantId;
```

**Padrão B — Defesa em profundidade no banco (PostgreSQL RLS) e no ecossistema:**
- Em PostgreSQL compartilhado, ativar `ENABLE ROW LEVEL SECURITY` + `FORCE ROW LEVEL SECURITY`
  usando variável de transação (`SET LOCAL app.current_tenant_id = ...`).
- Prefixar todas as chaves de cache, salas de WebSocket, jobs de fila e prefixos de storage S3 com
  `tenant:${sessaoTenantId}:...`.
- Validar também chaves estrangeiras recebidas no payload (ex.: confirmar que `categoriaId` pertence
  ao mesmo `sessaoTenantId` antes de gravar).

**Critério:** trocar `id` ou forjar `tenantId` em qualquer verbo (`GET`/`POST`/`PUT`/`PATCH`/`DELETE`)
retorna 403/404 sem vazar existência nem alterar registro de outro usuário/tenant.

---

## 3. RBAC / BFLA + Anti-BOPLA (entrada e saída explícitas)

**Padrão:**
- Verificar permissão granular por módulo/ação no servidor (`exigirPermissao("financeiro", "aprovar")`).
- **Entrada (anti-mass-assignment):** validar `body` com schema/allowlist explícita de campos;
  jamais repassar `req.body` direto para `create`/`update`.
- **Saída (anti-exposição excessiva):** usar `select` explícito ou DTO/serializer dedicado; nunca
  retornar a entidade crua do banco com `password_hash`, `mfa_secret`, tokens ou metadados internos.

**Critério:** usuário comum recebe 403 em ação privilegiada; enviar `"role": "admin"` no body é
ignorado/rejeitado; respostas da API contêm apenas campos públicos autorizados.

---

## 4. Senhas, login, MFA/OTP e reset seguro

**Padrão:**
- **Hashing:** Argon2id (preferido) ou bcrypt com custo ≥ 12 (tratando o teto de 72 bytes do bcrypt).
- **Anti-enumeração e brute force:** rate limit por IP **e** por conta em login, código 2FA/OTP e
  reset; executar hash dummy quando usuário não existir para manter tempo de resposta constante.
- **Reset de senha:** gerar token com CSPRNG (≥ 32 bytes), salvar apenas o **hash SHA-256 do token**
  no banco com expiração curta (15–30 min) e uso único; montar URL de reset sempre com `APP_URL`
  fixa de variável de ambiente (nunca com `req.headers.host`); invalidar todas as sessões/tokens
  anteriores ao concluir a troca de senha.

**Critério:** senhas em Argon2id/bcrypt; login/OTP/reset protegidos contra força bruta e enumeração;
troca de senha derruba sessões pré-existentes; link de reset imune a Host Header Injection.

---

## 5. OAuth2 / OIDC seguro e Anti-Open-Redirect

**Padrão:**
- Exigir `state` aleatório (CSPRNG) vinculado a cookie `HttpOnly` de curta duração + **PKCE (`S256`)**.
- Validar `id_token` verificando assinatura contra JWKS oficial, `iss`, `aud` e `exp`.
- Só vincular login social a conta existente por e-mail quando `email_verified === true` no provedor
  **e** a conta local também tiver e-mail confirmado (caso contrário, exigir confirmação explícita).
- Para redirecionamentos pós-login (`returnTo`), aceitar **somente** caminhos relativos seguros:
```js
function sanitizarRedirectInterno(destino) {
  if (typeof destino !== "string") return "/dashboard";
  // Deve começar com uma única '/' e não conter '//' nem '\'
  if (!destino.startsWith("/") || destino.startsWith("//") || destino.includes("\\")) {
    return "/dashboard";
  }
  return destino;
}
```

**Critério:** callback sem `state` válido falha; `?returnTo=https://evil.com` ou `//evil.com` cai no
fallback interno; login social sem `email_verified` não sequestra conta local.

---

## 6. Sessão, JWT e CSRF

**Padrão:**
- Guardar sessão em cookie `HttpOnly; Secure; SameSite=Lax` (ou `Strict`), regenerando o ID de sessão
  no login.
- Para JWT: segredo forte em env, `algorithms` fixo no `verify`, ignorar completamente `jku`/`x5u`/
  `jwk` do header (resolver chaves apenas de dicionário estático indexado por allowlist de `kid`),
  access token curto (5–15 min), refresh token rotacionado com detecção de reuso e `tokenVersion`.
- **Isolamento criptográfico do Pré-MFA e WebAuthn:** o ticket temporário entre senha e 2FA deve usar
  **segredo distinto e `aud: "mfa_challenge"`** (nunca aceito pelo middleware geral da API!). Em
  Passkeys/WebAuthn, gerar `challenge` CSPRNG de uso único na sessão e validar `origin` + `rpId` +
  contador de clonagem.
- **URLs Assinadas canônicas:** o HMAC de qualquer link temporário deve cobrir
  `${metodoHttp}\n${caminhoRecurso}\n${tenantId}\n${expiraUnix}` comparado com `timingSafeEqual`.
- Proteger mutações autenticadas por cookie com token anti-CSRF e/ou validação estrita do header
  `Origin` contra a origem da aplicação.

---

## 7. Testes de regressão obrigatórios após qualquer correção desta classe

Gere testes automatizados cobrindo todos os cenários aplicáveis (usando dados fictícios):

| # | Cenário | Requisição de teste | Esperado |
|---|---|---|---|
| 1 | Sem autenticação | Chamar a rota/action sem cookie/token | `401`, sem executar nem retornar dado |
| 2 | Token vencido / revogado / alg adulterado | Chamar com token expirado, `alg: none` ou de usuário inativo/após troca de senha | `401`, acesso negado |
| 3 | Escalação vertical (BFLA + Mass Assignment) | Usuário comum chama rota admin OU envia `{"role":"admin"}` no update de perfil | `403` na rota; `role` inalterado no banco |
| 4 | Cross-user (IDOR) em todos os verbos | Usuário A chama `GET`, `PUT`/`PATCH` e `DELETE` com `id` do recurso do Usuário B | `403` ou `404` em **todos** os verbos |
| 5 | Cross-tenant (SaaS) | Usuário do Tenant A envia `id` do Tenant B (e `tenantId: B` no body/query/header) | `403` ou `404`; zero vazamento no JSON e no cache |
| 6 | Open Redirect / OAuth `state` | Passar `?returnTo=//evil.com` no login; chamar callback OAuth sem `state` válido | Redirect para rota interna padrão; `400/401` no callback |
