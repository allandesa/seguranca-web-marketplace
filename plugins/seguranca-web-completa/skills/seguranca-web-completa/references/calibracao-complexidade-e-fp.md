# Calibração de complexidade, proporcionalidade e gate anti-falso-positivo (`fp-check`)

Esta referência resolve os dois maiores defeitos de auditorias feitas por IA:
1. **Desproporcionalidade (*teatro de compliance*):** exigir controles de banco multi-tenant num app
   mono-usuário ou site simples.
2. **Alarme por regex sem rastrear contexto:** apontar vulnerabilidade onde o framework, o proxy de
   borda ou um middleware anterior já neutraliza o vetor.

Leia e aplique este arquivo **sempre no Passo 1**, antes de classificar qualquer item.

---

## 1. Matriz de Perfil Arquitetural e Proporcionalidade

Classifique o sistema pelas evidências reais do código (tabelas `users`/`roles`/`tenants`, rotas de
cadastro/convite, integrações financeiras, configs de deploy) nos **três eixos abaixo**. Quando um
controle não se aplica ao perfil provado, marque **`N/A (pelo perfil do projeto)`** — é **proibido**
reportá-lo como `FAIL` ou `WARN`.

### Eixo A — Modelo de Identidade e Tenancy

| Perfil detectado no código | Exemplos típicos | O que EXIGIR | O que marcar como `N/A` (NÃO cobrar!) |
|---|---|---|---|
| **A0 — Público / Estático / Sem conta** | Landing page, blog estático, calculadora client-side, institucional | XSS, CSP/headers, ausência de segredos no bundle/repo, SSRF/rate-limit em forms de contato, supply chain/CI-CD | Login, sessão, JWT, CSRF, BOLA/IDOR, RBAC, multi-tenant, direitos de conta LGPD |
| **A1 — Mono-usuário / Uso pessoal / Admin único** | Painel pessoal, gateway self-hosted de 1 dono, automação própria, CMS sem registro nem papéis | Auth forte na borda + anti-brute-force na conta única, sessão `HttpOnly`/CSRF, zero RCE/SQLi/SSRF, segredos fora do git, portas de banco fechadas no Docker (`127.0.0.1`), proteção localhost | **RBAC / papéis**, **BOLA/IDOR cross-user**, **isolamento multi-tenant (`tenant_id`/RLS)**, aprovação em duas pontas, fluxos self-service de exclusão de conta |
| **A2 — Multi-usuário Single-Tenant** | E-commerce próprio, comunidade, portal B2C, sistema interno de 1 única empresa | Auth + sessão/revogação, **BOLA/IDOR (`user_id`)**, separação de papéis existentes (`user` vs `admin`), anti-mass-assignment, LGPD | **`tenant_id` / `organization_id`**, PostgreSQL RLS multi-empresa, prefixo de tenant em Redis/S3 |
| **A3 — SaaS Multi-Tenant (B2B / Multi-organização)** | ERP/CRM SaaS, plataforma multi-escritório, hub multi-empresa | **Régua completa:** `tenant_id` derivado da sessão em 100% das queries/FKs/cache/filas/S3/RAG, RLS como defesa em profundidade, RBAC por tenant, trilha de auditoria por organização | Nada é dispensado a priori |

### Eixo B — Nível de Criticidade de Dados e Operações

| Nível | O que o sistema manipula | Postura proporcional esperada | Overengineering proibido (não peça!) |
|---|---|---|---|
| **C1 — Baixo** | Sem PII sensível e sem dinheiro (hobby, catálogo, jogo casual offline/simples, ferramenta dev local) | `.env` fora do git (`chmod 600`), HTTPS, Argon2/bcrypt, queries parametrizadas, backups básicos | KMS/HashiCorp Vault, HSM, SIEM 24/7, rotação complexa de chaves de cifra de banco, antivírus dedicado |
| **C2 — Médio** | PII comum (nome, e-mail, telefone, CPF cadastral), pedidos comerciais padrão, uploads privados | Controles C1 + rate limit por conta/IP, redaction de PII em logs, buckets privados, headers completos, adequação LGPD prática | Hardware attestation, DPoP/mTLS para clientes comuns, arquitetura Dual-LLM pesada onde não há tools sensíveis |
| **C3 — Alto** | Saldo/carteira/pagamentos, jurídico/saúde/prontuário, ponto eletrônico legal, chaves de API/cloud de clientes, agentes com ações destrutivas | Controles C2 + atomicidade estrita (`FOR UPDATE`/idempotência), cifra autenticada (`AES-256-GCM`) para segredos/campos críticos em repouso, *step-up auth* em ações críticas, detecção de anomalias/alertas ativos e honeytokens | — |

### Eixo C — Superfícies Especiais (ative apenas se existirem no alvo)

- **Serviço Localhost / CLI / Gateway Self-Hosted:**
  - *Risco real:* dar bind em `0.0.0.0` (expondo na rede Wi-Fi/LAN inteira) em vez de `127.0.0.1`; e
    aceitar requisições HTTP em `http://localhost:PORTA` sem token/validação de `Host` e `Origin` —
    qualquer página maliciosa aberta no navegador do usuário dispara **CSRF local ou DNS Rebinding**
    contra `localhost` e executa comandos na máquina!
- **Cliente Não-Confiável (App Mobile, Desktop, Jogo, Coletor de Ponto):**
  - *Risco real:* confiar no relógio do dispositivo (`timestamp` enviado pelo celular), em coordenada
    GPS crua sem análise/assinatura, em cálculo de pontuação/preço no cliente, ou em booleano
    `{ "biometriaValidada": true }` enviado pelo app (o servidor deve validar desafio criptográfico
    WebAuthn/Keystore/App Attest, nunca um `true` no JSON!); embutir chave privada de servidor dentro
    do APK/IPA/Electron.
- **Modo Pré-Código / Revisão de Spec (`SPEC.md`, RFC, fluxograma):**
  - Quando o alvo ainda é documento de especificação (sem código), `arquivo:linha` aponta para a
    seção da spec. Audite **decisões de design**: onde nasce `tenant_id`, como evita TOCTOU em saldo,
    como valida webhook, se um fluxo de IA viola a Trifecta Letal e quais invariantes os testes de
    aceitação deverão cobrir.

---

## 2. Gate Obrigatório Anti-Falso-Positivo (`fp-check`)

Inspirado nos fluxos `fp-check` e `insecure-defaults` (Trail of Bits) e na reavaliação da Anthropic:
**antes de incluir qualquer `FAIL` ou `WARN` no relatório, tente ativamente refutar o seu próprio
achado respondendo a estas 5 perguntas:**

1. **Cabe no perfil arquitetural?** Se o projeto é `A1 (mono-usuário)` e o achado cobra RBAC ou
   `tenant_id`, **descarte imediatamente (`N/A`)**.
2. **Já está protegido um nível acima ou abaixo?** Você leu o `app.ts`/`bootstrap`, o middleware do
   grupo de rotas, o global scope do ORM, ou o arquivo `nginx.conf`/`traefik`/`cloudflare` do próprio
   repositório antes de dizer que falta auth, rate limit ou header?
3. **É *Insecure Default* real ou *Fail-Safe Crash*?**
   - `process.env.JWT_SECRET || "segredo123"` → **É ACHADO CRÍTICO (`FAIL`)** (*insecure default*: sobe
     em produção com chave conhecida se esquecerem a env).
   - `const secret = process.env.JWT_SECRET; if (!secret) throw new Error("Missing JWT_SECRET");` →
     **É `PASS`** (*fail-safe*: trava no boot e recusa subir inseguro).
   - Default `localhost` apenas em `.env.example` ou `docker-compose.dev.yml` claramente separado de
     produção → **não é vazamento de credencial**.
4. **O atacante controla mesmo a entrada até o sink?** Uma string interpolada em `DB::raw("COUNT(*)")`
   composta 100% por constantes literais do próprio código **não é SQL Injection**.
5. **O impacto é real neste contexto?** Se não conseguir escrever um cenário concreto de exploração
   em 2 frases sem inventar premissas falsas sobre o código, rebaixe ou descarte.

---

## 3. O que NÃO é achado (catálogo de falsos positivos proibidos)

Nunca reporte os itens abaixo como vulnerabilidade, salvo prova concreta de má configuração associada:

- **Ausência de RBAC em sistema mono-usuário** ou **ausência de `tenant_id` em sistema single-tenant**.
- **Identificadores e chaves públicas por design no frontend:** Stripe Publishable Key (`pk_live_*` /
  `pk_test_*`), PostHog/GA project key, Sentry DSN público, Firebase Web `apiKey` **desde que** as
  Security Rules estejam restritas, ou Supabase `ANON_KEY` **desde que** todas as tabelas expostas no
  schema público tenham **RLS habilitado e políticas restritivas** (se houver tabela sem RLS com
  `ANON_KEY` exposta, aí sim o achado é **falta de RLS**, não "vazamento da anon key").
- **Ausência de token anti-CSRF em API que autentica exclusivamente por header `Authorization: Bearer`**
  (sem cookies de sessão e com CORS restrito) — o navegador não anexa header `Authorization`
  automaticamente em requisições cross-site.
- **Tagged templates parametrizados de ORMs modernos:** `` prisma.$queryRaw`SELECT * FROM t WHERE id = ${id}` ``
  e `` sql`SELECT * FROM t WHERE id = ${id}` `` (Drizzle / Postgres.js / Slonik) enviam parâmetros
  ligados seguros; **não** os confunda com `$queryRawUnsafe("... " + id)`.
- **Arquivos de teste e fixtures locais:** senhas fictícias como `"senha123"` em `*.test.ts` / `seed.dev`
  que comprovadamente nunca rodam nem criam contas em produção.
- **Exigir ferramentas enterprise caras (Vault, WAF pago, SIEM externo, antivírus dedicado)** quando
  controles nativos simples (`.env` restrito fora do repo, `ufw` + bind `127.0.0.1`, logs estruturados
  com alerta leve) já atendem plenamente ao nível `C1/C2` do projeto.
