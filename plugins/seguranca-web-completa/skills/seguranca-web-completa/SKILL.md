---
name: seguranca-web-completa
description: >
  Auditoria completa de segurança e hardening de aplicação web, API e SaaS multi-tenant, agnóstica
  de stack (PHP/ASP Classic/Zend/Laravel, Node/Bun/Next.js, Python, Go, .NET, Java). Cobre OWASP
  Top 10:2025, OWASP API Security Top 10 e LGPD: controle de acesso, BOLA/IDOR, isolamento
  multi-tenant, OAuth2/OIDC/SSO e Open Redirect, lógica de negócio e race conditions (TOCTOU),
  webhooks (HMAC/replay), GraphQL/WebSockets/Server Actions/RSC, injeção (SQL/NoSQL/comando/LDAP/
  SSTI/CRLF), desserialização insegura, XXE, XSS, SSRF (DNS rebinding/IPv6), upload/Zip Slip/
  symlink/permissões, criptografia, segredos, buckets cloud, cache deception, headers, logging e
  alertas, supply chain/CI-CD/containers e IA/LLM/MCP/RAG. Opera READ-ONLY por padrão com
  inventário exaustivo e evidência arquivo:linha; só escreve correções sob pedido explícito. Use
  SEMPRE em pedidos de auditoria completa de segurança, pentest, varredura OWASP, "é seguro?",
  avaliação pré-produção ou hardening. Para revisão rápida de PR/diff use revisao-seguranca-pr (ou
  checklist.md); para mergulho dedicado em IA/MCP/RAG use seguranca-ia-agentes; para CI/CD,
  containers e dependências use seguranca-supply-chain-cicd.
---

# Segurança Web — Auditoria Completa

## O que esta skill é

A skill central de auditoria e hardening do pacote. Ela diagnostica todas as classes de falha de uma
aplicação web, API ou SaaS multi-tenant — do código ao servidor — e, quando pedido, aplica a
correção com testes de regressão.

Funciona de forma **autossuficiente** e também coordena as skills irmãs do mesmo plugin quando o
escopo pede especialização rápida:
- Revisão enxuta de PR, diff ou feature em construção → `checklist.md` (ou skill `revisao-seguranca-pr`).
- Arquitetura profunda de agentes, MCP, RAG e LLMs → skill `seguranca-ia-agentes`.
- Pipelines CI/CD (GitHub Actions/GitLab), Docker/Compose e supply chain → skill `seguranca-supply-chain-cicd`.

Dois modos na auditoria completa, sendo o diagnóstico sempre o padrão:

- **Modo AUDITORIA (padrão, READ-ONLY):** mapeia e classifica falhas com evidência rastreada.
  Não toca em arquivo, não sobe servidor, não escreve correção.
- **Modo CORREÇÃO (só sob pedido explícito):** entra apenas quando o usuário disser claramente
  "corrija", "implemente o fix", "aplique o hardening". Enquanto ele não pedir, achou falha =
  descreve a falha, não escreve o conserto.

## Princípios não negociáveis

1. **Evidência ou nada.** Todo achado aponta `arquivo:linha` + o trecho que prova. Toda afirmação
   de "protegido" cola o código que protege. Sem evidência rastreada = **⚪ NÃO VERIFICADO (`N-V`)**,
   nunca "OK". Vale nos dois sentidos: não afirme falha sem localizar, nem segurança sem colar a
   defesa.
   **Exceção obrigatória:** para segredo/credencial exposta, a evidência é `arquivo:linha` + o
   **tipo** da credencial (ex.: "chave privada Stripe", "senha do Postgres") — **nunca o valor em
   si**. Colar o segredo no relatório cria um segundo vazamento.

2. **Ausência de prova não é prova de segurança.** Não achar a falha pode ser ausência dela — ou
   falta de cobertura. Declare a cobertura real. Nenhuma auditoria autoriza dizer "o sistema está
   seguro".

3. **Severidade = probabilidade × impacto × alcance.** A mesma falha é crítica numa rota pública e
   média atrás de auth administrativa real. Contextualize pelo alcance do atacante, pelo isolamento
   entre tenants e pela sensibilidade do dado — nunca pela gravidade teórica isolada.

4. **Diagnóstico e correção não se misturam.** Auditar e consertar na mesma passada é revisar o
   próprio PR: o viés esconde o furo. Diagnostica com evidência; corrige depois, se pedido.

## Fluxo de trabalho

### Passo 0 — Definir modo e escopo (pergunte no início)

No começo de cada auditoria completa, estabeleça:
- **Rodada única ou por rodadas?** Alvo grande audita-se por classe (até 7 rodadas), com relatório
  e parada entre elas — fatiar evita varredura rasa. Alvo pequeno cabe numa rodada. Ver
  `references/procedimento-auditoria.md`.
- **Escopo:** quais módulos/serviços entram e quais ficam de fora.

Confirme explicitamente a trava `READ-ONLY` ao usuário antes de iniciar (ou delegue a varredura ao
subagente `auditor-seguranca`, que já nasce sem ferramentas de escrita).

### Passo 1 — Reconhecimento, Perfil de Complexidade e Baseline

Rode primeiro `node <caminho-do-plugin>/scripts/preflight-seguranca.mjs <alvo>` (quando Node estiver
disponível) para obter em segundos o raio-X determinístico da stack e dos sinks sem gastar contexto.
Em seguida, aplique **`references/calibracao-complexidade-e-fp.md`**:
1. **Classifique o Perfil de Complexidade do projeto** em **Identidade/Tenancy** (`A0 Sem conta` /
   `A1 Mono-usuário` / `A2 Multi-usuário single-tenant` / `A3 SaaS Multi-tenant`), **Criticidade**
   (`C1 Baixa` / `C2 Média-PII` / `C3 Alta-Financeiro/Saúde/Jurídico/Infra`) e **Superfícies
   especiais** (Localhost/Self-Hosted, App Mobile/Jogo/Ponto, ou Spec pré-código).
2. **Desligue (`N/A`) tudo o que for desproporcional ao porte:** ex.: não cobre RBAC nem IDOR entre
   usuários num sistema `A1 Mono-usuário`; não cobre `tenant_id`/RLS num sistema `A2 Single-tenant`;
   não peça KMS/Vault num projeto `C1/C2` simples.
3. **Mapeie dados sensíveis e fronteiras de confiança** (*audit-context-building*): o que cada camada
   assume como já validado e por onde PII/dinheiro/chaves circulam.
4. **Documente o baseline pretendido da rodada em uma frase** ("O padrão de auth deste sistema é X").

### Passo 2 — Inventário exaustivo

Liste **todos** os pontos da classe, sem amostragem, apoiando-se nos padrões determinísticos de
busca (`rg`/grep) de `references/procedimento-auditoria.md` (seção 6). Para rotas/actions: tabela
`Método/Tipo | Path/Action | Arquivo:linha | Handler`. Sinalize o que é montado dinamicamente
(rotas geradas em runtime, SQL dinâmico, includes variáveis) — o que escapa do inventário estático
já é risco.

### Passo 3 — Auditar por classe (rastrear proteção real + colar evidência)

Para cada item do inventário, rastreie a cadeia real que executa antes do ponto sensível e cole o
trecho. Classifique pelo semáforo e rotule a confiança conforme a referência da classe:

| Classe (OWASP Web 2025 / API / GenAI) | Referência de diagnóstico |
|---|---|
| Auth, autorização, BOLA/IDOR, multi-tenant, RBAC, OAuth2/OIDC, sessão, JWT, BOPLA (A01, A07) | `references/diag-controle-acesso.md` |
| Lógica de negócio, race conditions (TOCTOU), fail-open, webhooks, GraphQL, WS, Server Actions/RSC (A06, A10) | `references/diag-logica-api-webhooks.md` |
| Injeção SQL/NoSQL/comando/LDAP/SSTI/CRLF, desserialização, XXE, XSS, SSRF, prototype pollution (A01, A05, A08) | `references/diag-injecao.md` |
| Upload, Zip Slip/Zip Bomb, path traversal, symlinks, permissões de pasta/arquivo, LFI/RFI (A01, A02, A05) | `references/diag-upload-arquivos.md` |
| Cripto, segredos, buckets cloud, cache deception, CORS, headers, erros, logging/alerta, deps (A02, A03, A04, A09) | `references/diag-cripto-config.md` |
| Prompt injection, agentes, MCP (tool poisoning), RAG cross-tenant, consumo/DoW (OWASP LLM/Agentic/MCP) | `references/ia-prompt-injection.md` (e skill `seguranca-ia-agentes`) |
| Brute force moderno (proxies residenciais), infostealers (roubo de sessão/LLMJacking) e hackers com IA (XBOW/oráculos/honeytokens) | skill `defesa-ataques-modernos-ia` |
| Pipelines CI/CD, GitHub Actions (incluindo IA no CI), lockfiles, scripts de pacote, Docker/Compose (A03 Supply Chain) | skill `seguranca-supply-chain-cicd` |

Antes de fechar os achados do Passo 3, passe **todo candidato a `FAIL`/`WARN` pelo Gate Anti-Falso-Positivo
(`fp-check`)** de `references/calibracao-complexidade-e-fp.md` (seções 2 e 3).

### Passo 4 — Teste ativo (opcional, só com autorização explícita)

Para confirmar explorabilidade (promover `🟡 WARN / SUSPEITO` a `🔴 FAIL / CONFIRMADO`), siga
`references/pentest-plano.md`. Respeite a fronteira ética: só alvo próprio ou com autorização por
escrito, e peça **"sim" explícito** ao usuário antes de disparar qualquer requisição contra o alvo,
pois teste ativo sai do modo passivo.

### Passo 5 — Relatório e parada obrigatória

Entregue o relatório seguindo `references/relatorio-template.md`: escopo honesto, inventário
completo, tabela-resumo, achados detalhados por raio de dano, score, ordem de correção, risco
residual e LGPD. **Ao terminar a rodada, pare e aguarde revisão.** Nunca emende com código de
correção.

### Passo 6 — Correção + testes de regressão (SÓ quando pedido explicitamente)

Somente após pedido explícito do usuário, saia do `READ-ONLY` e aplique a referência `fix-*`
correspondente, incluindo os **testes automatizados de regressão obrigatórios** do final de cada
arquivo `fix-*`:

| Classe a corrigir | Referência de correção |
|---|---|
| Auth, IDOR, multi-tenant, RBAC, OAuth2/OIDC, sessão, JWT, rate limit, DTO de saída | `references/fix-acesso-auth.md` |
| Race conditions (TOCTOU), negócio, fail-closed, webhooks HMAC, GraphQL, WS, Server Actions/RSC | `references/fix-logica-api-webhooks.md` |
| SQLi, NoSQLi, XSS, comando, SSRF (anti-DNS-rebinding), desserialização, XXE, prototype pollution | `references/fix-injecao.md` |
| Upload, anti-Zip-Slip, EXIF, path traversal (`realpath`), permissões de pasta/servidor | `references/fix-upload-arquivos.md` |
| Cripto, segredos, buckets cloud, cache headers, HTTP headers, CORS, erros, logging/alerta, LGPD | `references/fix-cripto-config.md` |
| Prompt injection, trifecta, Dual-LLM, MCP, RAG, limites de consumo | `references/ia-prompt-injection.md` (e skill `seguranca-ia-agentes`) |

## Semáforo, status e calibração de confiança

Cada item auditado recebe um **Semáforo/Status**; cada achado (`FAIL`/`WARN`) recebe uma **Confiança**:

- **Semáforo e Status:**
  - 🔴 **SEM PROTEÇÃO (`FAIL`)** — controle ausente em operação sensível.
  - 🟠 **PARCIAL (`FAIL` ou `WARN`)** — tem uma camada, mas falta outra crítica (ex.: autentica mas não isola tenant/posse).
  - 🟡 **SUSPEITO (`WARN`)** — padrão inseguro localizado, exploração ponta a ponta não confirmada.
  - 🟢 **PROTEGIDA (`PASS`)** — controle presente e comprovado com trecho colado.
  - ⚪ **NÃO VERIFICADO (`N-V`)** — sem acesso ao código/configuração real; nunca assuma `🟢 PASS`. (`N/A` aplica-se apenas a classes inexistentes no alvo, ex.: GraphQL num sistema sem GraphQL.)
- **Confiança (para achados 🔴/🟠/🟡):**
  - **CONFIRMADO:** cadeia inteira rastreada com evidência e caminho claro de exploração.
  - **SUSPEITO:** indício concreto no código, pendente de confirmação dinâmica ou de contexto externo.
- **Proibido escrever "o sistema está seguro".** Escreva: *"Não foram encontradas falhas nas classes X, Y, Z dentro do escopo auditado; as classes/módulos W permanecem sem veredito."*

## Antipadrões a apontar sempre

- Controle de acesso ou validação só no frontend — o backend é a única fronteira real.
- Receber `tenant_id` / `organization_id` / `user_id` do `body` ou da query string em vez de derivá-lo da sessão autenticada no servidor.
- Função `'use server'` (Server Action) tratada como função privada — ela é um endpoint POST público.
- `SELECT` seguido de `if` e `UPDATE` separado para saldo/cupom/estoque sem lock nem update condicional atômico (TOCTOU).
- Bloco `catch` que loga o erro e deixa a requisição seguir (*fail-open*).
- Tratar ORM como imunidade a SQLi (`whereRaw`, `DB::raw`, `$queryRawUnsafe` injetam igual).
- Blocklist de extensão/Content-Type em upload, ou `path.resolve` sem `realpath` contra symlinks.
- "Usamos UUID, então não tem IDOR" — UUID reduz enumeração; a defesa é checar posse/tenant no servidor.
- "Está atrás de login, é seguro" — BOLA/IDOR, escalação vertical e vazamento cross-tenant moram exatamente na área logada.
- Webhook ou endpoint de automação "aberto porque é interno" — precisa de HMAC sobre `rawBody` + anti-replay ou credencial forte.
- Segredo no git "porque o repositório é privado" — esteve no histórico, está comprometido: rotacione.
- SHA-256+salt para senha (use Argon2id/bcrypt/scrypt) ou criptografia/auth caseira no lugar de biblioteca consolidada.
- Afirmar segurança sem colar o trecho que protege.

## Arquivos desta skill

- Pré-varredura determinística (CLI read-only): `../../scripts/preflight-seguranca.mjs`
- Revisão rápida de PR/bot: `checklist.md`
- Calibração de complexidade e anti-falso-positivo (`fp-check`): `references/calibracao-complexidade-e-fp.md`
- Playbooks de armadilhas por stack (Supabase, Laravel/Livewire, Next.js/Prisma, ASP Classic): `references/playbooks-stacks.md`
- Procedimento e padrões `rg`/grep: `references/procedimento-auditoria.md`
- Diagnóstico: `references/diag-controle-acesso.md`, `references/diag-logica-api-webhooks.md`, `references/diag-injecao.md`, `references/diag-upload-arquivos.md`, `references/diag-cripto-config.md`, `references/ia-prompt-injection.md`
- Teste ativo e relatório: `references/pentest-plano.md`, `references/relatorio-template.md`
- Correção e regressão: `references/fix-acesso-auth.md`, `references/fix-logica-api-webhooks.md`, `references/fix-injecao.md`, `references/fix-upload-arquivos.md`, `references/fix-cripto-config.md`
