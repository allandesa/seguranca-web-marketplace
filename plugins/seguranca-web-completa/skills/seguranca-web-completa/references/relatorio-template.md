# Template do relatório de auditoria de segurança

Use esta estrutura como entregável do **Passo 5**. Cada item precisa ser rastreável (`arquivo:linha`)
e honesto quanto à cobertura e à confiança. Nunca escreva "o sistema está seguro" — declare o escopo
verificado e o risco residual.

---

## 1. Escopo, perfil de complexidade e cobertura (vem sempre primeiro)

- **Alvo:** [aplicação / serviço / módulo / spec e ambiente]
- **Perfil de complexidade calibrado:** [ex.: `A1 Mono-usuário` · `C2 Médio (PII)` · `VPS Docker` — listar controles marcados como `N/A` por porte, ex.: RBAC e multi-tenant dispensados]
- **Stack identificada:** [linguagem/framework, banco/ORM, auth, multi-tenancy, servidor/cloud]
- **Modo e rodada:** [rodada única | rodada X de Y — nome da classe]
- **Dados sensíveis mapeados:** [PII, credenciais, financeiro, saúde, tokens — onde entram e repousam]
- **Baseline pretendido na rodada:** ["O padrão esperado para esta classe é ..."]
- **O que foi auditado:** [arquivos/módulos/rotas/classes efetivamente inspecionados]
- **O que NÃO foi coberto:** [partes fora do escopo ou inacessíveis e o motivo]
- **Método:** [estático READ-ONLY | estático + teste ativo autorizado]

> **Declaração padrão (quando não houver achados numa classe):** *"Não foram encontradas falhas nas
> classes [X, Y] dentro do escopo auditado. As classes/módulos [W] não foram cobertos ou dependem de
> configuração externa e permanecem sem veredito."*

---

## 2. Inventário exaustivo (todos os pontos da classe, sem amostragem)

Para rotas, Server Actions, webhooks, resolvers ou pontos de entrada da rodada:

| Método / Tipo | Path / Operação | Arquivo:linha | Handler | Semáforo | Status |
|---|---|---|---|---|---|
| GET | `/api/pedidos/:id` | `src/routes/pedidos.ts:42` | `buscarPedido` | 🔴 | `FAIL` |
| POST | `atualizarPerfil` (`'use server'`) | `app/perfil/actions.ts:18` | `atualizarPerfil` | 🟢 | `PASS` |
| POST | `/webhooks/pagamento` | `src/webhooks/pag.ts:11` | `receberEvento` | 🟠 | `FAIL` |

- **Superfície dinâmica sinalizada:** [listar rotas geradas por glob/spread, SQL dinâmico ou configs externas fora do repositório].
- Para itens `🟢 PASS` em tabelas longas, agrupe o trecho de evidência comum do middleware/helper se
  for idêntico e cite `arquivo:linha` onde cada rota o herda comprovadamente.

---

## 3. Tabela-resumo dos achados

| # | Achado | Classe (OWASP 2025 / API / GenAI) | Semáforo | Status | Severidade | Confiança |
|---|---|---|---|---|---|---|
| 1 | BOLA cross-tenant em `/api/pedidos/:id` | A01 / API1 (BOLA) | 🔴 | `FAIL` | Crítica | `CONFIRMADO` |
| 2 | Webhook aceita evento sem checar replay/timestamp | A06 / A08 | 🟠 | `FAIL` | Alta | `CONFIRMADO` |
| 3 | Rate limit ausente no código (possível regra no proxy) | A07 | 🟡 | `WARN` | Média | `SUSPEITO` |

**Contagem do inventário:** 🔴 `X` | 🟠 `X` | 🟡 `X` | 🟢 `X` | ⚪ `X` (`N-V`).

---

## 4. Achados detalhados (ordenados por raio de dano, crítico primeiro)

Para cada `FAIL` e `WARN`:

### [#] Título objetivo do achado — [Severidade] — [Confiança: CONFIRMADO | SUSPEITO]
- **Onde:** `arquivo:linha` + rota/função/configuração exata.
- **Evidência:** trecho real do código (para segredo exposto: citar **apenas** `arquivo:linha` e o tipo da credencial, **nunca** o valor).
- **O que está errado:** explicação técnica direta da falha em relação ao baseline.
- **Cenário de exploração e impacto:** quem consegue alcançar (público / usuário comum / outro tenant / admin), passo a passo do ataque e o dano concreto no negócio/dados.
- **Direção da correção:** o padrão arquitetural que resolve em uma frase + ponteiro para a referência e seção exata (`references/fix-acesso-auth.md`, `references/fix-logica-api-webhooks.md`, `references/fix-injecao.md`, `references/fix-upload-arquivos.md`, `references/fix-cripto-config.md`, `references/ia-prompt-injection.md` ou config de infra). **Não escreva o patch no relatório.**

---

## 5. Score da rodada / auditoria

- **Itens avaliados:** `X`
- **`PASS` (🟢):** `X` | **`FAIL` (🔴/🟠):** `X` | **`WARN` (🟠/🟡):** `X` | **`N-V` (⚪):** `X` | **`N/A`:** `X`
- **Cobertura real:** `X%` das classes/módulos aplicáveis ao alvo.

---

## 6. Ordem priorizada de correção

Lista numerada por **alcance do atacante × impacto × facilidade de exploração** (primeiro falhas
públicas e quebras cross-tenant, depois área autenticada comum, depois endurecimento de postura):

1. `[Crítica — Público]` ... → ver `references/fix-...`
2. `[Crítica — Cross-tenant]` ... → ver `references/fix-...`
3. `[Alta — Autenticado]` ... → ver `references/fix-...`

---

## 7. Risco residual

Declaração transparente do que continuará exposto mesmo após corrigir o código (ex.: runtime/legado
em EOL compensado por WAF, limites inerentes de LLMs mesmo fora da trifecta, controles de borda fora
do repositório) e quais controles compensatórios contêm o raio de explosão.

---

## 8. Conformidade e impacto regulatório (LGPD / SaaS)

Quando o alvo trata dados pessoais ou atende clientes corporativos:
- **LGPD:** amarrar achados de acesso indevido, vazamento cross-tenant, falta de criptografia/log ou
  retenção indevida ao risco de incidente comunicável à ANPD e aos titulares.
- **SOC 2 / ISO 27001 (se aplicável):** apontar impactos em controle de acesso, rastreabilidade de
  auditoria, gestão de mudanças/segredos e segregação de ambientes.

---

## Parada obrigatória

Encerre o relatório perguntando se o usuário deseja revisar os achados, avançar para a próxima
rodada ou autorizar o **Modo Correção** para itens específicos. Não aplique alterações por conta
própria.
