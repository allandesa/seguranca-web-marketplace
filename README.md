# allan-skills — Segurança de Aplicações & Revisão de Banco para Claude Code

Marketplace aberto de plugins e skills criado por **Allan Carvalho** para uso próprio e compartilhado
com a comunidade dev — agnóstico de linguagem/framework (Node/Next.js/NestJS, Python/FastAPI/Django,
PHP/Laravel, Go, C#/.NET, Java/Spring, Supabase/Firebase, Mobile e Docker/CI-CD) e compatível com
**Windows, macOS e Linux**.

## Instalação rápida (2 comandos no Claude Code)

```text
/plugin marketplace add allandesa/seguranca-web-marketplace
/plugin install seguranca-web-completa@allan-skills
/plugin install revisao-banco@allan-skills
```

Para atualizar quando saírem melhorias novas:
```text
/plugin marketplace update allan-skills
/plugin update seguranca-web-completa@allan-skills
/plugin update revisao-banco@allan-skills
```

---

## O que vem em cada plugin

### 1. `seguranca-web-completa` (`v2.1.0`)

Suíte completa de AppSec que **calibra automaticamente a exigência pelo porte real do projeto** — não
cobra RBAC nem IDOR entre usuários num app mono-usuário, não cobra `tenant_id` em sistema
single-tenant e aplica o gate anti-falso-positivo (`fp-check`) antes de reportar qualquer falha.
Opera **READ-ONLY por padrão** (só diagnostica com `arquivo:linha`; só edita código quando você pede).

| Componente | Nome | O que faz |
|---|---|---|
| **Skill** | `seguranca-web-completa` | Auditoria completa em rodadas (OWASP Top 10:2025, API Security, BOLA/multi-tenant, OAuth, TOCTOU/race conditions, webhooks HMAC, GraphQL/WS/Server Actions, injeção/desserialização/SSRF, upload/Zip Slip/symlinks, nuvem/cache, LGPD) + playbooks por stack + modo correção com testes de regressão |
| **Skill** | `revisao-seguranca-pr` | Revisão cirúrgica e rápida de `git diff`, PRs e desenho de novas features sem burocracia (`[BLOQUEIA]` / `[ATENÇÃO]`) |
| **Skill** | `defesa-ataques-modernos-ia` | Defesa contra **brute force distribuído (proxies residenciais)**, **infostealers / roubo de sessão pós-MFA / LLMJacking**, **agentes ofensivos de IA (estilo XBOW, oráculos, velocidade semântica, honeytokens)**, bypass de middleware/Cloudflare, fraudes Pix/SMS pumping e backups imutáveis |
| **Skill** | `seguranca-ia-agentes` | Arquitetura e red-team de LLMs, agentes autônomos, servidores **MCP** (Tool Poisoning / Rug Pulls) e **RAG** multi-tenant (Trifecta Letal, Dual-LLM, taint tracking, Denial-of-Wallet) |
| **Skill** | `seguranca-supply-chain-cicd` | **OWASP A03:2025**: GitHub Actions / GitLab CI (expression injection, `pull_request_target`, SHA pinning, agentes de IA no CI), lockfiles/pacotes e `Dockerfile` / `docker-compose.yml` (portas `0.0.0.0` furando `ufw`) |
| **Agente** | `auditor-seguranca` | Subagente estritamente `READ-ONLY` por trava mecânica de ferramentas (`Read`, `Grep`, `Glob`) |
| **Hook** | `hooks/hooks.json` (`guard-edicao.mjs`) | Guardrail automático em Node puro: bloqueia antes de salvar segredos em `NEXT_PUBLIC_*`/`VITE_*`, chaves privadas hardcoded no código e shell injection em GitHub Actions (desativável com `SEGURANCA_GUARD_OFF=1`) |
| **Script** | `scripts/preflight-seguranca.mjs` | Raio-X estático em ~1s (zero dependências, read-only, mascara segredos) que detecta porte/stack e lista hotspots `arquivo:linha` |
| **Checklist** | `checklist.md` | Versão enxuta só com os bloqueadores objetivos para bots de PR e CI |

### 2. `revisao-banco` (`v1.0.0`)

| Componente | Nome | O que faz |
|---|---|---|
| **Skill** | `revisao-queries` | Acha no código queries que quebram quando a tabela cresce: leitura sem teto, combo de cadastro inteiro, subquery por linha, N+1, predicado sem índice, escrita em massa e migration que trava tabela (traz `checklist.md` para bot de PR) |
| **Skill** | `plano-de-execucao` | Lê `EXPLAIN / EXPLAIN ANALYZE`, `pg_stat_statements`, slow query log e Query Store para medir custo real e propor índices sem chute |

---

## Exemplos práticos de como chamar

- **Auditoria do projeto inteiro (calibrada pelo porte):**
  > *"Faça uma auditoria de segurança por rodadas neste projeto."*
- **Revisar a branch / PR atual antes de abrir merge:**
  > *"Revise a segurança do diff da minha branch atual contra a main."*
- **Blindar contra ataques automatizados, brute force moderno e bots de IA:**
  > *"Analise nosso fluxo de login, sessão, webhooks e APIs contra brute force residencial, roubo de sessão e agentes de IA."*
- **Projetar ou auditar feature com IA / Agente / MCP / RAG:**
  > *"Audite a arquitetura do nosso agente e das tools MCP contra prompt injection e vazamento entre clientes."*
- **Revisar deploy, Docker e GitHub Actions:**
  > *"Revise a segurança do nosso Dockerfile, docker-compose e workflows de CI/CD."*
