# allan-skills

Skills e plugins do Allan Carvalho.

```
/plugin marketplace add allandesa/seguranca-web-marketplace
/plugin install seguranca-web-completa@allan-skills
/plugin install revisao-banco@allan-skills
```

| Plugin | Skills / Agentes | Para quê |
|---|---|---|
| `seguranca-web-completa` (v2.0.0) | `seguranca-web-completa`, `revisao-seguranca-pr`, `seguranca-ia-agentes`, `seguranca-supply-chain-cicd` + agente `auditor-seguranca` | Auditoria completa e hardening web/API/SaaS (OWASP 2025, BOLA/multi-tenant, OAuth, TOCTOU, webhooks HMAC, GraphQL/WS/Server Actions, injeção/desserialização/SSRF, upload/Zip Slip/symlinks, nuvem/cache, LGPD), revisão cirúrgica de PR/diff, segurança de IA/agentes/MCP/RAG e supply chain/CI-CD/Docker. Read-only por padrão |
| `revisao-banco` | `revisao-queries`, `plano-de-execucao` | Revisão de queries no código (leitura sem teto, combo de cadastro inteiro, subquery por linha, N+1, índice, escrita em massa, migration) e medição no banco (EXPLAIN, pg_stat_statements, slow log) |

Ambos os plugins trazem `checklist.md` (`seguranca-web-completa/checklist.md` e `revisao-queries/checklist.md`), a versão curta só com bloqueadores para revisor automático de PR e CI.
