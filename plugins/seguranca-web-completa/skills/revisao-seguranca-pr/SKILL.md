---
name: revisao-seguranca-pr
description: >
  Revisão rápida e cirúrgica de segurança em Pull Requests, git diffs, commits e desenho de novas
  features — sem fricção de auditoria global. Analisa apenas o código alterado e seus chamadores
  diretos em busca do que vaza dados ou quebra produção: BOLA/IDOR, vazamento multi-tenant, Server
  Actions/rotas sem auth, SQLi/XSS/SSRF/comando, upload/Zip Slip/path traversal, race conditions
  (TOCTOU), webhooks sem HMAC/anti-replay, fail-open em catch, segredos vazados no código ou bundle
  front, CI/CD injection e brechas em features de IA/RAG/MCP. Opera READ-ONLY. Use SEMPRE ao revisar
  PR, diff, branch, commit ou ao validar rapidamente o desenho/implementação de uma feature nova
  que recebe input, expõe endpoint, faz upload, integra webhook ou chama LLM.
---

# Revisão de Segurança de PR e Feature

## O que esta skill faz

Diferente da skill `seguranca-web-completa` (que faz inventário exaustivo da aplicação inteira em
rodadas), esta skill audita **exclusivamente o `diff` / feature em foco** e a vizinhança imediata
(middlewares da rota tocada, callers e schema usado). Zero perguntas burocráticas de abertura: leia o
diff, confira a cadeia real dos arquivos tocados e aponte apenas defeitos concretos com evidência.

Opera em **READ-ONLY**: não edita código a menos que o usuário peça explicitamente "corrija".

## Regras de ouro

1. **Evidência na linha exata.** Todo apontamento traz `arquivo:linha` + o trecho real. Sem trecho,
   não aponte. Para segredos expostos, cite `arquivo:linha` + tipo da credencial, **nunca o valor**.
2. **Siga um passo além do diff.** Se o PR cria `POST /faturas/:id/pagar`, abra o arquivo de rotas e
   o middleware para confirmar se auth, papel e `tenant_id` realmente rodam antes do handler — não
   adivinhe pelo nome.
3. **Calibre pelo porte e passe no `fp-check`.** Consulte `../seguranca-web-completa/references/calibracao-complexidade-e-fp.md`:
   nunca cobre RBAC em sistema mono-usuário, `tenant_id` em sistema single-tenant, CSRF em API Bearer
   sem cookie, nem confunda chave pública (`pk_live_`, `ANON_KEY` com RLS ativo) ou tagged template
   parametrizado (`` $queryRaw`...` ``) com vulnerabilidade. Refute o próprio achado antes de reportar.
4. **Foco no que bloqueia produção, não em barulho teórico.** Não peça refatoração cosmética nem
   ferramentas enterprise desproporcionais ao projeto.

## Fluxo rápido (4 passos)

1. **Obter o escopo:** leia o `git diff` (ou os arquivos da feature indicados pelo usuário).
2. **Mapear superfícies tocadas no diff:**
   - Nova rota HTTP, Server Action (`'use server'`), resolver GraphQL ou evento WebSocket?
   - Query/mutação em banco, cache, fila ou busca vetorial RAG?
   - Leitura de arquivo, upload, descompactação ou geração de Presigned URL?
   - Chamada HTTP externa (`fetch`/`axios`), gerador de PDF ou redirect dinâmico?
   - Operação financeira/saldo/cupom/estoque ou recebimento de webhook?
   - Variável de ambiente nova, `.github/workflows`, `Dockerfile`/`docker-compose.yml` ou prompt/tool de IA?
3. **Checar contra os bloqueadores** (use `../seguranca-web-completa/checklist.md` como régua):
   - **Identidade e Tenant:** `userId` e `tenantId` vêm da sessão do servidor (e não do `body`/URL)?
     Todos os verbos (`GET/PUT/DELETE`) e FKs checam posse/tenant?
   - **Entrada e Saída:** schema estrito na entrada (sem mass assignment de `role`/`tenant_id`)? DTO
     limpo na saída/RSC (sem `password_hash`, tokens ou segredos em `NEXT_PUBLIC_*`/`VITE_*`)?
   - **Concorrência e Estado:** operação de saldo/cupom/pagamento é atômica (`UPDATE ... WHERE` /
     `FOR UPDATE` / `Idempotency-Key`)? Exceções são *fail-closed* (com `return` explícito)?
   - **Injeção, Arquivos e Egress:** queries 100% parametrizadas (`ORDER BY` em allowlist)? Upload
     por magic bytes fora da webroot? Download via `realpath`? Webhook com HMAC no `rawBody` +
     `timingSafeEqual` + anti-replay? SSRF bloqueando IPs internos/IPv6/redirects?
   - **IA / MCP / CI-CD:** agente fora da Trifecta Letal? RAG filtrando `tenant_id` no banco vetorial?
     GitHub Actions sem `${{ github.event.* }}` direto no `run:`?
4. **Emitir parecer enxuto** no formato abaixo.

## Formato de saída

Se houver achados, liste primeiro `[BLOQUEIA]` e depois `[ATENÇÃO]`:

```text
[BLOQUEIA] app/faturas/actions.ts:22: Server Action atualiza fatura sem validar tenant da sessão
Trecho: export async function aprovarFatura(faturaId: string, tenantId: string) {
          await db.fatura.update({ where: { id: faturaId, tenantId }, data: { status: 'APROVADA' } });
        }
Impacto: qualquer usuário autenticado pode invocar a action via POST passando o faturaId e o tenantId
         de outra empresa e aprovar faturas alheias.
Correção: remova tenantId dos parâmetros, obtenha sessao.tenantId e verifique permissão 'faturas:aprovar'.
```

Finalize sempre com **Resumo da revisão** em 2–3 linhas:
- Arquivos/rotas verificados no diff.
- Contagem: `X bloqueadores | Y pontos de atenção` (e o que não pôde ser verificado por estar fora do
  repositório, se houver).
