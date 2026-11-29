# Procedimento de auditoria — read-only, rodadas, inventário e busca estática

Este arquivo define **como** auditar com rigor, independentemente da classe de falha. É o que separa
uma auditoria confiável ("colei o código que prova cada achado e cada defesa") de um palpite
("parece seguro").

---

## 1. Contrato READ-ONLY (modo diagnóstico — o padrão)

Enquanto estiver em diagnóstico, a skill opera sob trava estrita:

1. **Zero escrita no projeto.** Não editar, criar, mover, formatar ou apagar nenhum arquivo do alvo,
   nem instalar pacotes.
2. **Zero execução ativa contra o alvo.** Não subir servidor da aplicação, não rodar migrations/seeds
   e não disparar requisições contra ambientes do alvo (a menos que o usuário autorize explicitamente
   o Passo 4 — ver `pentest-plano.md`).
3. **O que É permitido no modo READ-ONLY:** leitura de arquivos e comandos locais puramente
   passivos/estáticos que não alteram estado nem batem no alvo — como `rg`/`grep`, `git log`,
   `git show`, leitura de lockfiles e scanners locais offline (`gitleaks`, `trufflehog filesystem`).
   Comandos que consultam rede externa de pacotes (`npm audit`, `composer audit`, `pip-audit`) só
   rodam se o ambiente permitir rede e sem flags que modifiquem arquivos (` nunca npm audit fix`).
4. **Não escrever correção durante o diagnóstico.** Achou falha, descreve a falha e aponta a
   referência `fix-*` — não reescreve o código antes de o usuário revisar e pedir.
5. **Evidência rastreada nos dois sentidos.** Sem `arquivo:linha` + trecho colado = **⚪ NÃO
   VERIFICADO (`N-V`)**, nunca `🟢 PASS`. Para segredos, cite `arquivo:linha` + tipo da credencial,
   jamais o valor.

> **Dica de arquitetura:** em sessões no Claude Code, delegar rodadas de diagnóstico ao subagente
> `auditor-seguranca` deste plugin impõe o `READ-ONLY` mecanicamente (ele não possui as ferramentas
> `Write`/`Edit`).

Ao concluir uma rodada de diagnóstico: **pare e aguarde revisão.**

---

## 2. Auditoria em rodadas (decida no Passo 0)

Auditar tudo de uma vez num sistema médio/grande gera varredura rasa. Fatiar por classe garante
profundidade. Pergunte no início qual formato o usuário prefere:

- **Rodada única:** cobre todas as classes aplicáveis de uma vez. Ideal para microsserviço/módulo
  pequeno ou triagem inicial.
- **Por rodadas:** uma classe por vez, cada uma com inventário e relatório próprios, parando para
  revisão entre elas.

Ordem recomendada de rodadas (por raio de dano):
1. **Autenticação, autorização, BOLA/IDOR, isolamento multi-tenant e OAuth/sessão** (`diag-controle-acesso.md`)
2. **Lógica de negócio, race conditions (TOCTOU), fail-open, webhooks e APIs modernas** (`diag-logica-api-webhooks.md`)
3. **Injeção, desserialização, XXE, XSS e SSRF** (`diag-injecao.md`)
4. **Upload, Zip Slip, path traversal, symlinks e permissões de servidor/arquivo** (`diag-upload-arquivos.md`)
5. **Criptografia, segredos, buckets cloud, cache, headers, CORS e erros** (`diag-cripto-config.md`)
6. **Supply chain, dependências, CI/CD, containers e logging/alertas** (`diag-cripto-config.md` + skill `seguranca-supply-chain-cicd`)
7. **IA, LLMs, agentes, MCP e RAG** (quando aplicável — `ia-prompt-injection.md` + skill `seguranca-ia-agentes`)

---

## 3. Método de rigor — três passos dentro de cada rodada

### Passo A — Documentar o padrão pretendido (baseline)
Antes de julgar item a item, localize o mecanismo que *deveria* proteger o sistema: middleware global
de auth, resolução de `tenant_id`, helper de permissão, wrapper de query, configuração de CORS/CSP.
Documente em uma frase: **"O padrão pretendido é X."** Auditar contra um baseline explícito expõe
imediatamente a rota/função que desviou do padrão.

### Passo B — Inventário exaustivo
Varra **todos** os pontos relevantes da classe e produza a lista completa — sem amostragem. Para
rotas HTTP, Server Actions, resolvers GraphQL e handlers WS:

| Método / Tipo | Path / Operação | Arquivo:linha | Handler |

Não pule nenhum. Itens construídos dinamicamente (registro automático por glob/spread, queries
montadas em runtime, includes variáveis) devem ser **sinalizados explicitamente** como superfície
dinâmica.

### Passo C — Rastrear a proteção real e colar a evidência
Para cada item do inventário, siga o fluxo real de execução (middlewares, guards, pipes, policies,
queries) até o sink sensível e cole o trecho que comprova a proteção ou a ausência dela.

---

## 4. Classificação unificada (semáforo, status e confiança)

| Semáforo | Rótulo | Status no Score | Quando usar |
|---|---|---|---|
| 🔴 | **SEM PROTEÇÃO** | `FAIL` | Operação sensível sem o controle exigido (rota sem auth, SQL concatenado, upload executável, webhook sem HMAC). |
| 🟠 | **PARCIAL** | `FAIL` ou `WARN` | Há uma barreira, mas falta outra essencial (ex.: exige login mas não checa `tenant_id`/posse; valida extensão mas não magic bytes). `FAIL` se explorável direto; `WARN` se mitigado por controle externo comprovado. |
| 🟡 | **SUSPEITO** | `WARN` | Padrão perigoso presente, mas a explorabilidade ponta a ponta depende de condição não confirmada estaticamente. |
| 🟢 | **PROTEGIDA** | `PASS` | Controle presente, suficiente e comprovado **com o trecho colado**. |
| ⚪ | **NÃO VERIFICADO** | `N-V` | Código/configuração inacessível (ex.: regra de Nginx/WAF fora do repo). Nunca vira `🟢 PASS` por suposição. |
| — | **NÃO APLICÁVEL** | `N/A` | Classe inexistente na arquitetura do alvo (ex.: NoSQL num sistema 100% PostgreSQL). |

**Confiança (obrigatória em todo `FAIL` e `WARN`):**
- `CONFIRMADO`: fluxo rastreado da entrada ao sink sensível sem bloqueio efetivo (ou validado em teste ativo).
- `SUSPEITO`: evidência parcial no código; falta confirmar uma etapa externa ou em runtime.

---

## 5. Priorização por raio de dano

Ordene achados pelo impacto real no negócio e nos titulares, priorizando:
1. **Superfície pública sem credencial** (RCE, SQLi/SSRF público, Server Action aberta, bucket público, segredo vazado no bundle JS).
2. **Quebra de isolamento multi-tenant** (usuário do Tenant A lendo ou alterando dados do Tenant B).
3. **Webhooks e endpoints de automação** (pagamento/provisionamento forjável ou sujeito a replay).
4. **Endpoints de autenticação e recuperação de conta** (login, reset de senha, callback OAuth, emissão/refresh de token).
5. **Operações financeiras/críticas sujeitas a race condition (TOCTOU)** (saque, saldo, cupom, estoque).
6. **Exposição em massa de PII / dados sensíveis** (incidente reportável à ANPD sob LGPD).

---

## 6. Guia rápido de varredura estática (`rg` / grep) para apoiar o inventário

Scanners de regex não substituem leitura de fluxo, mas impedem esquecer arquivos em repositórios
grandes. Use-os no Passo 2:

| Alvo de busca | Padrões `rg` iniciais (adapte à stack) |
|---|---|
| Rotas e RPC | `router\.(get|post|put|patch|delete)\|@(Get\|Post\|Put\|Delete\|Patch)\|Route::\|app\.(get\|post)\|'use server'\|createServerFn` |
| SQL cru / interpolação | `queryRaw\|executeRaw\|whereRaw\|selectRaw\|DB::raw\|\.query\s*\(\s*` `` ` `` `\|mysqli_query\|\.Execute\s*\(` |
| Comando OS / eval | `child_process\|execSync\|spawn\s*\(\|shell_exec\|passthru\|proc_open\|system\s*\(\|WScript\.Shell\|\beval\s*\(` |
| Desserialização / XML | `\bunserialize\s*\(\|pickle\.loads\|yaml\.load\s*\(\|BinaryFormatter\|LIBXML_NOENT\|DOMDocument` |
| XSS / DOM sinks | `dangerouslySetInnerHTML\|v-html\|\[innerHTML\]\|\.innerHTML\s*=\|document\.write\|Response\.Write` |
| Upload e filesystem | `multer\|formidable\|move_uploaded_file\|Storage::\|readFile\|createReadStream\|realpath\|MapPath\|ZipArchive\|adm-zip\|tar\.x` |
| SSRF / HTTP de saída | `fetch\s*\(\|axios\.\|got\s*\(\|Http::\|curl_exec\|requests\.(get\|post)\|HttpClient` |
| Env exposta ao front | `NEXT_PUBLIC_\|VITE_\|REACT_APP_\|NUXT_PUBLIC_\|EXPO_PUBLIC_\|DefinePlugin` |
| Segredos / chaves | `BEGIN (RSA\|OPENSSH\|EC\|PRIVATE) KEY\|sk_live_\|rk_live_\|AKIA[0-9A-Z]{16}\|ghp_\|xox[baprs]-` |
| Multi-tenant / Auth | `tenantId\|tenant_id\|organizationId\|empresa_id\|jwt\.verify\|jwt\.decode\|alg.*none\|timingSafeEqual` |
| Fail-open / catch vazio | `catch\s*(\([^)]*\))?\s*\{\s*(console\.\|log\.)?[^}]*\}` (inspecionar se falta `return`/`throw` em fluxos de auth/ACL) |
