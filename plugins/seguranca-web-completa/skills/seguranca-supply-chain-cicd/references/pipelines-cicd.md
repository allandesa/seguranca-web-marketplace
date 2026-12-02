# Segurança de Pipelines CI/CD (GitHub Actions, GitLab CI e Deploy)

Diagnóstico e correção dos vetores mais explorados em pipelines modernos.

---

## 1. Script / Expression Injection em GitHub Actions (`FAIL` crítico)

Qualquer expressão `${{ ... }}` é expandida pelo GitHub **antes** do bash/pwsh interpretar o script.
Se o valor vier de fonte controlável por autor externo (título/corpo de PR ou issue, nome de branch
`head.ref`, mensagem de commit, nome do autor), o atacante fecha aspas e executa comandos arbitrários
no runner, roubando `GITHUB_TOKEN` e `secrets`.

```yaml
# ERRADO — RCE direto via nome da branch ou título do PR!
- name: Validar título do PR
  run: echo "Validando ${{ github.event.pull_request.title }}"

# CERTO — passar SEMPRE via variável de ambiente do step e referenciar entre aspas no shell
- name: Validar título do PR com segurança
  env:
    PR_TITLE: ${{ github.event.pull_request.title }}
  run: printf 'Validando %s\n' "$PR_TITLE"
```

---

## 2. `pull_request_target` + Checkout de código não confiável ("Pwn Request")

Diferente de `pull_request`, o gatilho `pull_request_target` roda no contexto da branch base, **com
acesso aos segredos do repositório e `GITHUB_TOKEN` de escrita**. Se esse workflow fizer checkout do
código do PR (`ref: ${{ github.event.pull_request.head.sha }}`) e executar `npm ci`, `pytest`,
`eslint`, `composer` ou `build`, o código do atacante roda imediatamente com todos os segredos!

**Defesa:**
- Usar `pull_request` normal para testes, lint e build (nunca `pull_request_target`).
- Se `pull_request_target` for estritamente necessário (ex.: comentar em PR de fork), **jamais** fazer
  checkout nem executar código/configuração vindo do PR.

---

## 3. Pinagem por Commit SHA e `permissions` mínimas

Tags Git como `v4` ou `v1.2.3` são mutáveis: quando a conta de uma Action popular é invadida (como
ocorreu nos incidentes `tj-actions/changed-files` e `reviewdog` em 2025), o invasor move a tag `v4`
para um commit malicioso que despeja os segredos da memória do runner nos logs!

**Padrão obrigatório:**
1. Declarar `permissions:` mínimas no topo de **todo** workflow (`contents: read` por padrão).
2. Fixar todas as Actions de terceiros pelo **hash SHA completo de 40 caracteres**, mantendo a versão
   como comentário para o Dependabot/Renovate atualizar:
```yaml
permissions:
  contents: read

jobs:
  test:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@11bd71901bbe5b1630ceea73d27597364c9af683 # v4.2.2
        with:
          persist-credentials: false
```
*(Nota: `persist-credentials: false` impede que o token do git fique salvo em `.git/config` acessível
a scripts subsequentes de dependências!)*

---

## 4. Federação OIDC para Cloud (AWS / GCP / Azure) e Segredos

- Preferir federação **OIDC** (`id-token: write`) com credenciais efêmeras em vez de chaves estáticas
  longas (`AWS_SECRET_ACCESS_KEY`) salvas nos Secrets.
- **Armadilha crítica na Trust Policy OIDC:** validar obrigatoriamente a claim `sub` completa
  (`repo:org/nome-repo:ref:refs/heads/main` ou `:environment:production`). Validar só a organização
  ou `repo:org/nome-repo:*` permite que qualquer branch/PR assuma a role de produção!
- Nunca imprimir `env` completo em debug e validar workflows no CI com `actionlint` / `zizmor`.

---

## 5. Agentes de IA dentro de Pipelines CI/CD (*Agentic Actions*)

Workflows modernos que acionam agentes (Claude Code Action, Codex, OpenAI/Gemini bots de revisão ou
triagem de issues) dentro do GitHub Actions criam uma **Trifecta Letal em CI**:
- **B (Conteúdo não confiável):** título/corpo de Issue, descrição/diff de PR de fork ou comentários.
- **A + C (Segredos + Escrita no runner):** acesso a `GITHUB_TOKEN` de escrita, chaves de deploy ou
  ferramenta `Bash` sem restrição.

**Defesa obrigatória em workflows com IA:**
- Nunca disparar agente com ferramentas de shell/escrita ou segredos de produção sobre PRs/issues de
  contribuidores externos sem gate humano prévio (ex.: label aplicada apenas por mantenedor após ler o
  texto).
- Restringir `permissions:` ao mínimo (`pull-requests: write`, `contents: read`), isolar segredos de
  deploy em jobs separados sem IA e limitar explicitamente as ferramentas permitidas ao agente no CI.

<!-- radar-evo:7a101c23-bb02-4271-8402-2b9413e9530d -->
### 🛡️ Radar Sentinela (ghsa) — Evoluir seguranca-supply-chain-cicd: n8n: Expression Sandbox Escape Leads to RCE

- **Referência:** `CVE-2026-27577` (https://github.com/advisories/GHSA-vpcf-gvg4-6qwr)
- **Resumo:** O que é: Additional exploits in the expression evaluation of n8n have been identified and patched following [CVE-2025-68613](https://github.com/n8n-io/n8n/security/advisories/GHSA-v98v-ff95-f3cp). 
An authenticated user with permission to create or modify workflows could abuse crafted expressions in workflow parameters to trigger unintended system command execution on the host running n8n.

## Patches
The issues have been fixed in n8n versions 2.10.1, 2.9.3, and 1.123.22. Users should upgrade to one of these versions or later to remediate all known vulnerabilities.

## Workarounds
If upgrading
- **Diretriz / Check adicionado:**
- **Padrão de risco (CVE-2026-27577):** Additional exploits in the expression evaluation of n8n have been identified and patched following [CVE-2025-68613](https://github.com/n8n-io/n8n/security/advisories/GHSA-v98v-ff95-f3cp). 
An authenticated user with permission to create or modify workflows could abuse crafted expressions in workflow parameters to trigger unintended system command execution on the host running n8n.

## Patches
The issues have been fixed in n8n versions 2.10.1, 2.9.3, and 1.123.22. Users should upgrade to one of these versions or later to remediate all known vulnerabilities.

## Workarounds
If upgrading is not immediately possible, administrators should consider the following temporary mitigations:
- Limit workflow creation and editing permissions to fully trusted users only.
- Deploy n8n in a hardened environment with restricted operating system privileges and network access to reduce the impact of potential exploitation.

These workarounds do not fully remediate the risk and should only be used as short-term mitigation measures.

### Resources
- Best practices for [securing n8n](https://docs.n8n.io/hosting/securing/overview/)
- Initial vulnerability advisory: [CVE-2025-68613](https://github.com/n8n-io/n8n/security/advisories/GHSA-v98v-ff95-f3cp)
- **Check obrigatório em auditoria/revisão:** Validar controles preventivos e teste de regressão contra este vetor.
- **Auditoria:** `planHash=6b1813130dca7eaf` (aprovado pelo operador; nunca mergeado automaticamente)
