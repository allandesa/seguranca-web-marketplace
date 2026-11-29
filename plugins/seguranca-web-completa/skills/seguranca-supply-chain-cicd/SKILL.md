---
name: seguranca-supply-chain-cicd
description: >
  Auditoria e hardening de Software Supply Chain, pipelines CI/CD, dependências e containers
  (OWASP A03:2025 e A02:2025). Cobre GitHub Actions e GitLab CI (command injection via
  github.event, pull_request_target / pwn requests, pinagem por commit SHA, escopo de GITHUB_TOKEN,
  OIDC cloud trust, cache/artifact poisoning), gestão segura de pacotes npm/Composer/pip/Go/.NET
  (lockfiles, scripts postinstall, dependency confusion, typosquatting e slopsquatting, SCA/SBOM) e
  segurança de Dockerfile, docker-compose.yml e deploy em VPS/cloud (usuário não-root, segredos em
  layers/ARG, .dockerignore, docker.sock e portas de banco/Redis expostas em 0.0.0.0 burlando UFW).
  Opera READ-ONLY por padrão com evidência arquivo:linha. Use SEMPRE ao criar ou revisar workflows
  de CI/CD, Dockerfile, docker-compose.yml, dependências ou scripts de build/deploy.
---

# Segurança de Supply Chain, CI/CD e Containers (OWASP A03:2025)

## Por que esta skill existe

No **OWASP Top 10:2025**, *Software Supply Chain Failures* subiu direto para **A03**: aplicações
modernas não são comprometidas apenas pela rota HTTP — um comando injetado num workflow de PR, um
pacote malicioso com `postinstall`, um segredo assado numa layer Docker ou um `ports: "6379:6379"`
no `docker-compose.yml` entregam chaves de produção e banco inteiro sem encostar no código da API.

Opera **READ-ONLY por padrão**: localiza cada risco com `arquivo:linha` e trecho real, e só edita
workflows/configs quando o usuário pedir explicitamente.

---

## Fluxo de auditoria (4 passos)

### Passo 1 — Inventário da cadeia de build e deploy

Localize todos os arquivos de infraestrutura e dependências do repositório:
- **Pipelines:** `.github/workflows/*.yml`, `.gitlab-ci.yml`, `Jenkinsfile`, `bitbucket-pipelines.yml`, scripts em `deploy/` ou `.githooks/`.
- **Pacotes e registros:** `package.json` + lockfile (`package-lock.json`, `pnpm-lock.yaml`, `bun.lock`), `.npmrc`, `composer.json` + `composer.lock`, `requirements.txt`/`pyproject.toml`/`uv.lock`, `go.mod`/`go.sum`, `*.csproj`.
- **Containers e orquestração:** `Dockerfile*`, `.dockerignore`, `docker-compose*.yml`, manifests K8s/Helm, configs Nginx/Traefik/Caddy.

### Passo 2 — Auditar Pipelines CI/CD (`references/pipelines-cicd.md`)

Verifique linha a linha:
1. **Expression / Script Injection:** `${{ github.event.pull_request.title }}`, `head.ref`, `issue.body`,
   `commits[*].message` ou `inputs.*` interpolados diretamente dentro de `run:`? *(Vetor crítico de RCE no runner!)*
2. **`pull_request_target` + checkout do código do PR ("Pwn Request"):** workflow privilegiado com
   acesso a `secrets` fazendo `actions/checkout` do `head.sha` do PR e rodando build/teste/lint?
3. **Pinagem de Actions / Imagens:** actions de terceiros referenciadas por tag mutável (`@v4`, `@main`)
   em vez do hash completo de 40 caracteres do commit SHA?
4. **Privilégio de `GITHUB_TOKEN` e OIDC:** falta `permissions:` explícito no topo (herdando escrita
   ampla)? Role OIDC na AWS/GCP aceita qualquer branch/repositório na claim `sub`?
5. **Segredos em logs/artefatos:** `env` despejado no console, artefato subindo `.env`/build com chave.

### Passo 3 — Auditar Dependências e Containers (`references/deps-e-containers.md`)

Verifique:
1. **Integridade de pacotes:** lockfile ausente ou ignorado no `.gitignore`? Uso de `npm install` em
   vez de `npm ci` no build? Pacotes internos vulneráveis a *dependency confusion* ou nomes suspeitos
   (*typosquatting* / *slopsquatting* — pacotes alucinados por IA registrados por atacantes)?
2. **Scripts de ciclo de vida e tokens:** scripts `preinstall`/`postinstall` não auditados? Tokens em
   `.npmrc` / `auth.json` commitados?
3. **Dockerfile:** roda como `root` (sem `USER`)? Passa segredo em `ARG` ou `ENV` (fica gravado para
   sempre em `docker history`)? Falta `.dockerignore` copiando `.env` e `.git` no `COPY . .`?
4. **`docker-compose.yml` em produção/VPS:** publica portas internas (`5432`, `3306`, `6379`, `27017`,
   `9200`) como `"5432:5432"` em vez de `"127.0.0.1:5432:5432"` (no Linux, o Docker manipula `iptables`
   direto e **fura o `ufw`**, expondo o banco para a internet inteira!)? Monta `/var/run/docker.sock`
   ou usa `privileged: true`?

### Passo 4 — Relatório e Correção (sob pedido)

Classifique em `[BLOQUEIA]` (exposição de segredo/RCE em runner/porta de banco aberta/container root
exposto) e `[ATENÇÃO]` (endurecimento de postura), citando `arquivo:linha`. Só aplique o patch após
pedido explícito do usuário.
