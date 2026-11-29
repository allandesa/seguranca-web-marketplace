# Segurança de Dependências, Dockerfile e Docker Compose

Cobre o elo entre gerenciadores de pacotes, build de imagens e exposição de containers em servidores.

---

## 1. Gerenciadores de pacotes e Supply Chain (npm, Composer, pip, Go, NuGet)

### O que procurar
1. **Ausência ou bypass de lockfile:** `package-lock.json` / `pnpm-lock.yaml` / `composer.lock` fora
   do git, ou pipeline rodando `npm install` / `composer update` em vez de `npm ci` /
   `composer install --no-dev --prefer-dist` (que respeitam hashes criptográficos exatos).
2. **Scripts automáticos de instalação (`postinstall` / `preinstall`):** principal vetor de worms e
   roubo de chaves `.env`/SSH no ecossistema JS/Python.
3. **Typosquatting e Slopsquatting:** pacotes com erro de digitação (`lodahs`) ou nomes inventados/
   alucinados por LLMs que atacantes registraram no npm/PyPI. Sempre conferir se o pacote existe, é
   mantido e é oficial antes de instalar.
4. **Dependency Confusion:** pacotes internos `@minhaempresa/auth` ou `empresa-utils` sem escopo
   registrado/fixado no `.npmrc` privado, permitindo que um pacote público de versão `99.0.0` seja
   baixado no lugar do interno.
5. **Cooldown de versões recém-publicadas:** atualizar cegamente para versão publicada há 10 minutos
   expõe a janelas de *compromised maintainer account*.

### Padrão de endurecimento
- Versionar lockfile sempre; usar `npm ci --ignore-scripts` (liberando scripts apenas via allowlist
  explícita, como `onlyBuiltDependencies` no pnpm) e configurar idade mínima de release quando
  suportado (`minimumReleaseAge`).
- Rodar `npm audit` / `composer audit` / `pip-audit` / `osv-scanner` + `gitleaks` em todo PR.

---

## 2. Hardening de `Dockerfile` e `.dockerignore`

### Os 5 erros clássicos que vazam segredo ou facilitam escape

1. **Falta de `.dockerignore` (ou `.dockerignore` sem `.env`, `.git`, `node_modules`):** um
   `COPY . .` embute o `.env` local e todo o histórico `.git` dentro da imagem publicada no registry!
2. **Segredos em `ARG` ou `ENV` de build:** `ARG NPM_TOKEN` fica gravado em texto claro nos metadados
   da imagem (`docker history --no-trunc`). **Correção:** usar BuildKit secret mount
   (`RUN --mount=type=secret,id=npmrc,target=/root/.npmrc npm ci`).
3. **Container rodando como `root`:** sem instrução `USER`, qualquer RCE na aplicação já nasce `root`
   dentro do container.
4. **Tag `:latest` ou imagem base inchada:** dificulta reprodutibilidade e carrega shell/compiladores/
   `curl` que ajudam o pós-exploração. Preferir multi-stage build enxuto (`slim` / `alpine` /
   `distroless`) com tag de versão exata e digest.
5. **Código gravável em runtime:** copiar a aplicação com dono diferente ou filesystem `read_only: true`
   impede que um atacante grave webshells persistentes.

```dockerfile
# Exemplo enxuto de estágio final seguro
FROM node:22-bookworm-slim AS runner
WORKDIR /app
ENV NODE_ENV=production
COPY --from=builder --chown=root:root /app/dist ./dist
COPY --from=builder --chown=root:root /app/node_modules ./node_modules
USER node
EXPOSE 3000
CMD ["node", "dist/server.js"]
```

---

## 3. Hardening de `docker-compose.yml` (especialmente em VPS Linux)

### Armadilha crítica: Docker fura o firewall `ufw` ao publicar portas!
Em servidores Linux (Ubuntu/Debian), quando você escreve:
```yaml
# PERIGO CRÍTICO EM VPS: abre o Postgres/Redis para 0.0.0.0 na internet inteira, ignorando o UFW!
services:
  postgres:
    image: postgres:16
    ports:
      - "5432:5432"
```
O daemon do Docker insere regras `DNAT` direto no `iptables` antes das chains do `ufw`. O banco ou
Redis (muitas vezes sem senha ou com senha fraca) fica exposto ao Shodan em minutos!

**Correção obrigatória:**
- Serviços internos (banco, Redis, RabbitMQ, Meilisearch, workers) **não devem ter `ports:`** em
  produção — comunique-se pela rede interna do Compose.
- Se precisar acessar via túnel SSH na própria máquina host, faça bind explícito no loopback:
  `ports: ["127.0.0.1:5432:5432"]`.
- Nunca usar `privileged: true`, `network_mode: host` desnecessário nem montar `/var/run/docker.sock`
  em containers expostos à web (acesso ao `docker.sock` equivale a `root` irrestrito no servidor host!).
- Adicionar `cap_drop: [ALL]` e `security_opt: [no-new-privileges:true]` nos serviços expostos.
