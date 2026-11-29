# Criptografia, segredos, nuvem, cache, headers, logging/alertas e supply chain

Reúne quatro categorias críticas do **OWASP Top 10:2025**: **A02 (Security Misconfiguration)**,
**A03 (Software Supply Chain Failures)**, **A04 (Cryptographic Failures)** e **A09 (Security Logging
and Alerting Failures)**.

---

## 1. Falhas de criptografia (OWASP A04:2025)

### a) Hashing de senha
- **Procure:** texto plano no banco (`FAIL` crítico imediato); MD5, SHA-1, SHA-256/SHA-512 mesmo com
  salt (são hashes rápidos de integridade, quebráveis em massa por GPU); criptografia reversível em
  vez de hash unidirecional.
- **PASS:** **Argon2id** (recomendação atual primária), **bcrypt** (custo ≥ 12, atenção ao truncamento
  acima de 72 bytes) ou **scrypt**.

### b) PII, tokens de integração e segredos em repouso
- **Procure:** tokens OAuth de clientes, chaves de API de tenants (ex.: chave OpenAI/gateway de cada
  empresa num SaaS), dados de saúde ou financeiros salvos em texto puro no banco; cifra sem
  autenticação (`AES-CBC` sem HMAC, `AES-ECB` que preserva padrões, IV fixo/reutilizado); chave de
  cifragem hardcoded no repositório.
- **PASS:** cifra autenticada (**AES-256-GCM** ou **XChaCha20-Poly1305**) com nonce/IV aleatório
  único por gravação e chave vinda de KMS/Vault/env com suporte a rotação (`key_version`).

### c) Trânsito, TLS e aleatoriedade
- **Trânsito:** HTTP sem redirect 301/308 para HTTPS; TLS < 1.2; `rejectUnauthorized: false` /
  `CURLOPT_SSL_VERIFYPEER => false` / `verify=False` desativando validação de certificado TLS em
  chamadas externas (abre MITM imediato!).
- **Aleatoriedade:** `Math.random()`, `rand()`, `mt_rand()`, `uniqid()` ou `UUIDv1` (baseado em
  timestamp + MAC) gerando tokens de senha, códigos OTP, chaves de API ou `state` OAuth.
- **PASS:** TLS 1.2/1.3 validado de ponta a ponta + HSTS + CSPRNG (`crypto.randomBytes`,
  `random_bytes`, `secrets.token_urlsafe`).

---

## 2. Segredos, configuração, proxies, cache e nuvem (OWASP A02:2025)

### a) Segredos no código, histórico git e bundle frontend
- **No repositório:** chaves privadas, senhas de banco, `JWT_SECRET`, tokens de mensageria/cloud em
  código ou `.env` versionado. Repositório privado **não** protege — segredo que entrou no histórico
  git está **comprometido** e exige **rotação**, não apenas `git rm`. *(Lembrete: no relatório, cite
  apenas `arquivo:linha` + tipo da credencial, nunca o valor.)*
- **No bundle JS entregue ao navegador:** segredo de servidor prefixado com `NEXT_PUBLIC_*`,
  `VITE_*`, `REACT_APP_*`, `NUXT_PUBLIC_*`, `EXPO_PUBLIC_*`, injetado via `DefinePlugin`, ou
  devolvido inteiro por rota `/api/config`.

### b) Spoofing de IP em proxy reverso (`X-Forwarded-For` / `trust proxy`)
- **Procure:** aplicação lendo `req.headers['x-forwarded-for']` cru ou `app.set('trust proxy', true)`
  irrestrito quando a aplicação pode ser acessada fora do load balancer, ou lendo o primeiro IP da
  lista sem descartar cabeçalhos injetados pelo cliente.
- **Impacto:** o atacante envia `X-Forwarded-For: 1.2.3.4` diferente a cada tentativa, **anulando
  completamente o rate limit por IP**, forjando auditoria de logs e contornando allowlists de IP!

### c) Web Cache Deception e Cache Poisoning
- **Procure:** rotas autenticadas ou que devolvem PII/tokens sem `Cache-Control: private, no-store`
  atrás de CDN/Cloudflare/Nginx cache; ou uso de headers não cacheados (`X-Forwarded-Host`,
  `X-Original-URL`) para montar links/scripts na resposta HTML pública (Cache Poisoning).

### d) Buckets Cloud (S3 / GCS / Cloudflare R2 / Azure Blob) e CORS
- **Buckets:** bucket de documentos/backups/uploads de clientes com leitura ou listagem pública
  aberta, sem `BlockPublicAccess`, ou CORS `*` permitindo leitura autenticada indevida.
- **CORS da API:** `Access-Control-Allow-Origin: *` tentado junto de credenciais, `origin: true`
  (refletindo qualquer `Origin` com `Access-Control-Allow-Credentials: true`), ou regex de subdomínio
  sem escapar ponto/âncora (`/^https:\/\/.*meudominio\.com/` aceita `https://evilmeudominio.com`!).

### e) Erros verbosos e superfície administrativa exposta
- Stack trace, SQL, paths internos, páginas de debug (Laravel Ignition/Telescope, Symfony Profiler,
  Django `DEBUG=True`, Spring Actuator `/env` `/heapdump`, `phpinfo()`, Swagger de API interna)
  acessíveis em produção; listagem de diretórios ligada; DNS órfão apontando para serviço desativado
  (*subdomain takeover*).

---

## 3. Cabeçalhos de segurança HTTP

| Header | Protege contra | Valor de referência |
|---|---|---|
| `Content-Security-Policy` | XSS, exfiltração, clickjacking | `default-src 'self'; script-src 'self' 'nonce-...'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'` |
| `Strict-Transport-Security` | Downgrade HTTP / SSL stripping | `max-age=31536000; includeSubDomains` |
| `X-Content-Type-Options` | MIME sniffing | `nosniff` |
| `Referrer-Policy` | Vazamento de query/token em Referer | `strict-origin-when-cross-origin` |
| `Permissions-Policy` | Abuso de câmera, mic, geo, USB | `camera=(), microphone=(), geolocation=()` |
| `Cache-Control` *(em rotas privadas)* | Web Cache Deception / cache compartilhado | `private, no-store, max-age=0` |

---

## 4. Logging e Alertas de Segurança (OWASP A09:2025)

A edição 2025 renomeou a categoria para **Logging and Alerting**: gravar log que ninguém monitora não
contém ataque em curso.

### O que procurar
- **Cegueira de auditoria:** ausência de trilha estruturada para login (sucesso/falha), troca de
  senha/MFA, `401/403` repetidos, falha de assinatura de webhook, exportação em massa de dados e
  ações administrativas (quem fez, `tenant_id`, recurso antes/depois, IP real, `request_id`).
- **Log virando vazamento:** senha, bearer token, cookie, chave de API, cartão ou CPF puro gravados em
  `console.log`/arquivos/APM (ex.: logar `req.body` ou `req.headers` inteiros!).
- **Log Injection:** quebras de linha (`\n`, `\r`) ou sequências ANSI não sanitizadas em logs texto.
- **Ausência de alertas ativos:** picos de `401/403/429/500`, múltiplos resets de senha ou acessos
  cross-tenant negados sem disparo de alerta operacional.

---

## 5. Supply Chain, dependências, CI/CD e containers (OWASP A03:2025)

Para mergulho profundo em pipelines e infraestrutura, acione também a skill `seguranca-supply-chain-cicd`.
Na auditoria geral, verifique sempre:

- **Dependências e runtimes:** pacotes com CVEs exploráveis (`npm audit`, `composer audit`,
  `pip-audit`, `govulncheck`), ausência de lockfile commitado, scripts `postinstall` suspeitos, ou
  runtime/framework em End-of-Life (PHP/Node antigos, ASP Classic, Zend Framework 1/2).
- **Pipelines CI/CD (`.github/workflows`, `.gitlab-ci.yml`):** interpolação direta de `${{ github.event.* }}`
  em blocos `run:` (command injection no runner), `pull_request_target` fazendo checkout do PR,
  actions de terceiros sem pinagem por commit SHA e `GITHUB_TOKEN` sem `permissions:` restrito.
- **Docker / Compose:** container rodando como `root`, segredos em `ARG`/`ENV` do `Dockerfile`,
  falta de `.dockerignore` copiando `.env`/`.git` para a imagem, e portas de banco/Redis publicadas
  em `0.0.0.0` no `docker-compose.yml` (`"5432:5432"` ou `"6379:6379"` expõe a porta na internet em
  VPS Linux mesmo com `ufw` ativo — o correto é `"127.0.0.1:5432:5432"` ou rede interna sem `ports`).
- **Legado em EOL:** quando não há patch do fornecedor, exija **controles compensatórios explícitos**
  (isolamento de rede, WAF, egress bloqueado, proxy autenticador na frente) e registre como risco
  residual formal.
