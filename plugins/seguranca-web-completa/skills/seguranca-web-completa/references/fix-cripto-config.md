# Correção — criptografia, segredos, nuvem, cache, headers, logging/alerta e LGPD

Padrões práticos de postura + critérios + testes de regressão obrigatórios.

---

## 1. Criptografia em repouso, senhas e CSPRNG

- **Senhas:** Argon2id (`memoryCost >= 19456`, `timeCost >= 2`) ou bcrypt (`cost >= 12`). Migrar
  hashes legados (MD5/SHA1) de forma transparente no próximo login válido (ou envolver o hash antigo
  em `bcrypt(sha1_antigo)` imediatamente no banco para proteger contas inativas!).
- **Cifra simétrica de campos sensíveis (tokens de terceiros, PII crítica):** AES-256-GCM com IV de
  12 bytes gerado via CSPRNG a cada escrita, prefixando a versão da chave (`v1:ivHex:tagHex:cipherHex`)
  para viabilizar rotação sem downtime:
```js
import crypto from "node:crypto";

function cifrarCampo(textoClaro, chave32Bytes, versao = "v1") {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", chave32Bytes, iv);
  const enc = Buffer.concat([cipher.update(textoClaro, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${versao}:${iv.toString("hex")}:${tag.toString("hex")}:${enc.toString("hex")}`;
}
```
- **TLS e CSPRNG:** nunca desabilitar verificação de certificado TLS em produção; usar sempre CSPRNG
  da linguagem para tokens, `state`, códigos e chaves.

---

## 2. Gestão de segredos, proxies, cache e buckets cloud

- **Segredos:** manter em cofre (AWS Secrets Manager / GCP Secret Manager / Vault) ou env injetada no
  runtime; `.env` no `.gitignore`; validar no boot que nenhum segredo usa valor default fraco;
  **rotacionar imediatamente** qualquer chave que já tenha entrado em commit ou bundle client-side.
- **Proxy reverso seguro (`trust proxy`):** configurar exatamente o número de saltos confiáveis ou a
  sub-rede CIDR do load balancer (ex.: `app.set("trust proxy", 1)` atrás de 1 Nginx/ALB), jamais
  ler `X-Forwarded-For` cru quando o cliente puder enviar o header direto.
- **Prevenção de Web Cache Deception:** aplicar `Cache-Control: private, no-store, max-age=0` em
  todas as respostas autenticadas ou que contenham PII/sessão/tokens.
- **Buckets S3/GCS/R2:** `BlockPublicAccess = true` em todos os buckets não estáticos; acesso apenas
  via backend autenticado (validando `tenant_id`) que emite Presigned URL de curta duração (ex.: 60–300s).
- **CORS:** allowlist exata de origens (`Set` de strings completas `https://app.dominio.com`),
  adicionando `Vary: Origin`. Nunca refletir `Origin` arbitrário com `credentials: true`.

---

## 3. Headers HTTP e tratamento seguro de erros

Aplicar no servidor web (Nginx/Apache/IIS/Cloudflare) ou middleware global (ex.: Helmet):
```http
Content-Security-Policy: default-src 'self'; script-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'
Strict-Transport-Security: max-age=31536000; includeSubDomains
X-Content-Type-Options: nosniff
Referrer-Policy: strict-origin-when-cross-origin
Permissions-Policy: camera=(), microphone=(), geolocation=()
```
Em erros de produção: devolver apenas `{ erro: "Mensagem genérica", requestId }` ao cliente; gravar
stack trace e contexto técnico somente no log interno indexado por `requestId`. No IIS/ASP Classic,
usar `httpErrors errorMode="Custom" existingResponse="Replace"`.

---

## 4. Logging estruturado, redaction de PII e alertas ativos (OWASP A09:2025)

- **Redaction automática na origem:** configurar o logger (ex.: `pino` com `redact`) para mascarar
  automaticamente `password`, `senha`, `token`, `authorization`, `cookie`, `secret`, `cpf`, `cartao`
  em qualquer nível de objeto antes de serializar.
- **Trilha de auditoria imutável:** registrar eventos de login, MFA, `403`, mudança de papel/permissão,
  exportação de dados, exclusão e webhooks rejeitados com `{ timestamp, requestId, ip, userId, tenantId, acao, resultado }`.
- **Alertas acionáveis:** configurar alarme (SIEM/monitoração/webhook de ops) para rajadas de `401/403`
  num mesmo usuário/tenant, falha repetida de HMAC em webhooks e picos anômalos de download/export.

---

## 5. Supply Chain, CI/CD e Docker (resumo operacional)

- Rodar SCA (`npm audit` / `composer audit` / `trivy`) e scanner de segredos (`gitleaks`) no CI
  bloqueando PRs com falha crítica; versionar lockfiles e usar `npm ci --ignore-scripts` quando viável.
- Em GitHub Actions: definir `permissions: contents: read`, passar `github.event.*` sempre por `env:`
  intermediário (nunca interpolado direto no `run:`) e fixar actions externas pelo hash SHA de 40 chars.
- Em `Dockerfile` e `docker-compose.yml`: usar `USER node`/`nonroot`, `.dockerignore` bloqueando
  `.env` e `.git`, e publicar portas de banco/cache apenas em loopback (`127.0.0.1:5432:5432`) ou rede
  interna privada. *(Ver detalhes completos na skill `seguranca-supply-chain-cicd`.)*

---

## 6. Checklist prático de adequação LGPD (código e arquitetura)

- **Minimização e base legal:** coletar apenas os campos necessários à finalidade declarada.
- **Direitos do titular (Art. 18):** fluxos autenticados para exportação estruturada e eliminação/
  anonimização efetiva (incluindo limpeza/expurgo programado de logs e backups vencidos, respeitando
  obrigações legais fiscais/trabalhistas de guarda).
- **Segurança técnica (Art. 46) e resposta a incidentes (Art. 48):** isolamento estrito de tenant,
  cifra em repouso/trânsito, trilha de acesso a dados sensíveis para apurar exatamente *quais*
  titulares foram afetados em caso de incidente comunicável à ANPD.

---

## 7. Testes de regressão obrigatórios após correção desta classe

| # | Cenário | Execução de teste | Esperado |
|---|---|---|---|
| 1 | CORS malicioso | Enviar requisição com `Origin: https://atacante.com` e `Origin: https://evilmeudominio.com` | Sem `Access-Control-Allow-Origin` refletido |
| 2 | Spoofing de `X-Forwarded-For` | Disparar 20 tentativas de login erradas trocando `X-Forwarded-For` a cada chamada | Rate limit bloqueia pelo IP real da conexão (`429`) |
| 3 | Cache de rota privada | Chamar endpoint autenticado de perfil/dados (`GET /api/me` ou `/api/pedidos/1.css`) | Header `Cache-Control` contém `no-store` e CDN não armazena |
| 4 | Vazamento em erro e log | Forçar erro 500 e tentativa de login inválido com senha de teste `SenhaTeste123!` | Resposta HTTP sem stack trace/SQL; log interno sem `SenhaTeste123!` em texto claro |
| 5 | Headers e HTTPS | Inspecionar resposta HTTP/HTTPS de produção/homologação | Redirect HTTP→HTTPS + `HSTS`, `CSP`, `nosniff` e `frame-ancestors` presentes |
