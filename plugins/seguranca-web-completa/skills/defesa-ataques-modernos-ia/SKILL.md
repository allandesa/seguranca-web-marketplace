---
name: defesa-ataques-modernos-ia
description: >
  Diagnóstico e engenharia de defesa contra os três vetores ofensivos reais que mais comprometem
  aplicações hoje: (1) Brute force distribuído, credential stuffing e password spraying com botnets
  de proxies residenciais (onde rate limit só por IP falha), abuso de OTP/2FA e GraphQL batching;
  (2) Infostealers (Lumma/Vidar/Stealc), sequestro de cookies/JWT pós-MFA e LLMJacking (roubo de
  chaves de API e cotas de IA); e (3) Hackers com IA e agentes autônomos de exploração (estilo XBOW,
  reconhecimento automatizado de source maps/schemas, encadeamento de falhas de lógica, enumeração
  veloz de BOLA e patch-diffing em minutos). Calibra as defesas pelo porte do sistema (mono-usuário
  a SaaS crítico). Opera READ-ONLY por padrão. Use SEMPRE que pedirem proteção avançada contra
  hackers, anti-bot, anti-brute-force real, blindagem contra ataques com IA, honeytokens/decepção
  ou proteção contra roubo de sessão.
---

# Defesa contra Ataques Modernos: Brute Force Distribuído, Infostealers e Hackers com IA

## Por que as defesas clássicas falham sozinhas hoje

Três mudanças reais no cenário ofensivo tornaram insuficiente o básico de "WAF + `5 req/IP` + MFA no login":

1. **Botnets de proxies residenciais derrotam rate limit por IP:** atacantes alugam milhões de IPs
   domésticos/móveis limpos e fazem **1 tentativa por IP**. O rate limit por IP nunca dispara.
2. **Infostealers pulam o login e o MFA:** malwares de estação (Lumma, Stealc, Vidar) roubam o
   **cookie de sessão já autenticado**, tokens do `localStorage` e arquivos `.env`/chaves de IA
   (*LLMJacking*). O atacante entra sem digitar senha nem código 2FA.
3. **Agentes ofensivos de IA (estilo XBOW) operam em velocidade de máquina:** leem `.js.map`,
   payloads RSC/Swagger e diferenças sutis em erros `400/403/500`, formulam hipóteses sobre a lógica
   de negócio, testam centenas de variações de BOLA/race condition e exploram CVEs via *patch-diffing*
   minutos após o commit público da correção.

Esta skill audita (`READ-ONLY` por padrão) e projeta defesas **assimétricas e proporcionais ao porte**
do projeto (consulte `../seguranca-web-completa/references/calibracao-complexidade-e-fp.md` para não
exigir aparato enterprise num app simples).

---

## Fluxo de auditoria e blindagem (4 frentes)

Consulte os padrões e implementações em `references/brute-force-infostealers-agentes-ia.md`:

### Frente 1 — Anti-Brute-Force Real (além do IP)
Audite todos os pontos de entrada de credencial (login, OTP/2FA, magic link, reset, API key, GraphQL):
- **Limite por conta-alvo e global (não só por IP):** há controle por `identificador_conta` + janela
  deslizante, sem causar *account lockout DoS* permanente para o dono legítimo?
- **Queima imediata de OTP/código:** um código 2FA/OTP de 6 dígitos é **invalidado após 3 a 5 palpites
  errados** no próprio desafio? *(Sem isso, 1 tentativa por IP a cada segundo quebra 6 dígitos!)*
- **Tarpitting seletivo (atraso progressivo 2–4s) + Proof-of-Work/Turnstile invisível:** encarece o
  ataque de proxy residencial sem bloquear humanos em CGNAT/redes móveis.
- **Passkeys (WebAuthn) + checagem de senhas vazadas (HIBP k-anonymity):** imune a phishing e a
  listas de credential stuffing.
- **Canais laterais fechados:** GraphQL bloqueia *alias batching* em mutations de auth? Endpoints
  legados/mobile aplicam exatamente a mesma política da web?

### Frente 2 — Anti-Infostealer, Sequestro de Sessão e LLMJacking
Assuma que um token/cookie pode ser copiado da máquina do usuário e verifique o raio de dano:
- **Refresh Token Rotation com Reuse Detection:** se um refresh token já rotacionado for reapresentado
  (sinal clássico de token clonado por infostealer!), o servidor **revoga toda a família de tokens**
  daquela sessão imediatamente?
- **Step-Up Authentication (reautenticação fresca < 5 min):** operações irreversíveis (trocar e-mail,
  senha, chave Pix/conta bancária de saque, gerar API key, desativar MFA, exportar base inteira)
  exigem prova fresca (Passkey/MFA/senha), impedindo que um cookie roubado tome a conta em definitivo?
- **Proteção de Identidades Não-Humanas (API Keys / Chaves de IA — Anti-LLMJacking):** chaves geradas
  pelo sistema são salvas apenas como **hash** no banco, têm escopo mínimo, teto de gasto (*hard cap*
  diário/mensal) e rotação fácil?

### Frente 3 — Anti-Agentes de IA Ofensiva (Cegar Oráculos + Velocidade Semântica + Honeytokens)
Agentes autônomos dependem de **contexto rico** e **ciclo rápido de tentativa-e-erro**. Quebre os dois:
1. **Secar oráculos de informação:**
   - Source maps (`.js.map`), GraphQL introspection, rotas Swagger/OpenAPI internas e headers de versão
     desligados em produção?
   - Erros uniformes em produção (sem devolver árvore de validação interna do ORM/banco nem diferenciar
     `403` de `404` onde revelar existência permite enumerar IDs privados)?
   - Schemas em modo **estrito** (`z.strict()` / `additionalProperties: false`), rejeitando campos
     extras sondados por agentes?
2. **Detecção de Velocidade Semântica (Anti-Enumeração BOLA):**
   - Sessão autenticada que acumula rajada de `403`/`404`/`422` em IDs distintos (ex.: > 15 recursos
     negados em 1 minuto) sofre revogação automática de sessão + alerta? *(Humano não erra 20 IDs por
     minuto; agente de IA varrendo BOLA sim.)*
3. **Decepção leve / Honeytokens (Zero Falso Positivo):**
   - Existe ao menos uma armadilha barata e invisível ao usuário real — **rota canário**
     (`/api/internal/export-admin`), **campo honeypot** (`is_superadmin_override`) ou **conta canário**
     no banco — que, se tocada, marca a sessão/IP com certeza absoluta de ataque automatizado, dispara
     alerta imediato e aplica *tarpit*?

### Frente 4 — Borda/WAF, Pagamentos/Pix, SMS Pumping, Omnichannel e Backups Imutáveis
Consulte `references/borda-fraude-mensageria-ransomware.md` e audite:
- **Bypasses de Middleware/Proxy e Vazamento do IP Real da VPS:** revalidação de auth na camada de
  dados (não depender só de `middleware.ts`), bloqueio de headers internos (`x-middleware-*`,
  `X-Original-URL`) e proteção do IP de origem atrás da Cloudflare (firewall restrito aos IPs da
  Cloudflare + Authenticated Origin Pulls mTLS).
- **Fraude em Pagamentos/Pix, Assinaturas e SMS/WhatsApp Pumping (AIT):** confirmação exclusivamente
  via webhook assinado validando valor/moeda/ordem de eventos; bloqueio de DDI internacional +
  disjuntor financeiro em envio de SMS/OTP; contenção de farm de trials.
- **Omnichannel Inbound e `postMessage`:** SSRF em `mediaUrl` de WhatsApp/Telegram, XSS no painel do
  atendente, `window.postMessage` validando `event.origin` exato.
- **Backups Imutáveis Anti-Ransomware:** garantir que o `.env` da aplicação **não** possua permissão de
  deletar os backups (`DeleteObject`), usando Object Lock (WORM) ou *pull backup* separado.

### Frente 5 — Resiliência contra Patch-Diffing por IA
- Dependências críticas monitoradas/atualizadas rapidamente + superfície pós-exploração mínima
  (container runtime sem shell/`curl`/compiladores e código read-only, quebrando o payload gerado pela
  IA mesmo se sair CVE zero-day num pacote).

---

## Proporcionalidade obrigatória por porte

| Porte do projeto | O que recomendar desta skill | O que NÃO exigir |
|---|---|---|
| **A1 — Mono-usuário / Pessoal** | Passkey/2FA forte, queima de OTP em 3 erros, tarpit de 2s em falha, `.js.map` off, 1 rota canário simples com alerta no Telegram/e-mail | Engine comportamental complexa, DBSC/DPoP, SIEM dedicado |
| **A2 — Comercial / B2C** | Acima + limite por conta sem lockout permanente, HIBP k-anonymity, Refresh Rotation com Reuse Detection, Step-Up em troca de senha/saque, contador de `403/404` por sessão | Hardware attestation nativo (salvo fintech/jogo competitivo) |
| **A3 / C3 — SaaS Crítico / Fintech** | Suíte completa: Step-Up estrito, honeytokens em rotas/campos/registros, revogação automática por velocidade semântica, DPoP/DBSC ou binding de sessão + cotas rígidas anti-LLMJacking | — |
