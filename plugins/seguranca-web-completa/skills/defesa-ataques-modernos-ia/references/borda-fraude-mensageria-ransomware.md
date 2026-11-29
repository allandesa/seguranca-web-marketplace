# Borda/WAF, Fraudes de Pagamento/SMS, Omnichannel, `postMessage` e Backups Imutáveis

Complementa `brute-force-infostealers-agentes-ia.md` com os vetores que mais geram prejuízo
financeiro direto, bypass de perímetro e perda catastrófica em produção.

---

## 1. Bypasses de Middleware, Reverse Proxy e Vazamento do IP Real (Edge Security)

### a) Spoofing de headers internos e bypass de Middleware (ex.: classe CVE-2025-29927)
Confiar **somente** num middleware de borda (Next.js `middleware.ts`, regras de path no Nginx/Kong)
para proteger rotas inteiras é ponto único de falha:
- Cabeçalhos internos forjados pelo cliente (`x-middleware-subrequest`, `X-Original-URL`,
  `X-Rewrite-URL`, `X-Custom-IP-Authorization`) ou diferenças de normalização de URL entre proxy e
  aplicação (`/api/admin;v=1`, `/%2e/admin`, barras duplas `//`, maiúsculas/minúsculas) já permitiram
  pular autenticação em frameworks inteiros.
- **Defesa obrigatória (Defense-in-Depth):**
  1. Filtrar/remover cabeçalhos internos reservados no reverse proxy antes de chegar ao app;
  2. Manter os frameworks de borda estritamente atualizados;
  3. **Sempre validar sessão, `tenant_id` e permissão na camada de dados / controller / Server Action**
     (*Data Access Layer*), nunca assumindo que "se passou pelo middleware de URL, está autorizado".

### b) Vazamento do IP de Origem por trás da Cloudflare / WAF
Se o domínio usa Cloudflare (WAF, rate limit, Turnstile, DDoS), mas o atacante descobre o **IP real da
VPS/ALB** (via histórico de DNS, registro SPF/MX apontando para o mesmo servidor, certificado TLS
exposto no Censys/Shodan ou requisição SSRF/webhook saindo direto da VPS), ele envia requisições
direto para `https://<IP-REAL-DA-VPS>` com header `Host: seuapp.com`, **ignorando 100% da Cloudflare!**
- **Defesa obrigatória:** configurar o firewall da VPS/Security Group para aceitar tráfego `80/443`
  **exclusivamente dos ranges de IP oficiais da Cloudflare** + ativar **Authenticated Origin Pulls
  (mTLS)** no Nginx/Caddy/ALB (rejeitando qualquer pacote TLS sem certificado cliente da Cloudflare) e
  nunca usar a mesma VPS da API para envio direto de SMTP.

---

## 2. Fraude em Pagamentos, Pix, Assinaturas SaaS e SMS/WhatsApp Pumping

### a) Armadilhas em Checkout, Pix e Assinaturas (Stripe, Asaas, Pagar.me, Mercado Pago)
- **Confiar em redirect de sucesso no frontend (`?pago=true` / `?session_id=...`):** liberação de
  saldo, plano ou produto **só** pode ocorrer via webhook server-to-server assinado (ou consulta
  direta autenticada do backend à API do gateway confirmando `status === "PAID"` **e** que `valor`,
  `moeda` e `customer/tenant_id` batem com o pedido interno!).
- **Eventos de webhook fora de ordem:** `customer.subscription.updated` atrasado chegando *depois* de
  `customer.subscription.deleted` e reativando um cliente cancelado! Compare o timestamp/versão do
  evento ou consulte o estado atual no gateway antes de regredir status.
- **Corrida de estorno vs saque/consumo:** bloquear saldo pendente ou consumir atomicamente para
  impedir pedir reembolso/chargeback no mesmo milissegundo em que transfere/consome créditos.

### b) SMS Pumping / WhatsApp Toll Fraud (Artificially Inflated Traffic — AIT)
Bots disparam milhares de requisições em endpoints públicos `/enviar-otp` ou `/convidar` usando
números internacionais de tarifa premium em conluio com rotas de telecom, gerando faturas de dezenas
de milhares de reais em poucas horas.
- **Defesa obrigatória (quando envia SMS/voz/WhatsApp pago):**
  1. **Allowlist geográfica de DDI:** se o produto atende só o Brasil, aceite apenas `+55` por padrão!
  2. Exigir desafio anti-bot invisível (Turnstile / Proof-of-Work) + rate limit rígido por IP, prefixo
     de operadora (`/24` ou prefixo telefônico) e sessão antes de disparar mensagem externa.
  3. **Disjuntor financeiro (*circuit breaker*):** teto máximo de envios por hora; se ultrapassar,
     pausar canal de SMS automaticamente e alertar o operador.

### c) Farm infinito de Trial / Créditos Grátis (Abuso de Onboarding)
Em produtos que dão créditos iniciais (tokens de IA, disparos, consultas de CPF/jurídicas), atacantes
automatizam criação de contas (`usuario+1@gmail.com`, domínios descartáveis) ou apagam/recriam a
organização para resetar a cota.
- **Defesa:** normalizar e-mail canônico apenas para detecção de risco (nunca para login!), bloquear
  listas de domínios descartáveis em trials com custo real e amarrar o benefício único a identificador
  forte (telefone verificado, CPF/CNPJ ou meio de pagamento validado).

---

## 3. Segurança em Omnichannel (WhatsApp / Telegram / E-mail Inbound) e `postMessage`

### a) Entrada via WhatsApp, Telegram e E-mail para CRMs / Atendentes / Agentes
- **SSRF no download de mídia:** webhooks de mensageria trazem `mediaUrl`; antes de o backend baixar o
  áudio/imagem/PDF, valide que o hostname pertence estritamente ao CDN oficial do provedor (ex.:
  `*.whatsapp.net`, `*.fbsbx.com`, `api.telegram.org`) + proteção anti-DNS-rebinding.
- **XSS no painel do operador:** nome de perfil do WhatsApp, legenda de mídia, assunto de e-mail ou
  vCard renderizados no painel Kanban/chat do atendente sem escape roubam a sessão do **operador/admin**!
- **Injeção em agentes de atendimento:** mensagem de WhatsApp/Telegram é 100% conteúdo não confiável
  (`B` na Trifecta) — nunca permita que o agente dispare ações administrativas internas ou consulte
  dados de outros clientes a partir dessa conversa.

### b) `window.postMessage` inseguro e Tabnabbing
- **Recepção sem validar `event.origin`:** `window.addEventListener("message", (e) => ...)` sem
  comparar `e.origin` contra allowlist exata (`https://checkout.parceiro.com`) — cuidado com regex
  frouxa como `e.origin.includes("meusite.com")`, que aceita `https://meusite.com.atacante.com`!
- **Envio com wildcard `"*"`:** nunca enviar tokens, dados de sessão ou PII usando
  `alvo.postMessage(dadosSensiveis, "*")`; especifique sempre a origem exata de destino.

---

## 4. Resiliência de Backups contra Ransomware e Destruição ("Regra da Chave Separada")

Um erro estrutural comum em SaaS enxutos e VPS: o `.env` da aplicação contém uma chave AWS/S3/R2 que
possui permissão de leitura **e exclusão** no mesmo bucket onde ficam os backups do banco! Se o
atacante conseguir ler o `.env` (ou RCE no container), ele criptografa/apaga o banco de produção **e
deleta todos os backups** em segundos.

### Padrão proporcional de proteção
- **Projetos C1/C2 (VPS simples):** o script de backup usa credencial *write-only* (sem
  `DeleteObject` para arquivos antigos, deixando a expiração por *Lifecycle Policy* do painel cloud!)
  ou um servidor/conta externa puxa o backup (*pull backup*), nunca deixando chave de deleção de
  backup dentro do `.env` da aplicação web.
- **Projetos C3 (Financeiro / Jurídico / Saúde / SaaS crítico):** ativar **Object Lock / WORM
  (Imutabilidade)** no bucket de backup por janela mínima (ex.: 14–30 dias), backups cifrados e teste
  automatizado periódico de restauração.
