# Playbooks rápidos de armadilhas por Stack (Web, BaaS, Backend e Mobile/Desktop)

Guia prático das falhas reais mais comuns em cada ecossistema moderno e legado. Consulte apenas os
blocos correspondentes às tecnologias detectadas no projeto auditado.

---

## 1. Next.js / React / Vue / Node / NestJS / Prisma

1. **Defesa em profundidade além do `middleware.ts`:** nunca use `middleware.ts` como **única** barreira
   de autorização (lição direta do CVE-2025-29927 e de furos em `matcher`). Toda Server Action
   (`'use server'`), Route Handler e query sensível em RSC deve validar sessão e escopo numa camada de
   dados (*Data Access Layer*).
2. **Vazamento silencioso em Props de RSC → Client Component:** passar o objeto inteiro do banco
   (`prisma.user.findUnique()`) para um componente `"use client"` serializa `password_hash`, tokens e
   campos internos no payload da página. Use `select` explícito ou DTO.
3. **`next/image` com `remotePatterns: [{ hostname: '**' }]`:** transforma `/_next/image?url=...` num
   proxy aberto sujeito a DoS de imagem e SSRF. Restrinja aos domínios reais de CDN/storage.
4. **Prisma Raw e `undefined` perigoso:** use sempre tagged template `` prisma.$queryRaw`...` `` (nunca
   `$queryRawUnsafe`), e valide parâmetros antes de `deleteMany`/`updateMany` — passar `where: { id: undefined }`
   quando o filtro vem vazio pode afetar registros demais!
5. **NestJS Guards esquecidos ou ordem de Pipes:** preferir `APP_GUARD` global (*default-deny*) com
   decorator `@Public()` explícito, e `ValidationPipe({ whitelist: true, forbidNonWhitelisted: true })`
   global contra mass assignment e prototype pollution.

---

## 2. Supabase / PostgREST e Firebase / Firestore (BaaS)

1. **`SUPABASE_SERVICE_ROLE_KEY` ou Firebase Admin SDK no cliente (`FAIL` catastrófico):** chaves
   administrativas ignoram 100% das regras de segurança. Só podem existir no servidor.
2. **Supabase — Tabela em `public` sem RLS ou Policy incompleta:** toda tabela no schema `public` fica
   exposta na API REST com a `ANON_KEY`. Exija `ENABLE ROW LEVEL SECURITY`, garanta `WITH CHECK` em
   `INSERT`/`UPDATE` (não só `USING`), proteja funções `SECURITY DEFINER` (`SET search_path = public, pg_temp`
   + checar `auth.uid()`) e **nunca** leia `role`/`tenant_id` de `user_metadata` (editável pelo próprio
   usuário!) — use `app_metadata` ou tabela protegida.
3. **Firebase / Firestore — Regra `if request.auth != null` global:** erro clássico de projetos indie e
   startups (`allow read, write: if request.auth != null;`) que permite a **qualquer** usuário logado
   ler ou apagar todo o banco de todos os clientes! Amarre sempre a `request.auth.uid == resource.data.ownerId`
   e valide os campos permitidos na escrita.

---

## 3. Python (FastAPI / Django / Flask / SQLAlchemy)

1. **FastAPI sem `response_model` explícito (BOPLA):** retornar diretamente a instância SQLAlchemy/ORM
   na rota serializa colunas sensíveis (`hashed_password`, tokens internos). Defina sempre um schema
   Pydantic de saída (`response_model=UserPublicOut`) separado do modelo de banco.
2. **Desserialização e YAML (`pickle`, `yaml.load`):** nunca usar `pickle.loads` em cache/fila/cookie
   acessível a entrada não confiável; usar sempre `yaml.safe_load()` em vez de `yaml.load()`.
3. **Django — `DEBUG=True`, `@csrf_exempt`, `mark_safe` e `RawSQL`:** conferir `DEBUG = False`,
   `ALLOWED_HOSTS` explícito, cookies `SESSION_COOKIE_SECURE` / `CSRF_COOKIE_SECURE`, e auditar todo
   uso de `mark_safe()`, `|safe`, `.extra()` e `RawSQL()`.
4. **Requests SSRF e TLS desligado:** bloquear `verify=False` em `requests`/`httpx` e nunca seguir
   redirects automáticos (`allow_redirects=False`) ao buscar URLs informadas por usuários.

---

## 4. Laravel / PHP Moderno / Livewire e Legado (PHP cru / ASP Classic)

1. **Laravel Mass Assignment (`$guarded = []`):** preferir `$fillable` estrito + FormRequest explícito
   que nunca aceite `role`, `is_admin`, `tenant_id` ou `saldo`.
2. **Laravel Nested Route Binding sem `scopeBindings()`:** em `/empresas/{empresa}/pedidos/{pedido}`,
   ative `->scopeBindings()` para garantir que `{pedido}` pertença de fato à `{empresa}` da URL.
3. **Livewire sem `#[Locked]`:** propriedades `public` em componentes Livewire trafegam no JSON do
   cliente e podem ser editadas no DevTools; trave IDs/escopos com `#[Locked]` e revalide na action.
4. **`APP_KEY` vazada e painéis de debug:** `APP_DEBUG=true` ou vazamento de `APP_KEY` permite RCE via
   desserialização de payload/cookie; proteger ou desligar Telescope/Horizon/Ignition em produção.
5. **ASP Classic / PHP legado:** evitar `On Error Resume Next` sem checar `Err.Number` (*fail-open*);
   usar `ADODB.Command` / `PDO::prepare` parametrizados; impedir download de `.inc`/`.bak`/`.env` e
   desligar execução de scripts na pasta de uploads.

---

## 5. Go, C# (ASP.NET Core) e Java (Spring Boot)

1. **Go:**
   - Importar `_ "net/http/pprof"` usando `http.DefaultServeMux` expõe `/debug/pprof` (dump de memória
     e goroutines) publicamente! Use sempre roteador próprio isolado.
   - Confundir `text/template` com `html/template` gera XSS direto.
   - Ler `r.Body` com `io.ReadAll` sem `http.MaxBytesReader` permite derrubar o processo por falta de RAM (OOM).
2. **C# / ASP.NET Core:**
   - `[AllowAnonymous]` esquecido ou sobrepondo `[Authorize]` de forma inesperada; over-posting ao
     receber a entidade do Entity Framework direto no Controller em vez de um `Record`/DTO de entrada.
   - `FromSqlRaw($"... {input}")` concatenado (vulnerável) vs `FromSqlInterpolated` (parametrizado).
3. **Java / Spring Boot:**
   - **Spring Actuator exposto:** `management.endpoints.web.exposure.include=*` abre `/actuator/env`
     (segredos), `/actuator/heapdump` (sessões e chaves na RAM!) e `/actuator/mappings`.
   - Injeção de **SpEL (Spring Expression Language)** ao avaliar expressões com dados do request, e
     regras de `SecurityFilterChain` com ordem incorreta liberando sub-rotas.

---

## 6. Mobile (React Native / Expo / Flutter) e Desktop (Electron / Tauri)

1. **Segredo de servidor dentro do aplicativo:** qualquer chave dentro de APK, IPA ou pacote Electron
   é extraível em minutos com `strings`/`jadx`/`asar extract`. O app nunca fala direto com provedores
   pagos (OpenAI, S3 admin, gateway) usando chave secreta — passa pelo seu backend autenticado.
2. **Armazenamento local inseguro:** tokens de sessão no mobile devem ficar em **SecureStore / Keychain
   / EncryptedSharedPreferences**, não em `AsyncStorage` / `SharedPreferences` em texto puro.
3. **Deep Links e WebViews:** validar esquema/host em Deep Links (impedindo abrir WebView interna em URL
   controlada pelo atacante repassando headers de auth!) e nunca ligar `javaScriptEnabled` + acesso a
   `file://` para conteúdo externo.
4. **Electron / Tauri (XSS virando RCE no computador do usuário):** em Electron, manter obrigatoriamente
   `contextIsolation: true`, `nodeIntegration: false` e `sandbox: true`, expondo apenas canais IPC
   mínimos e tipados no `preload.js` (e validando `senderFrame.url` no processo `main`).
