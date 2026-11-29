# Injeção, desserialização, XXE, XSS e SSRF

A raiz de toda injeção é a mesma: **dado controlado pelo usuário é interpretado como código, query,
estrutura ou destino privilegiado** porque foi misturado sem fronteira tipada. A defesa primária é
sempre **separar dado de código** (parametrização, schemas tipados, parsers seguros) e, na saída,
**escapar para o contexto exato**. Blocklist de caracteres é defesa frágil — sempre tem contorno.

---

## 1. SQL Injection (OWASP A05:2025)

### O que procurar
Concatenação ou interpolação de input em SQL, em qualquer stack:
- **PHP / ASP Classic:** `"SELECT ... WHERE id = " & Request("id")`, `mysqli_query` concatenado,
  `ADOConnection.Execute("... '" & campo & "'")`.
- **PHP moderno (Laravel / Doctrine):** `DB::raw()`, `whereRaw()`, `orderByRaw()`, `selectRaw()` com
  `$variavel` interpolada dentro da string; PDO sem `prepare` ou com `ATTR_EMULATE_PREPARES` mal
  combinado.
- **Node / TS (Prisma / TypeORM / Sequelize / Knex):** `$queryRawUnsafe`, `$executeRawUnsafe`,
  `.query(\`... \${x}\`)`, `where("nome = '" + x + "'")`.
- **Python / .NET / Go:** f-strings em `cursor.execute(f"...")`, `RawSQL`, `FromSqlRaw` concatenado,
  `fmt.Sprintf` em `db.Query`.

### Armadilhas que geram falso `PASS`
- **ORM não é imunidade:** métodos `*Raw*` com template string injetam exatamente igual a SQL cru.
- **Identificadores (`ORDER BY`, coluna, tabela) não aceitam placeholder `?`:** aqui a defesa
  obrigatória é **allowlist estrita** mapeada no servidor, nunca escape manual.
- **SQLi de segunda ordem:** dado salvo com binding num endpoint, mas lido do banco depois e
  concatenado em outra query ou procedure dinâmica.

### Critério
- **FAIL:** qualquer input alcançando string SQL sem binding nem allowlist estrita.
- **WARN:** cast parcial ou sanitização manual onde caberia prepared statement/allowlist.
- **PASS:** 100% de parâmetros ligados + allowlist para identificadores dinâmicos.

---

## 2. NoSQL Injection

Em bancos de documento (MongoDB, CouchDB), quando o parser aceita JSON/querystring aninhada
(`?senha[$ne]=`), o input chega como **objeto operador** (`{"$ne": null}`, `{"$gt": ""}`,
`{"$where": "..."}`) em vez de string primitiva, autenticando sem senha ou varrendo coleções.

- **FAIL:** `req.body`/`req.query` repassado direto ao filtro do banco sem validar tipo primitivo.
- **PASS:** validação estrita de schema garantindo `string`/`number` primitivos + desabilitar
  operadores de script (`$where`).

---

## 3. Injeção de comando OS e avaliação de código (`eval`)

### O que procurar
- `exec`, `execSync`, `shell_exec`, `system`, `passthru`, `proc_open`, `popen`, `WScript.Shell.Run`,
  `subprocess.Popen(..., shell=True)`, `Runtime.exec`, `eval`, `new Function`, `vm.runInNewContext`
  (que **não** é sandbox de segurança no Node!).
- **Argument Injection:** mesmo usando `execFile("git", [argUsuario])` sem shell, passar input
  começando com `-` (`--upload-pack=...`, `-oProxyCommand=...`) injeta flags perigosas no binário!

### Critério
- **FAIL crítico:** input concatenado em comando de shell ou `eval`; ou flag controlada por usuário
  em binário sensível (`git`, `tar`, `ssh`, `curl`, `convert`).
- **PASS:** APIs sem shell (`execFile`/`spawn` com `shell: false`) + separador `--` ou allowlist
  estrita bloqueando argumentos iniciados por `-`.

---

## 4. SSTI, LDAP, XPath e CRLF / Header Injection

- **SSTI (Server-Side Template Injection):** input do usuário passado como **string do template**
  (`Twig::createTemplate($input)`, `render_template_string(input)`, `ejs.render(input)`) em vez de
  variável de contexto → leva direto a RCE (`{{7*7}}`, `${...}`).
- **LDAP / XPath:** filtros montados por concatenação sem escape específico da RFC.
- **CRLF / HTTP Header / SMTP Header Injection:** `\r\n` em valores de header HTTP ou assunto/remetente
  de e-mail permitindo injetar `Set-Cookie`, dividir resposta HTTP ou adicionar `Bcc:` oculto.
- **CSV / Spreadsheet Formula Injection:** exportações `.csv`/`.xlsx` (relatórios de leads, pedidos,
  candidatos, financeiro) gravando células iniciadas por `=`, `+`, `-`, `@`, `\t` ou `\r` sem
  neutralização — ao abrir no Excel/Sheets, a planilha executa fórmulas externas (`=HYPERLINK(...)`)
  e exfiltra células vizinhas!
- **ReDoS (Regular Expression DoS):** expressões regulares com repetição aninhada ambígua
  (`^([a-zA-Z0-9]+)+$`) avaliadas sobre input longo sem limite prévio de tamanho, travando a thread
  de eventos com poucos bytes.

---

## 5. Desserialização insegura e XXE (OWASP A08:2025)

### a) Desserialização insegura
Reconstruir objetos complexos a partir de bytes/texto controlados pelo cliente dispara *magic methods*
(`__wakeup`, `__destruct` em PHP/Laravel/Zend; `__reduce__` em Python) e leva a RCE imediato:
- **PHP:** `unserialize($input)` sem `allowed_classes => false`, ou Phar deserialization (`phar://` em
  funções de arquivo como `file_exists`/`getimagesize`).
- **Python:** `pickle.loads`, `yaml.load` sem `SafeLoader`, `jsonpickle`.
- **.NET / Java:** `BinaryFormatter`, `NetDataContractSerializer`, `TypeNameHandling.All` no
  Newtonsoft.Json, `ObjectInputStream` em Java.
- **JS / React Flight:** bibliotecas antigas de serialização (`node-serialize`) ou versões sem patch
  do protocolo RSC Flight.

### b) XXE (XML External Entity)
Parsers XML que resolvem entidades externas (`<!ENTITY xxe SYSTEM "file:///etc/passwd">` ou SSRF via
`http://169.254.169.254`) ao ler XML, SOAP, SAML, SVG, DOCX ou XLSX:
- **Procure:** `LIBXML_NOENT` habilitado em PHP, `DocumentBuilderFactory` em Java sem desativar
  `DOCTYPE`/external entities, `lxml.etree` com `resolve_entities=True` em Python.

### Critério
- **FAIL crítico:** `unserialize`/`pickle`/`yaml.load` inseguro sobre dado externo; parser XML com
  entidades externas ativas.
- **PASS:** formatos apenas de dados (`JSON.parse` + schema) e entidades externas/`DOCTYPE`
  desabilitados em todo parser XML.

---

## 6. XSS (Cross-Site Scripting) e Prototype Pollution

### a) XSS (Refletido, Armazenado, DOM e via URL `javascript:`)
- **Bypasses explícitos de auto-escape:** `dangerouslySetInnerHTML`, `v-html`, `[innerHTML]`,
  `{!! $x !!}` (Blade), `<%- x %>` (EJS), `|safe` (Django/Jinja), `innerHTML`, `document.write`,
  `Response.Write` sem `Server.HTMLEncode`, `echo` cru em PHP.
- **Links dinâmicos (`href` / `src`) em React/Vue:** o auto-escape de JSX **não** bloqueia
  `<a href={urlDoUsuario}>` quando `urlDoUsuario` é `"javascript:alert(1)"` ou `"data:text/html..."`!
- **Markdown renderizado sem sanitização HTML pós-parse** (`marked` / `remark` com HTML cru ativo).

### b) Prototype Pollution (JS/TS)
- Deep merge/clone recursivo (`_.merge`, `Object.assign` aninhado caseiro, parser de query string sem
  limite) aceitando `__proto__`, `constructor` ou `prototype` — polui `Object.prototype` e pode
  escalar para XSS no cliente ou RCE/bypass de autorização no Node.

### Critério
- **FAIL:** dado não confiável em sink HTML/DOM sem sanitizador de allowlist (DOMPurify), `href`
  aceitando `javascript:`, ou deep merge vulnerável a `__proto__`.
- **PASS:** escape por contexto + validação de esquema `https?:` em URLs + sanitização com DOMPurify
  quando HTML rico for indispensável + CSP restritiva (`references/fix-injecao.md`).

---

## 7. SSRF (Server-Side Request Forgery — OWASP A01:2025)

Qualquer funcionalidade onde o usuário influencia uma URL buscada pelo servidor (preview de link,
importação por URL, geração de PDF via headless browser/wkhtmltopdf, webhook customizado, avatar
remoto).

### Armadilhas clássicas de bypass que você deve procurar
- Validar só com `url.hostname` ou blocklist textual de `"localhost"` / `"127.0.0.1"`, esquecendo:
  - **Metadata de cloud:** `169.254.169.254` (AWS/GCP/Azure), `fd00:ec2::254` (AWS IPv6),
    `metadata.google.internal`, `100.100.100.200` (Alibaba).
  - **IPv6 e representações alternativas:** `[::1]`, `[::ffff:127.0.0.1]`, `fc00::/7`, `fe80::/10`,
    `0.0.0.0`, IP decimal (`2130706433`), octal (`0177.0.0.1`) ou hexadecimal.
  - **Redirecionamento HTTP (301/302/307):** URL inicial aponta para domínio externo válido, que
    responde `302 Location: http://169.254.169.254/latest/meta-data/`.
  - **DNS Rebinding (TOCTOU de DNS):** na hora da validação, `atacante.com` resolve para IP público
    `1.2.3.4` (`TTL=0`); milissegundos depois, quando o `fetch` conecta, resolve para `127.0.0.1`.
  - **HTML → PDF (`wkhtmltopdf`, Puppeteer):** `<iframe src="http://169.254.169.254">` ou
    `file:///etc/passwd` injetado no HTML que vira PDF!

### Critério
- **FAIL:** URL externa buscada sem restrição de destino, ou HTML não confiável renderizado em
  gerador de PDF com rede/file local abertos.
- **WARN:** bloqueio de IPs privados feito antes da requisição sem fixar o IP resolvido (vulnerável
  a DNS rebinding/redirect) ou sem cobrir IPv6.
- **PASS:** allowlist estrita de domínios OU agente HTTP customizado que resolve o DNS uma única vez,
  bloqueia todas as faixas internas IPv4/IPv6, conecta direto no IP validado e não segue redirects
  cegos (`references/fix-injecao.md`).
