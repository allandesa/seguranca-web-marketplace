# Upload de arquivos, descompactação, path traversal e permissões

Upload inseguro, extração de pacotes, path traversal e permissões frouxas no servidor formam uma
cadeia direta para **execução remota de código (RCE)**, **XSS armazenado** ou **vazamento de `.env`
e código-fonte**.

---

## 1. Upload inseguro de arquivos

### Vetores que você deve auditar um a um

**a) Execução direta do arquivo no servidor (Webshell → RCE).**
O arquivo cai dentro da webroot (`public/`, `wwwroot/`, `uploads/`) e o servidor web interpreta
extensões dinâmicas (`.php`, `.phtml`, `.phar`, `.asp`, `.aspx`, `.cer`, `.asa`, `.jsp`, `.cshtml`).
- **FAIL crítico** se confirmado.

**b) Validação apenas por extensão ou `Content-Type` do cliente / blocklist.**
`Content-Type` e `originalname` vêm do atacante. Blocklists deixam passar `.pHp5`, dupla extensão
`fatura.pdf.php`, `.htaccess` / `web.config` (sobrescrevendo regras do próprio diretório!) ou
arquivos polyglot.

**c) XSS armazenado, XXE e exploits de parser de imagem via upload.**
- **SVG, HTML, XML:** um `.svg` é um documento XML válido que aceita `<script>onload=...` (XSS na
  mesma origem se servido inline!) e entidades externas (XXE em conversores server-side).
- **DOCX / XLSX / PDF / NFe XML:** documentos Office são ZIPs de XMLs; parsers mal configurados
  sofrem XXE ou SSRF.
- **Processadores de imagem (ImageMagick / Ghostscript):** versões desatualizadas ou `policy.xml`
  aberta sofrem RCE/LFI ao converter arquivos forjados (*ImageTragick*).

**d) Vazamento de PII em metadados (EXIF / GPS) e falta de cotas.**
- Fotos enviadas por usuários carregam coordenadas GPS exatas e dados do aparelho nos metadados EXIF;
  republicá-las sem limpar EXIF expõe a localização física dos titulares (risco LGPD).
- Upload sem teto de bytes, timeout lento (Slowloris) ou cota por usuário causa DoS de disco/memória
  e *denial-of-wallet* em S3/cloud.
- Em upload direto ao S3/GCS via **Presigned URL**: URL gerada sem restringir `Content-Length-Range`,
  `Content-Type` ou chave prefixada pelo `tenant_id`/`user_id` permite subir gigabytes ou sobrescrever
  objeto de outro cliente!

### Critério
- **FAIL:** upload em diretório executável; validação só por extensão/`Content-Type` do cliente; SVG/
  HTML servido inline no mesmo domínio da aplicação; presigned URL permitindo sobrescrever chave de
  terceiro.
- **WARN:** falta verificação de magic bytes, limpeza de EXIF em fotos públicas ou cota de tamanho.
- **PASS:** destino fora da webroot (ou object storage privado) + allowlist por magic bytes + nome
  UUID gerado no servidor + domínio isolado / `Content-Disposition: attachment` + limites de tamanho.

---

## 2. Descompactação insegura — Zip Slip e Zip Bomb

Sempre que o sistema aceita `.zip`, `.tar`, `.gz`, `.rar` (importação em lote, pacotes, backups,
temas/plugins):

- **Zip Slip (Path Traversal dentro do arquivo compactado):** uma entrada interna do ZIP tem nome
  `../../../../var/www/html/shell.php` ou symlink apontando para fora do diretório de destino. Ao
  extrair (`adm-zip`, `ZipArchive::extractTo`, `tar`, `zipfile.extractall`), o arquivo sobrescreve
  código ou chaves SSH fora da pasta temporária!
- **Zip Bomb / Descompressão exaustiva:** arquivo de 40 KB que expande para 40 GB na RAM/disco, ou
  possui dezenas de milhares de entradas minúsculas travando I/O.

### Critério
- **FAIL crítico:** extração de arquivo compactado de usuário sem validar o path canônico de **cada
  entrada** nem bloquear symlinks internos.
- **WARN:** extração sem limite de tamanho total descomprimido e número máximo de arquivos.
- **PASS:** iteração entrada por entrada validando confinamento canônico, rejeitando symlinks e
  abortando ao atingir teto de bytes descomprimidos/contagem de entradas.

---

## 3. Path Traversal, Symlinks e LFI / RFI

### O que procurar
- Caminhos montados com input: `fs.readFile(base + "/" + req.query.arq)`, `Server.MapPath(Request("f"))`,
  `send_file`, `Storage::download($input)`.
- **Armadilha 1 — Sanitizar `../` com `.replace("../", "")`:** contornável trivialmente por `....//`
  ou dupla codificação (`..%252f`).
- **Armadilha 2 — `startsWith(baseDir)` sem separador final:** se `baseDir` é `/app/uploads`, o
  caminho `/app/uploads_secretos/chave.pem` passa em `startsWith("/app/uploads")`! Precisa exigir
  `baseDir + path.sep`.
- **Armadilha 3 — Symlinks e case-insensitivity:** `path.resolve` é puramente textual — **não**
  resolve links simbólicos (`fs.realpath` resolve!). Em Windows e macOS (APFS padrão), comparar
  caminhos com case diferente pode falhar na validação ou permitir acesso a arquivos reservados do
  Windows (`CON`, `NUL`, alternate data streams `arquivo.asp::$DATA` em sistemas legados).
- **LFI / RFI:** `include`/`require` dinâmico com input em PHP/ASP.

### Critério
- **FAIL crítico:** leitura/escrita/include de path com input sem canonicalização + confinamento real.
- **WARN:** usa `path.resolve` sem separador final ou sem `realpath` onde symlinks são possíveis.
- **PASS:** seleção por ID no banco mapeado para chave interna (o usuário nunca envia path) **ou**
  canonicalização via `realpath` + verificação estrita `base + path.sep` (`references/fix-upload-arquivos.md`).

---

## 4. Permissões de pasta, arquivos expostos e postura do servidor

### O que procurar
- **Arquivos sensíveis dentro da webroot baixáveis por HTTP:** `/.env`, `/.git/HEAD`, `/web.config`,
  `/composer.lock`, `/phpinfo.php`, dumps `/*.sql`, `/*.bak`, `/*.zip`, source maps `.js.map` com
  lógica proprietária/segredos em produção, logs de aplicação.
- **Permissões excessivas no SO:** `chmod 777` em código/Dockerfile/deploy; `.env` com `644` em
  servidor compartilhado; diretório de upload com flag de execução ativa (no IIS: *Handler Mappings*
  com `Script`/`Execute` em vez de somente `Read`).
- **Processo privilegiado:** aplicação web ou container rodando como `root` / `NT AUTHORITY\SYSTEM`
  / Administrador local, ou com permissão de escrita sobre o próprio código-fonte em runtime.

### Critério
- **FAIL:** `.env`/`.git`/dump acessível via HTTP; upload com execução ativa; processo web rodando
  como `root`/Admin; `chmod 777` em produção.
- **WARN:** código-fonte gravável pelo próprio processo de runtime; source maps privados expostos.
- **PASS:** sensíveis fora da webroot e bloqueados no servidor; privilégio mínimo em processo (`600`
  para segredos, código read-only para o worker) e upload sem execução (`references/fix-upload-arquivos.md`).
