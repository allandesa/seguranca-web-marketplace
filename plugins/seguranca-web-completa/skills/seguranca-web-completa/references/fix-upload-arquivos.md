# Correção — upload seguro, anti-Zip-Slip, path traversal e permissões

Controles cumulativos + critérios + bateria obrigatória de testes de regressão.

---

## 1. Upload seguro — os 7 controles obrigatórios

1. **Destino fora da webroot (ou bucket S3/GCS/R2 privado sem ACL pública).** Se o servidor local
   precisar servir estáticos na webroot, desligue a execução de scripts no diretório de uploads (Nginx:
   não passar `.php` ao FastCGI nesse `location`; Apache: `SetHandler none` + `Options -ExecCGI`;
   IIS: *Execute Permissions = None / Read only*).
2. **Allowlist validada pelos magic bytes reais do buffer** (ex.: `file-type` no Node, `finfo_buffer`
   no PHP, `python-magic`), ignorando `Content-Type` e extensão enviados pelo cliente.
3. **Nome gerado 100% no servidor (`UUID`)** + extensão fixa derivada do MIME real detectado.
4. **Re-encodificação / limpeza de EXIF para imagens públicas** (ex.: passar por `sharp` / `libvips`
   atualizado removendo metadados GPS/EXIF e destruindo payloads polyglot). Nunca servir `.svg` ou
   `.html` de usuário inline no domínio da aplicação.
5. **Limites rígidos de tamanho, contagem de arquivos e timeout de upload**; em Presigned URLs de
   S3/GCS, assinar `Content-Length-Range`, `Content-Type` exato e chave gerada no backend
   (`tenants/${tenantId}/uploads/${uuid}.pdf`).
6. **Entrega segura:** servir a partir de domínio isolado *cookie-less* (`usercontent.exemplo.com`),
   com `X-Content-Type-Options: nosniff`, `Content-Security-Policy: sandbox` e
   `Content-Disposition: attachment` para documentos.
7. **Scan antimalware assíncrono** antes de liberar download para terceiros quando o negócio compartilha
   arquivos entre usuários diferentes.

---

## 2. Descompactação segura (Anti-Zip-Slip e Anti-Zip-Bomb)

Nunca chame `extractAll()` cego sobre arquivo enviado por usuário. Valide cada entrada antes de
gravar em disco:
```js
import path from "node:path";

const MAX_ARQUIVOS = 200;
const MAX_BYTES_TOTAIS = 50 * 1024 * 1024; // 50 MB descomprimidos

async function extrairEntradaSegura(entradas, dirDestinoAbsoluto) {
  const base = path.resolve(dirDestinoAbsoluto) + path.sep;
  let totalBytes = 0;

  if (entradas.length > MAX_ARQUIVOS) throw new Error("Excesso de arquivos no pacote");

  for (const entrada of entradas) {
    if (entrada.isSymbolicLink) throw new Error("Symlinks não são permitidos no pacote");
    const destinoFinal = path.resolve(dirDestinoAbsoluto, entrada.name);
    if (!destinoFinal.startsWith(base)) {
      throw new Error("Tentativa de Zip Slip bloqueada");
    }
    // Ler stream contando bytes reais (não confiar só no header uncompressedSize do ZIP!)
    for await (const chunk of entrada.openReadStream()) {
      totalBytes += chunk.length;
      if (totalBytes > MAX_BYTES_TOTAIS) throw new Error("Limite de descompressão excedido");
      await gravarChunk(destinoFinal, chunk);
    }
  }
}
```

---

## 3. Path Traversal e Symlinks → ID opaco ou `realpath` confinado

**Padrão A (preferido):** o cliente passa apenas o `id` do registro; o servidor valida posse/tenant
no banco e lê a chave fixa salva por ele mesmo no upload. O usuário nunca fornece nome ou caminho.

**Padrão B (quando precisa resolver caminho relativo existente):** resolver tanto a base quanto o
alvo com `fs.realpath` (que expande `../` **e** links simbólicos) e exigir o separador de diretório:
```js
import fs from "node:fs/promises";
import path from "node:path";

async function resolverArquivoConfinado(diretorioBase, caminhoRelativoUsuario) {
  if (caminhoRelativoUsuario.includes("\0")) throw new Error("Null byte inválido");
  const baseReal = await fs.realpath(diretorioBase);
  const candidato = path.resolve(baseReal, caminhoRelativoUsuario);
  const alvoReal = await fs.realpath(candidato);

  const prefixo = baseReal.endsWith(path.sep) ? baseReal : baseReal + path.sep;
  const ok = process.platform === "win32"
    ? alvoReal.toLowerCase().startsWith(prefixo.toLowerCase())
    : alvoReal.startsWith(prefixo);

  if (!ok) throw new Error("Acesso fora do diretório permitido");
  return alvoReal;
}
```
Para LFI (`include`/`require`), substituir qualquer concatenação por mapa estático fechado de chaves.

---

## 4. Permissões de arquivos e servidor → privilégio mínimo

- Mover código-fonte, `.env` e `.git` para **fora** da pasta pública (`public/` é a única webroot)
  **e** adicionar bloqueio explícito no Nginx/Apache/IIS para arquivos ocultos (`/\.(?!well-known)`)
  e extensões de backup (`.sql`, `.bak`, `.env`, `.log`).
- Desativar listagem de diretórios (`autoindex off` / `Options -Indexes`).
- Rodar o processo da aplicação (e containers Docker) com usuário não-root dedicado, sem permissão de
  escrita nos diretórios de código, e arquivos de segredo com `chmod 600`.

---

## 5. Testes de regressão obrigatórios após correção desta classe

| # | Cenário | Execução de teste | Esperado |
|---|---|---|---|
| 1 | Webshell disfarçado | Enviar código PHP/ASP com extensão `.jpg` e `Content-Type: image/jpeg` (e vice-versa: PNG real com extensão `.php` ou `.jpg.php`) | Rejeitado pelos magic bytes ou salvo fora da webroot com extensão `.png` e UUID; nunca executa |
| 2 | SVG com `<script>` | Enviar `.svg` contendo `<script>alert(1)</script>` | Bloqueado pela allowlist ou entregue como `attachment` em domínio isolado com `nosniff` |
| 3 | Zip Slip e Zip Bomb | Subir `.zip` com entrada `../../teste.txt` e `.zip` que expande acima do teto configurado | Operação abortada antes de gravar fora da pasta ou estourar disco |
| 4 | Path Traversal + Prefixo irmão | Pedir download com `..%2f..%2f.env` e com `../uploads_outro/arq.pdf` | `400/403/404`, confinamento `realpath` bloqueia ambos |
| 5 | Exposição na webroot | Requisitar `GET /.env`, `GET /.git/HEAD` e `GET /web.config` | `403` ou `404`, nunca o conteúdo do arquivo |
