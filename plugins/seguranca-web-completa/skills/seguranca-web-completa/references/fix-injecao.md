# Correção — injeção, desserialização, XXE, XSS e SSRF

Padrões estruturais cross-stack + critérios + testes de regressão obrigatórios.

---

## 1. SQL e NoSQL Injection → parametrização + schema tipado + allowlist

**SQL — Parâmetros ligados em 100% das consultas:**
```js
// Prisma seguro (tagged template, NUNCA $queryRawUnsafe com string concatenada)
const linhas = await prisma.$queryRaw`SELECT id, nome FROM clientes WHERE email = ${email} AND tenant_id = ${tenantId}`;
```
Em legado (ASP Classic / PHP antigo): usar `ADODB.Command` com `CreateParameter` no ASP e
`PDO::prepare` (`ATTR_EMULATE_PREPARES => false`) no PHP.

**Identificadores dinâmicos (`ORDER BY`, colunas):** mapear por dicionário fechado no servidor:
```js
const ORDENACAO_PERMITIDA = { data: "created_at", valor: "total_centavos" };
const coluna = ORDENACAO_PERMITIDA[inputOrdem] ?? "created_at";
const direcao = inputDir === "asc" ? "ASC" : "DESC";
```

**NoSQL:** validar com schema que os filtros são tipos primitivos (`z.string()`, `z.number()`) antes
de enviar ao driver, bloqueando objetos `{ "$ne": ... }`.

---

## 2. Comando OS e SSTI → zero shell, separador `--` e templates estáticos

**Comando OS:** preferir biblioteca nativa em vez de binário externo. Se o binário for inevitável,
usar `execFile`/`spawn` com `shell: false`, validar o input contra allowlist e usar `--` para
impedir injeção de flags (`-o...`):
```js
import { execFile } from "node:child_process";
if (!/^[a-zA-Z0-9._-]+$/.test(nomeTag)) throw new Error("Tag inválida");
execFile("git", ["show", "--", nomeTag], { shell: false, timeout: 5000 }, callback);
```

**SSTI:** nunca compilar template a partir de string do usuário; passar os valores apenas no objeto
de dados de um arquivo de template estático.

**CSV Formula Injection e ReDoS:**
- Ao exportar `.csv`/`.xlsx` com dados digitados por terceiros, prefixar com apóstrofo `'` qualquer
  string cujo primeiro caractere (ou após quebra de linha) seja `=`, `+`, `-`, `@`, `\t` ou `\r`.
- Impor tamanho máximo de string (ex.: `max(254)` para e-mail) **antes** de rodar qualquer regex e
  evitar quantificadores aninhados com backtracking exponencial.

---

## 3. Desserialização e XXE → formatos puros de dados e DTD desligado

- Substituir `unserialize` (PHP), `pickle` (Python) e `BinaryFormatter` (.NET) por **JSON assinado
  (HMAC/JWS)** validado por schema. Se `unserialize` legado for inevitável em transição, passar
  `['allowed_classes' => false]` e bloquear wrappers `phar://`.
- Em Python YAML: usar exclusivamente `yaml.safe_load()`.
- Em parsers XML (SOAP, SAML, NFe/NFSe, DOCX, SVG): desabilitar `DOCTYPE` e entidades externas
  (`disallow-doctype-decl = true`, sem `LIBXML_NOENT`).

---

## 4. XSS e Prototype Pollution → escape por contexto, URL segura e schema

- Remover bypasses (`dangerouslySetInnerHTML`, `v-html`, `{!! !!}`) sobre texto de usuário. Quando
  HTML formatado for requisito real, sanitizar com **DOMPurify** restringindo tags e atributos.
- Em links dinâmicos (`href`/`src`), permitir apenas protocolos explícitos (`https:`, `http:`,
  `mailto:`), bloqueando `javascript:`, `vbscript:` e `data:`.
- Em templates clássicos (ASP Classic / PHP cru): aplicar `Server.HTMLEncode` /
  `htmlspecialchars($v, ENT_QUOTES | ENT_SUBSTITUTE, 'UTF-8')` em toda saída, além de CSP sem
  `'unsafe-inline'` em scripts (usar nonces).
- Contra Prototype Pollution: validar payloads com schema (Zod/Valibot/Joi descartando chaves
  desconhecidas), usar `Map` ou `Object.create(null)` para dicionários dinâmicos e bloquear
  `__proto__`, `constructor` e `prototype`.

---

## 5. SSRF (incluindo DNS Rebinding, IPv6 e Redirects) → validação no socket/lookup

Se o destino é fixo entre parceiros conhecidos, use **allowlist exata de hostnames** + `redirect:
"error"`. Se o produto precisa buscar URLs arbitrárias de clientes (webhooks customizados, link
preview), valide o **IP resolvido no momento da conexão** (impedindo DNS rebinding) e revalide cada
hop de redirect (ou bloqueie redirects):

```js
import dns from "node:dns/promises";
import net from "node:net";

function ipEhPrivadoOuReservado(ip) {
  const v = ip.toLowerCase();
  if (net.isIPv6(v)) {
    return (
      v === "::1" || v === "::" ||
      v.startsWith("fc") || v.startsWith("fd") ||      // Unique Local (fc00::/7, inclui fd00:ec2::254)
      v.startsWith("fe8") || v.startsWith("fe9") ||    // Link-local (fe80::/10)
      v.startsWith("fea") || v.startsWith("feb") ||
      v.startsWith("::ffff:") && ipEhPrivadoOuReservado(v.slice(7)) // IPv4-mapped IPv6
    );
  }
  const p = v.split(".").map(Number);
  if (p.length !== 4 || p.some(n => !Number.isInteger(n) || n < 0 || n > 255)) return true;
  return (
    p[0] === 0 || p[0] === 10 || p[0] === 127 ||
    (p[0] === 100 && p[1] >= 64 && p[1] <= 127) ||     // CGNAT / metadata Alibaba
    (p[0] === 169 && p[1] === 254) ||                  // Link-local / Cloud IMDS 169.254.169.254
    (p[0] === 172 && p[1] >= 16 && p[1] <= 31) ||
    (p[0] === 192 && p[1] === 168) ||
    p[0] >= 224                                        // Multicast / reservado
  );
}

// Passe este lookup customizado ao http.Agent / https.Agent / undici Agent e use redirect: "error"
async function lookupSeguro(hostname, options, callback) {
  try {
    const enderecos = await dns.lookup(hostname, { all: true });
    for (const e of enderecos) {
      if (ipEhPrivadoOuReservado(e.address)) {
        return callback(new Error("Destino bloqueado (IP interno/reservado)"));
      }
    }
    return callback(null, enderecos[0].address, enderecos[0].family);
  } catch (err) {
    return callback(err);
  }
}
```
Em nuvem AWS/GCP/Azure, combine com **IMDSv2 obrigatório (`HttpPutResponseHopLimit = 1`)** e
isolamento de rede/proxy de egress dedicado. Em geradores de PDF (Puppeteer/wkhtmltopdf), bloqueie
acesso a `file://` e passe todas as requisições de sub-recursos pelo mesmo filtro de egress.

---

## 6. Testes de regressão obrigatórios após correção desta classe

| # | Cenário | Payload / Execução de teste | Esperado |
|---|---|---|---|
| 1 | SQLi / `ORDER BY` | Enviar `' OR '1'='1` em filtros e `id; DROP TABLE--` no parâmetro de ordenação | Literal tratado como texto / fallback para ordenação padrão; zero erro SQL |
| 2 | NoSQLi | Enviar JSON `{"email": {"$ne": null}, "senha": {"$ne": null}}` | `400/422` no schema antes de tocar o banco |
| 3 | XSS + `javascript:` | Salvar `<img src=x onerror=alert(1)>` e URL `javascript:alert(1)` e renderizar a tela | HTML escapado/sanitizado e link bloqueado |
| 4 | Comando / Argument Injection | Enviar `; id` e `--help` / `-oProxyCommand=...` no campo usado pelo comando | Rejeitado pela allowlist ou tratado após `--` sem execução lateral |
| 5 | SSRF (IPv4, IPv6 e Redirect) | Apontar URL para `http://169.254.169.254`, `http://[::ffff:127.0.0.1]` e para URL externa que responde `302` para `127.0.0.1` | Todos bloqueados antes de abrir conexão interna |
| 6 | XXE / Desserialização | Enviar XML com `<!DOCTYPE foo [<!ENTITY xxe SYSTEM "file:///etc/hostname">]>` | Parser rejeita `DOCTYPE` sem ler arquivo local |
