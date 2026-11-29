#!/usr/bin/env node
/**
 * guard-edicao.mjs — Guardrail leve e multiplataforma (Windows/macOS/Linux) para Claude Code.
 * Zero dependências. Silencioso em docs/testes/exemplos. Desativável com SEGURANCA_GUARD_OFF=1.
 *
 * - Modo "pre" (PreToolUse): bloqueia (exit 2) APENAS 3 erros críticos inequívocos antes de gravar:
 *   1) Segredo real exposto em variável pública de frontend (NEXT_PUBLIC_*SECRET*, etc.)
 *   2) Chave privada / live key hardcoded diretamente em arquivo de código-fonte
 *   3) Interpolação direta de github.event.* em shell de workflow do GitHub Actions
 * - Modo "post" (PostToolUse): nunca bloqueia; apenas anexa lembrete curto de contexto quando a
 *   edição introduz superfície sensível ('use server', SQL raw, porta 0.0.0.0 no Compose, etc.).
 */

import path from "node:path";

if (process.env.SEGURANCA_GUARD_OFF === "1") process.exit(0);

async function lerStdinCompleto() {
  const chunks = [];
  for await (const chunk of process.stdin) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk)));
  }
  return Buffer.concat(chunks).toString("utf8");
}

const modo = process.argv[2] || "pre";
let entradaRaw = "";
try {
  entradaRaw = await lerStdinCompleto();
} catch {
  process.exit(0);
}
if (!entradaRaw.trim()) process.exit(0);

let evento;
try {
  evento = JSON.parse(entradaRaw);
} catch {
  process.exit(0);
}

const input = evento?.tool_input || {};
const caminho = String(input.file_path || input.path || "").replace(/\\/g, "/");
if (!caminho) process.exit(0);

const nomeBase = path.basename(caminho);
const ext = path.extname(caminho).toLowerCase();

// Nunca incomodar em documentação, skills, testes, mocks ou arquivos .example
if (
  ext === ".md" ||
  ext === ".txt" ||
  ext === ".rst" ||
  nomeBase.includes(".example") ||
  nomeBase.includes(".sample") ||
  /\.(test|spec)\.[a-z0-9]+$/i.test(nomeBase) ||
  /\/(__tests__|tests?|mocks?|fixtures?)\//i.test(caminho)
) {
  process.exit(0);
}

// Extrair apenas o texto novo que está sendo escrito/inserido
const trechosNovos = [];
if (typeof input.content === "string") trechosNovos.push(input.content);
if (typeof input.new_string === "string") trechosNovos.push(input.new_string);
if (Array.isArray(input.edits)) {
  for (const e of input.edits) {
    if (typeof e?.new_string === "string") trechosNovos.push(e.new_string);
  }
}
const texto = trechosNovos.join("\n");
if (!texto) process.exit(0);

const ehEnvLocal = /^\.env(\.[a-z0-9._-]+)?$/i.test(nomeBase);
const ehWorkflowGh = /\.github\/workflows\/.+\.ya?ml$/i.test(caminho);
const ehCompose = /docker-compose.*\.ya?ml$/i.test(nomeBase);

if (modo === "pre") {
  // 1. Variável client-side expondo segredo de servidor
  const mEnvPublica = /\b(NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE_KEY|PASSWORD|SENHA|SERVICE_ROLE|DATABASE_URL|OPENAI_API_KEY|ANTHROPIC_API_KEY)\b/i.exec(texto);
  if (mEnvPublica) {
    process.stderr.write(
      `[seguranca-web-completa] BLOQUEADO: A variável '${mEnvPublica[0]}' usa prefixo público de frontend e vazaria um segredo de servidor no bundle JS do navegador. Remova o prefixo público e acesse o segredo apenas no backend.\n`
    );
    process.exit(2);
  }

  // 2. Credencial viva / chave privada hardcoded em código-fonte (ignora arquivo .env local)
  if (!ehEnvLocal) {
    const mChave = /\b(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{30,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/.exec(texto);
    if (mChave) {
      process.stderr.write(
        `[seguranca-web-completa] BLOQUEADO: Credencial privada/live detectada diretamente no código (${nomeBase}). Mova para variável de ambiente (.env listado no .gitignore) ou cofre de segredos.\n`
      );
      process.exit(2);
    }
  }

  // 3. Command injection em GitHub Actions via github.event.* direto em script
  if (ehWorkflowGh) {
    const linhas = texto.split(/\r?\n/);
    for (const l of linhas) {
      if (
        /\$\{\{\s*github\.event\.(pull_request\.(title|body|head\.ref|head\.label)|issue\.(title|body)|comment\.body|commits|head_commit\.message)/i.test(l) &&
        !/^\s*[A-Z0-9_]+\s*:/.test(l)
      ) {
        process.stderr.write(
          `[seguranca-web-completa] BLOQUEADO: Interpolação direta de 'github.event.*' em script do GitHub Actions permite Remote Code Execution no runner via título/branch de PR. Passe o valor por um bloco 'env:' do step e use entre aspas ("$VAR") no 'run:'.\n`
        );
        process.exit(2);
      }
    }
  }

  process.exit(0);
}

if (modo === "post") {
  const avisos = [];

  if (ehCompose && /^\s*-\s*["']?(?:0\.0\.0\.0:)?(5432|3306|6379|27017|9200):\1["']?/m.test(texto)) {
    avisos.push(
      "Porta de banco/cache publicada sem '127.0.0.1:' no Compose. Em VPS Linux, o Docker altera o iptables direto e fura o UFW expondo a porta na internet — use '127.0.0.1:PORTA:PORTA' ou rede interna se for para produção."
    );
  }
  if (/['"]use server['"]/.test(texto)) {
    avisos.push(
      "Server Action ('use server') vira endpoint POST público: confirme que valida sessão, papel/tenant da sessão e schema dentro da própria função."
    );
  }
  if (/(\$queryRawUnsafe|\$executeRawUnsafe|\bwhereRaw\s*\(|DB::raw\s*\()/.test(texto)) {
    avisos.push(
      "Query SQL raw detectada: garanta binding de parâmetros (ou allowlist estrita para ORDER BY/colunas), nunca interpolação de input."
    );
  }
  if (/dangerouslySetInnerHTML|\bv-html\b/.test(texto)) {
    avisos.push(
      "Sink de HTML direto detectado: sanitize com DOMPurify se houver conteúdo externo (ou escape '</script>' em JSON-LD)."
    );
  }

  if (avisos.length > 0) {
    const saida = {
      hookSpecificOutput: {
        hookEventName: "PostToolUse",
        additionalContext: `[Lembrete seguranca-web-completa em ${nomeBase}] ${avisos.join(" | ")}`
      }
    };
    process.stdout.write(JSON.stringify(saida));
  }
  process.exit(0);
}
