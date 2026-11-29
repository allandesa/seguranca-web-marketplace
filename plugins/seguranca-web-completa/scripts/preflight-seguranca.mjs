#!/usr/bin/env node
/**
 * preflight-seguranca.mjs — Raio-X estático, determinístico e 100% READ-ONLY.
 * Zero dependências externas (Node >= 18). Nunca altera arquivos e NUNCA imprime valores de segredos.
 *
 * Uso: node preflight-seguranca.mjs [diretorio-alvo] [--json]
 */

import fs from "node:fs";
import path from "node:path";
import { execFileSync } from "node:child_process";

const IGNORAR_PASTAS = new Set([
  ".git", ".claude", "node_modules", "vendor", "dist", "build", ".next", ".nuxt",
  "coverage", ".worktrees", ".turbo", ".cache", "out", "target", "bin", "obj", "graphify-out"
]);

const EXTENSOES_CODIGO = new Set([
  ".js", ".mjs", ".cjs", ".ts", ".tsx", ".jsx", ".vue", ".svelte",
  ".php", ".asp", ".aspx", ".py", ".rb", ".go", ".cs", ".java",
  ".sql", ".prisma", ".graphql", ".gql", ".yml", ".yaml", ".json", ".toml"
]);

const MAX_ARQUIVO_BYTES = 1024 * 1024; // 1 MB
const MAX_ITENS_POR_CATEGORIA = 25;

const REGRAS_LINHA = [
  {
    id: "segredo_hardcoded",
    titulo: "Possível credencial/chave privada hardcoded (valor omitido)",
    apenasTipoSemTrecho: true,
    regex: /\b(AKIA[0-9A-Z]{16}|sk_live_[0-9a-zA-Z]{16,}|rk_live_[0-9a-zA-Z]{16,}|ghp_[0-9a-zA-Z]{30,}|xox[baprs]-[0-9a-zA-Z-]{10,}|-----BEGIN (?:RSA |EC |OPENSSH )?PRIVATE KEY-----)/
  },
  {
    id: "env_publica_sensivel",
    titulo: "Variável client-side (NEXT_PUBLIC/VITE/REACT_APP) com nome de segredo",
    apenasTipoSemTrecho: true,
    regex: /\b(NEXT_PUBLIC_|VITE_|REACT_APP_|NUXT_PUBLIC_|EXPO_PUBLIC_)[A-Z0-9_]*(SECRET|PRIVATE|PASSWORD|SENHA|SERVICE_ROLE|DATABASE_URL|OPENAI_API_KEY|ANTHROPIC_API_KEY)/i
  },
  {
    id: "default_inseguro_segredo",
    titulo: "Fallback/default inseguro em segredo (fail-open se env faltar)",
    apenasTipoSemTrecho: true,
    regex: /process\.env\.[A-Z0-9_]*(SECRET|KEY|TOKEN|PASSWORD)[A-Z0-9_]*\s*(\|\||\?\?)\s*["'`][^"'`]+["'`]/i
  },
  {
    id: "sql_raw",
    titulo: "SQL cru / interpolação a inspecionar",
    regex: /(\$queryRawUnsafe|\$executeRawUnsafe|\bwhereRaw\s*\(|\bselectRaw\s*\(|\borderByRaw\s*\(|DB::raw\s*\(|\bmysqli_query\s*\(|\.Execute\s*\(\s*["'])/
  },
  {
    id: "comando_ou_desserializacao",
    titulo: "Execução de comando OS, eval ou desserialização perigosa",
    regex: /\b(child_process\.exec|execSync|shell_exec|passthru|proc_open|WScript\.Shell|\beval\s*\(|\bunserialize\s*\(|pickle\.loads|yaml\.load\s*\(|BinaryFormatter)/
  },
  {
    id: "xss_sink",
    titulo: "Sink explícito de HTML sem auto-escape",
    regex: /(dangerouslySetInnerHTML|\bv-html\b|\[innerHTML\]|\.innerHTML\s*=|document\.write\s*\(|Response\.Write\s*\()/
  },
  {
    id: "server_action_ou_webhook",
    titulo: "Fronteira pública implícita ('use server' ou rota de webhook)",
    regex: /(['"]use server['"]|\/webhooks?\b)/i
  },
  {
    id: "oraculo_ia_recon",
    titulo: "Oráculo para agentes/scanners (source maps ou GraphQL introspection ativa)",
    regex: /(productionBrowserSourceMaps\s*:\s*true|introspection\s*:\s*true)/
  },
  {
    id: "armadilhas_stack_moderna",
    titulo: "Armadilha específica de stack (Supabase service_role no front, Laravel $guarded=[], postMessage *, next/image **)",
    regex: /(NEXT_PUBLIC_SUPABASE_SERVICE_ROLE|VITE_SUPABASE_SERVICE_ROLE|\$guarded\s*=\s*\[\s*\]|\.postMessage\s*\([^,]+,\s*['"]\*['"]\s*\)|hostname\s*:\s*['"]\*\*['"]|x-middleware-subrequest)/
  }
];

function mascararLinha(linha) {
  return linha
    .trim()
    .slice(0, 140)
    .replace(/(["'`])[A-Za-z0-9_\-/.+=]{16,}\1/g, '"[REDACTED]"');
}

function listarArquivos(dirBase, acumulador = []) {
  let entradas;
  try {
    entradas = fs.readdirSync(dirBase, { withFileTypes: true });
  } catch {
    return acumulador;
  }
  for (const ent of entradas) {
    if (IGNORAR_PASTAS.has(ent.name) || ent.isSymbolicLink()) continue;
    const completo = path.join(dirBase, ent.name);
    if (ent.isDirectory()) {
      listarArquivos(completo, acumulador);
    } else if (ent.isFile()) {
      acumulador.push(completo);
    }
  }
  return acumulador;
}

function checarEnvNoGit(alvoAbs) {
  try {
    const saida = execFileSync("git", ["-C", alvoAbs, "ls-files", ".env", "**/.env", ".env.production"], {
      encoding: "utf8",
      stdio: ["ignore", "pipe", "ignore"],
      timeout: 3000
    }).trim();
    return saida ? saida.split(/\r?\n/).filter(Boolean) : [];
  } catch {
    return [];
  }
}

function analisarAlvo(alvoInput) {
  const alvoAbs = path.resolve(alvoInput || ".");
  const todosArquivos = listarArquivos(alvoAbs);

  const sinais = {
    stacks: new Set(),
    temAuth: false,
    temRolesRbac: false,
    temMultiTenant: false,
    temRlsPostgres: false,
    temIaLlmMcp: false,
    temPagamentosOuSaldo: false,
    temDocker: false,
    temCiGithub: false,
    temMobileOuJogo: false,
    totalArquivosCodigo: 0
  };

  const alertasInfra = [];
  const hotspots = Object.fromEntries(REGRAS_LINHA.map((r) => [r.id, []]));

  const nomesRelativos = new Set(todosArquivos.map((f) => path.relative(alvoAbs, f).replace(/\\/g, "/")));

  const envsVersionados = checarEnvNoGit(alvoAbs);
  for (const envGit of envsVersionados) {
    alertasInfra.push(`[CRÍTICO] Arquivo de ambiente rastreado no Git: ${envGit}`);
  }

  for (const arq of todosArquivos) {
    const rel = path.relative(alvoAbs, arq).replace(/\\/g, "/");
    const base = path.basename(arq);
    const ext = path.extname(arq).toLowerCase();

    if (base === "package.json") sinais.stacks.add("Node/JS");
    if (base === "composer.json") sinais.stacks.add("PHP");
    if (base === "requirements.txt" || base === "pyproject.toml") sinais.stacks.add("Python");
    if (base === "go.mod") sinais.stacks.add("Go");
    if (ext === ".csproj") sinais.stacks.add(".NET");
    if (ext === ".asp") sinais.stacks.add("ASP Classic");
    if (base.startsWith("Dockerfile")) {
      sinais.temDocker = true;
      const dirDocker = path.dirname(rel);
      const ignoreEsperado = dirDocker === "." ? ".dockerignore" : `${dirDocker}/.dockerignore`;
      if (!nomesRelativos.has(ignoreEsperado) && !nomesRelativos.has(".dockerignore")) {
        alertasInfra.push(`[ALTO] ${rel}: Dockerfile sem .dockerignore (risco de copiar .env/.git na imagem)`);
      }
    }
    if (rel.startsWith(".github/workflows/") && (ext === ".yml" || ext === ".yaml")) {
      sinais.temCiGithub = true;
    }

    let stat;
    try {
      stat = fs.statSync(arq);
    } catch {
      continue;
    }
    if (stat.size > MAX_ARQUIVO_BYTES) continue;
    if (!EXTENSOES_CODIGO.has(ext) && !base.startsWith("Dockerfile")) continue;

    if (/\.(test|spec)\.[jt]sx?$/.test(base)) continue;
    sinais.totalArquivosCodigo++;

    let conteudo;
    try {
      conteudo = fs.readFileSync(arq, "utf8");
    } catch {
      continue;
    }

    // Sinais de perfil e complexidade
    if (/\b(jwt\.verify|bcrypt|argon2|next-auth|better-auth|passport|Auth::|session|Sanctum)\b/i.test(conteudo)) {
      sinais.temAuth = true;
    }
    if (/\b(role_id|user_roles|permissions|is_admin|isAdmin|@Roles|canActivate)\b/.test(conteudo)) {
      sinais.temRolesRbac = true;
    }
    if (/\b(tenant_id|tenantId|organization_id|organizationId|workspace_id|empresa_id|empresaId)\b/.test(conteudo)) {
      sinais.temMultiTenant = true;
    }
    if (/ENABLE\s+ROW\s+LEVEL\s+SECURITY/i.test(conteudo)) {
      sinais.temRlsPostgres = true;
    }
    if (/\b(openai|@anthropic-ai|@modelcontextprotocol|langchain|llamaindex|generateText|streamText)\b/i.test(conteudo)) {
      sinais.temIaLlmMcp = true;
    }
    if (/\b(stripe|asaas|mercadopago|pagarme|pix|saldo_centavos|wallet|balance|Idempotency-Key)\b/i.test(conteudo)) {
      sinais.temPagamentosOuSaldo = true;
    }
    if (/\b(react-native|expo-router|@capacitor\/core|flutter|phaser|navigator\.geolocation)\b/.test(conteudo)) {
      sinais.temMobileOuJogo = true;
    }

    // Checagens específicas de Docker / Compose / GitHub Actions
    if (base.startsWith("Dockerfile") && !/^\s*USER\s+(?!root\b)\S+/m.test(conteudo)) {
      alertasInfra.push(`[ATENÇÃO] ${rel}: Dockerfile sem instrução USER não-root explícita`);
    }
    if (/docker-compose.*\.ya?ml$/i.test(base)) {
      const linhasComp = conteudo.split(/\r?\n/);
      linhasComp.forEach((l, idx) => {
        if (/^\s*-\s*["']?(?:0\.0\.0\.0:)?(5432|3306|6379|27017|9200):\1["']?/.test(l)) {
          alertasInfra.push(
            `[CRÍTICO] ${rel}:${idx + 1}: Porta de banco/cache publicada sem 127.0.0.1 (fura UFW em VPS Linux)`
          );
        }
      });
    }
    if (rel.startsWith(".github/workflows/")) {
      const linhasWf = conteudo.split(/\r?\n/);
      if (/pull_request_target\b/.test(conteudo)) {
        alertasInfra.push(`[ALTO] ${rel}: Usa pull_request_target — verifique se não faz checkout do PR externo`);
      }
      linhasWf.forEach((l, idx) => {
        if (/\$\{\{\s*github\.event\.(pull_request|issue|comment|commits|head_commit)/i.test(l) && !/^\s*[A-Z0-9_]+\s*:/.test(l)) {
          alertasInfra.push(`[CRÍTICO] ${rel}:${idx + 1}: Possível interpolação direta de github.event em workflow`);
        }
      });
    }

    // Varredura linha a linha dos hotspots
    if (ext === ".json" && (base === "package-lock.json" || base === "composer.lock")) continue;
    const linhas = conteudo.split(/\r?\n/);
    for (let i = 0; i < linhas.length; i++) {
      const linha = linhas[i];
      if (!linha || linha.length > 800) continue;
      for (const regra of REGRAS_LINHA) {
        if (hotspots[regra.id].length >= MAX_ITENS_POR_CATEGORIA) continue;
        const m = regra.regex.exec(linha);
        if (m) {
          hotspots[regra.id].push({
            local: `${rel}:${i + 1}`,
            detalhe: regra.apenasTipoSemTrecho
              ? `Tipo/Padrão detectado: ${m[1] || regra.id} [VALOR OMITIDO POR SEGURANÇA]`
              : mascararLinha(linha)
          });
        }
      }
    }
  }

  // Inferir perfil arquitetural sugerido para calibrar proporcionalidade
  let perfilIdentidade = "A0 — Público / Sem autenticação aparente";
  const controlesDispensados = [];
  if (sinais.temMultiTenant) {
    perfilIdentidade = "A3 — SaaS Multi-Tenant (exigir tenant_id da sessão, isolamento em cache/filas/S3 e avaliar RLS)";
  } else if (sinais.temAuth && sinais.temRolesRbac) {
    perfilIdentidade = "A2 — Multi-usuário Single-Tenant com papéis (exigir BOLA/IDOR e RBAC; dispensar tenant_id)";
    controlesDispensados.push("Isolamento multi-tenant (tenant_id / RLS multi-empresa)");
  } else if (sinais.temAuth && !sinais.temRolesRbac) {
    perfilIdentidade = "A1/A2 — Autenticado sem sinais de RBAC/Multi-Tenant (confirmar se é Mono-usuário; se for A1, dispensar RBAC e IDOR cross-user)";
    controlesDispensados.push("Isolamento multi-tenant (tenant_id)", "RBAC granular (se confirmado mono-usuário)");
  } else {
    controlesDispensados.push("Auth/Sessão/JWT/CSRF", "BOLA/IDOR", "RBAC", "Multi-tenant");
  }

  const criticidadeSugerida = sinais.temPagamentosOuSaldo
    ? "C3 — Alta (sinais financeiros/saldo/pagamentos detectados: exigir anti-TOCTOU, step-up e idempotência)"
    : sinais.temAuth
      ? "C2 — Média (aplicação autenticada/PII: exigir controles proporcionais sem overengineering enterprise)"
      : "C1 — Baixa / Institucional";

  return {
    alvo: alvoAbs,
    arquivosCodigoLidos: sinais.totalArquivosCodigo,
    stacks: [...sinais.stacks],
    perfilComplexidade: {
      identidadeSugerida: perfilIdentidade,
      criticidadeSugerida,
      sinaisDetectados: {
        auth: sinais.temAuth,
        rbac: sinais.temRolesRbac,
        multiTenant: sinais.temMultiTenant,
        rlsPostgres: sinais.temRlsPostgres,
        iaLlmMcp: sinais.temIaLlmMcp,
        pagamentosOuSaldo: sinais.temPagamentosOuSaldo,
        docker: sinais.temDocker,
        ciGithub: sinais.temCiGithub,
        mobileOuJogo: sinais.temMobileOuJogo
      },
      candidatosADispensarPorPorte: controlesDispensados
    },
    alertasInfra,
    hotspots
  };
}

const args = process.argv.slice(2);
const modoJson = args.includes("--json");
const alvoArg = args.find((a) => !a.startsWith("--")) || ".";
const resultado = analisarAlvo(alvoArg);

if (modoJson) {
  console.log(JSON.stringify(resultado, null, 2));
} else {
  console.log(`# Preflight de Segurança (Read-Only)\n`);
  console.log(`- **Alvo:** \`${resultado.alvo}\``);
  console.log(`- **Arquivos analisados:** ${resultado.arquivosCodigoLidos}`);
  console.log(`- **Stacks:** ${resultado.stacks.join(", ") || "Não identificada"}`);
  console.log(`- **Perfil sugerido:** ${resultado.perfilComplexidade.identidadeSugerida}`);
  console.log(`- **Criticidade sugerida:** ${resultado.perfilComplexidade.criticidadeSugerida}`);
  if (resultado.perfilComplexidade.candidatosADispensarPorPorte.length > 0) {
    console.log(`- **Candidatos a N/A pelo porte:** ${resultado.perfilComplexidade.candidatosADispensarPorPorte.join("; ")}`);
  }
  const s = resultado.perfilComplexidade.sinaisDetectados;
  const ativos = Object.entries(s).filter(([, v]) => v).map(([k]) => k);
  console.log(`- **Superfícies ativas:** ${ativos.join(", ") || "nenhuma específica"}\n`);

  if (resultado.alertasInfra.length > 0) {
    console.log(`## Alertas imediatos de Infra / CI-CD / Git`);
    for (const a of resultado.alertasInfra) console.log(`- ${a}`);
    console.log("");
  }

  console.log(`## Hotspots no código para inspeção manual (passe pelo gate fp-check!)`);
  let totalHotspots = 0;
  for (const regra of REGRAS_LINHA) {
    const lista = resultado.hotspots[regra.id];
    if (lista.length === 0) continue;
    totalHotspots += lista.length;
    console.log(`\n### ${regra.titulo} (${lista.length})`);
    for (const item of lista) {
      console.log(`- \`${item.local}\` — ${item.detalhe}`);
    }
  }
  if (totalHotspots === 0) {
    console.log(`- Nenhum hotspot sintático óbvio disparou nas regras rápidas.`);
  }
}
