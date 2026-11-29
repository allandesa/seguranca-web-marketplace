# Padrões de implementação — Anti-Brute-Force Residencial, Anti-Infostealer e Anti-IA Ofensiva

Código de referência agnóstico/Node para implementar defesas de alto sinal e baixo atrito.

---

## 1. Anti-Brute-Force contra Proxies Residenciais e Queima de OTP

Quando o atacante usa 50.000 IPs residenciais, o IP nunca repete, mas **o alvo** (uma conta específica
em brute force, ou a taxa global de falhas em credential stuffing) se revela.

### Padrão A — Tarpitting + Janela por Conta + Step-Up (sem Lockout DoS)
Bloquear permanentemente a conta após 5 erros permite que um atacante trave o login do CEO num loop
(*Account Lockout DoS*). O padrão moderno combina:
1. **Atraso progressivo (*tarpit*) por conta sob ataque** (2s → 4s) para derrubar a vazão do bot;
2. **Exigência de fator adicional / prova de posse** (link mágico no e-mail cadastrado ou Passkey)
   quando a conta recebe falhas de múltiplos IPs/ASNs distintos;
3. **Queima imediata de código OTP/2FA após 3 tentativas erradas** (forçando emissão de novo código).

```ts
// Regra crítica para qualquer OTP / código de 6 dígitos:
// O contador de tentativas pertence AO DESAFIO, nunca apenas ao IP!
export async function validarCodigoOtp(desafioId: string, codigoDigitado: string) {
  // Incrementa atomicamente ANTES de comparar e invalida na 4ª tentativa
  const desafio = await db.otpChallenge.updateMany({
    where: {
      id: desafioId,
      usadoEm: null,
      expiraEm: { gt: new Date() },
      tentativas: { lt: 3 }
    },
    data: { tentativas: { increment: 1 } }
  });

  if (desafio.count === 0) {
    await atrasar(2000); // tarpit leve
    return { ok: false, motivo: "Código inválido ou expirado" };
  }
  // ... comparar hash do código em tempo constante (timingSafeEqual)
}
```

### Padrão B — Checagem de senha vazada sem expor a senha (HIBP k-Anonymity)
Envia apenas os **5 primeiros caracteres** do hash SHA-1 da senha para a API `pwnedpasswords.com/range/`
(ou base offline local) e confere o sufixo localmente: zero vazamento da senha real e bloqueio
imediato das listas usadas em credential stuffing.

---

## 2. Anti-Infostealer: Refresh Rotation com Reuse Detection + Step-Up Auth

### Padrão A — Detecção de roubo de Refresh Token (Family Revocation)
Cada login cria um `familyId`. Cada uso do refresh token invalida o atual e emite um sucessor na mesma
família. Se um token **já usado** aparecer novamente, há duas pontas usando a mesma sessão (usuário
real + infostealer): **derrube a família inteira na hora**.

```ts
export async function rotacionarRefreshToken(tokenIdRecebido: string) {
  const registro = await db.refreshToken.findUnique({ where: { id: tokenIdRecebido } });
  if (!registro || registro.expiraEm < new Date()) throw new AuthError(401);

  if (registro.substituidoPorId !== null || registro.revogadoEm !== null) {
    // ALERTA CRÍTICO: token já rotacionado foi reutilizado -> roubo de sessão!
    await db.refreshToken.updateMany({
      where: { familyId: registro.familyId, revogadoEm: null },
      data: { revogadoEm: new Date(), motivoRevogacao: "REUSE_DETECTED" }
    });
    alertaSeguranca("refresh_token_reuse_infostealer", { userId: registro.userId, familyId: registro.familyId });
    throw new AuthError(401);
  }

  // Marca atual como usado e emite novo dentro da mesma transação
  return emitirSucessorNaTransacao(registro);
}
```

### Padrão B — Step-Up Authentication para mutações destrutivas
Mesmo com cookie válido, exija que `sessao.ultimaAutenticacaoForteEm` tenha menos de **5 minutos**
para: alterar senha/e-mail, cadastrar chave de saque/webhook, revelar/criar chave de API ou exportar
dados em massa. Um cookie roubado por infostealer perde o poder de causar dano irreversível.

### Padrão C — Anti-LLMJacking (Chaves de IA e APIs externas)
- Nunca expor chaves de provedores de IA ao cliente nem salvá-las em texto puro no banco (cifrar com
  `AES-256-GCM` se o SaaS guarda chaves BYOK de clientes).
- Configurar **teto financeiro rígido (*hard limit*)** no painel do provedor **e** disjuntor interno
  por minuto/hora na aplicação: se o gasto por 5 minutos saltar 5× acima da linha de base, cortar a
  chave e alertar imediatamente.

---

## 3. Anti-Agentes Ofensivos de IA (Cegar Oráculos, Velocidade Semântica e Honeytokens)

### Padrão A — Cortar os Oráculos que alimentam o raciocínio da IA atacante
1. **Build de produção limpo:** `productionBrowserSourceMaps: false` (Next.js) / `sourcemap: false`
   (Vite/esbuild); bloquear `*.map` no Nginx/CDN.
2. **Schemas estritos sem ecoar estrutura interna:** usar `.strict()` no Zod para rejeitar payloads com
   chaves inventadas pelo agente, devolvendo apenas `"Payload inválido"` em produção (sem listar todas
   as colunas/enums esperados para chamadas não confiáveis).
3. **Uniformidade `404` em recursos privados:** quando o Usuário A tenta acessar `/pedidos/id-do-B`,
   retornar `404` (mesmo corpo e status de um ID inexistente) impede que o agente confirme quais IDs
   existem em outros tenants.

### Padrão B — Detector de Velocidade Semântica (`403 / 404` Burst Guard)
Agentes como XBOW testam dezenas de variações de IDs e parâmetros por minuto dentro de uma sessão
autenticada. Monitore falhas de autorização/não-encontrado **por `userId`/`sessionId`**:

```ts
// Chame quando um acesso a recurso falhar por posse/tenant ou schema suspeito
export async function registrarFalhaSemantica(sessao: { id: string; userId: string }, tipo: string) {
  const chave = `sec:sem_fail:${sessao.id}`;
  const falhasUltimos60s = await redis.incrComExpiracao(chave, 60);

  if (falhasUltimos60s >= 15) {
    await revogarSessao(sessao.id, "ENUMERATION_VELOCITY");
    alertaSeguranca("possivel_agente_enumeracao_bola", { userId: sessao.userId, tipo, falhasUltimos60s });
  }
}
```

### Padrão C — Honeytokens / Armadilhas Canário (Sinal 100% livre de falso positivo)
Plante armadilhas leves que **nenhum fluxo real do frontend jamais chama**, mas que scanners e agentes
de IA tentam explorar automaticamente:

1. **Rota canário:** ex.: `GET /api/v1/admin/debug-config` ou `POST /api/internal/export-users`
   registrada no roteador.
2. **Campo armadilha em mutação:** ex.: se o payload de `PATCH /perfil` trouxer `is_admin`, `role`,
   `tenant_id` ou `__debug` (que a tela legítima nunca envia), não apenas ignore — **registre alerta de
   tentativa de escalação**!
3. **Resposta com Tarpit:** segure a conexão por `3000–5000ms` antes de devolver `403/404` genérico e
   invalide a sessão se estiver autenticada.

```ts
// Exemplo de campo canário na validação de update de perfil
const CHAVES_ARMADILHA = ["role", "is_admin", "isAdmin", "permissions", "tenant_id", "saldo"];

export function detectarTentativaMassAssignment(body: Record<string, unknown>, contexto: object) {
  const tocadas = CHAVES_ARMADILHA.filter((k) => Object.prototype.hasOwnProperty.call(body, k));
  if (tocadas.length > 0) {
    alertaSeguranca("honeypot_mass_assignment_tocado", { ...contexto, chaves: tocadas });
    return true; // permite revogar sessão ou aplicar tarpit antes do 403
  }
  return false;
}
```

---

## 4. Testes de regressão recomendados

| # | Vetor simulado | Execução do teste | Esperado |
|---|---|---|---|
| 1 | Brute force em OTP com IPs rotativos | Enviar 4 códigos errados seguidos para o mesmo `desafioId` mudando o IP simulado, e na 5ª enviar o código correto | O código correto na 5ª tentativa é **rejeitado** porque o desafio queimou na 3ª falha |
| 2 | Roubo de Refresh Token (Infostealer) | Rotacionar `RT1 -> RT2`, depois tentar usar `RT1` novamente | `401` imediato **e** `RT2` também passa a ser rejeitado (família inteira revogada) |
| 3 | Cookie roubado tentando trocar senha/saque | Chamar endpoint crítico com sessão antiga (> 5 min sem step-up) | `403 STEP_UP_REQUIRED` exigindo reautenticação fresca |
| 4 | Agente IA sondando BOLA / Mass Assignment | Enviar `{"is_admin": true}` no perfil ou 15 IDs alheios seguidos em 30s | Alerta disparado, atributo bloqueado e sessão encerrada preventivamente |
