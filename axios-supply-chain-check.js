#!/usr/bin/env node
// ============================================================================
// axios-supply-chain-check.js
// Scanner de verificação para o ataque de supply chain ao axios (31/03/2026)
//
// Cross-platform: Windows, macOS e Linux — zero dependências externas.
// Roda em qualquer máquina com Node.js instalado.
//
// Uso:
//   node axios-supply-chain-check.js                # escaneia diretório atual
//   node axios-supply-chain-check.js ~/projetos     # escaneia diretório específico
//   node axios-supply-chain-check.js C:\Users\dev   # Windows também funciona
//
// Autor: Thales Morandi
// Data: 31/03/2026
// Ref: StepSecurity, Socket.dev, SANS Institute
// ============================================================================

const fs = require("fs");
const path = require("path");
const { execSync } = require("child_process");
const os = require("os");
const crypto = require("crypto");

// ─── Cores (suporta Windows Terminal, PowerShell 7, e terminais Unix) ────────
const supportsColor =
  process.env.FORCE_COLOR !== "0" &&
  (process.env.FORCE_COLOR ||
    process.stdout.isTTY);

const c = supportsColor
  ? {
      red: "\x1b[31m",
      green: "\x1b[32m",
      yellow: "\x1b[33m",
      cyan: "\x1b[36m",
      bold: "\x1b[1m",
      dim: "\x1b[2m",
      reset: "\x1b[0m",
    }
  : { red: "", green: "", yellow: "", cyan: "", bold: "", dim: "", reset: "" };

// ─── IOCs conhecidos ────────────────────────────────────────────────────────
const MALICIOUS_AXIOS_VERSIONS = ["1.14.1", "0.30.4"];
const MALICIOUS_PACKAGES = ["plain-crypto-js"];
const MALICIOUS_VENDORED = ["@shadanai/openclaw", "@qqbrowser/openclaw-qbot"];
const C2_DOMAIN = "sfrclak.com";
const C2_IP = "142.11.206.73";
const C2_PORT = 8000;
const KNOWN_HASHES = {
  "axios@1.14.1": "2553649f232204966871cea80a5d0d6adc700ca",
  "axios@0.30.4": "d6f3f62fd3b9f5432f5782b62d8cfd5247d5ee71",
  "plain-crypto-js@4.2.1": "07d889e2dadce6f3910dcbc253317d28ca61c766",
};
const PERSISTENCE_PATTERNS = [
  "sfrclak",
  "plain-crypto",
  "142.11.206.73",
  "ld.py",
];

// ─── Estado do scan ─────────────────────────────────────────────────────────
let issuesFound = 0;
let axiosInstances = 0;

// ─── Helpers ────────────────────────────────────────────────────────────────
function log(icon, color, msg) {
  console.log(`${color}  ${icon} ${msg}${c.reset}`);
}

function ok(msg) { log("✔", c.green, msg); }
function fail(msg) { log("✖", c.red, msg); issuesFound++; }
function warn(msg) { log("⚠", c.yellow, msg); }
function info(msg) { log("→", c.dim, msg); }

function header(step, total, msg) {
  console.log(`\n${c.bold}[${step}/${total}] ${msg}${c.reset}`);
}

function fileExists(p) {
  try { return fs.statSync(p).isFile(); } catch { return false; }
}

function dirExists(p) {
  try { return fs.statSync(p).isDirectory(); } catch { return false; }
}

/**
 * Percorre recursivamente o diretório buscando node_modules,
 * mas sem entrar em node_modules aninhados (evita explosão).
 */
function walkNodeModules(baseDir, callback) {
  const seen = new Set();

  function walk(dir, depth) {
    if (depth > 15) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

    for (const entry of entries) {
      if (!entry.isDirectory()) continue;
      if (entry.name.startsWith(".") || entry.name === ".git") continue;

      const full = path.join(dir, entry.name);
      if (seen.has(full)) continue;
      seen.add(full);

      if (entry.name === "node_modules") {
        callback(full);
        // Não entra recursivamente dentro de node_modules
      } else {
        walk(full, depth + 1);
      }
    }
  }

  walk(baseDir, 0);
}

/**
 * Busca um diretório/pacote dentro de node_modules (suporta scoped packages).
 */
function findPackageInNodeModules(nmDir, packageName) {
  if (packageName.startsWith("@")) {
    const parts = packageName.split("/");
    return path.join(nmDir, parts[0], parts[1]);
  }
  return path.join(nmDir, packageName);
}

function readJsonSafe(filePath) {
  try {
    return JSON.parse(fs.readFileSync(filePath, "utf8"));
  } catch {
    return null;
  }
}

function readFileSafe(filePath) {
  try {
    return fs.readFileSync(filePath, "utf8");
  } catch {
    return null;
  }
}

function shellExec(cmd) {
  try {
    return execSync(cmd, { encoding: "utf8", timeout: 5000, stdio: ["pipe", "pipe", "pipe"] }).trim();
  } catch {
    return "";
  }
}

// ─── CHECK 1: plain-crypto-js em node_modules ──────────────────────────────
function checkMaliciousPackages(baseDir) {
  header(1, 6, "Buscando pacotes maliciosos em node_modules...");
  let found = false;

  walkNodeModules(baseDir, (nmDir) => {
    for (const pkg of MALICIOUS_PACKAGES) {
      const pkgDir = path.join(nmDir, pkg);
      if (dirExists(pkgDir)) {
        fail(`COMPROMETIDO! ${pkg} encontrado em:`);
        info(pkgDir);
        found = true;
      }
    }
  });

  if (!found) ok("Nenhum pacote malicioso encontrado");
}

// ─── CHECK 2: Versões do axios instaladas ───────────────────────────────────
function checkAxiosVersions(baseDir) {
  header(2, 6, "Verificando versões do axios instaladas...");
  let foundAny = false;

  walkNodeModules(baseDir, (nmDir) => {
    const axiosPkg = path.join(nmDir, "axios", "package.json");
    if (!fileExists(axiosPkg)) return;

    const pkg = readJsonSafe(axiosPkg);
    if (!pkg || !pkg.version) return;

    foundAny = true;
    axiosInstances++;
    const projectDir = path.dirname(nmDir);
    const projectName = path.basename(projectDir);

    if (MALICIOUS_AXIOS_VERSIONS.includes(pkg.version)) {
      fail(`VERSÃO MALICIOSA → axios@${pkg.version} em '${projectName}'`);
      info(projectDir);

      // Verifica se o axios tem plain-crypto-js como dependência
      const deps = { ...pkg.dependencies, ...pkg.devDependencies };
      if (deps && deps["plain-crypto-js"]) {
        fail(`  Dependência maliciosa confirmada: plain-crypto-js@${deps["plain-crypto-js"]}`);
      }
    } else {
      ok(`axios@${pkg.version} (seguro) — ${projectName}`);

      // Verificação extra: o axios legítimo tem apenas 3 deps
      const deps = pkg.dependencies ? Object.keys(pkg.dependencies) : [];
      const expectedDeps = ["follow-redirects", "form-data", "proxy-from-env"];
      const unexpected = deps.filter((d) => !expectedDeps.includes(d));
      if (unexpected.length > 0) {
        warn(`  Dependências inesperadas no axios: ${unexpected.join(", ")}`);
        info("  O axios legítimo tem apenas: follow-redirects, form-data, proxy-from-env");
      }
    }
  });

  if (!foundAny) warn("Nenhuma instalação do axios encontrada no escopo");
}

// ─── CHECK 3: Pacotes vendored maliciosos ───────────────────────────────────
function checkVendoredPackages(baseDir) {
  header(3, 6, "Buscando pacotes vendored com axios malicioso...");
  let found = false;

  walkNodeModules(baseDir, (nmDir) => {
    for (const pkg of MALICIOUS_VENDORED) {
      const pkgDir = findPackageInNodeModules(nmDir, pkg);
      if (dirExists(pkgDir)) {
        fail(`Pacote vendored malicioso: ${pkg}`);
        info(pkgDir);
        found = true;
      }
    }
  });

  if (!found) ok("Nenhum pacote vendored malicioso");
}

// ─── CHECK 4: Referências em lockfiles ──────────────────────────────────────
function checkLockfiles(baseDir) {
  header(4, 6, "Buscando referências em lockfiles...");
  const lockfileNames = [
    "package-lock.json",
    "yarn.lock",
    "pnpm-lock.yaml",
    "bun.lockb",
  ];
  let found = false;

  function scanDir(dir, depth) {
    if (depth > 10) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }

    for (const entry of entries) {
      if (entry.name === "node_modules" || entry.name.startsWith(".")) continue;

      const full = path.join(dir, entry.name);

      if (entry.isFile() && lockfileNames.includes(entry.name)) {
        const content = readFileSafe(full);
        if (content && content.includes("plain-crypto-js")) {
          fail(`Referência a plain-crypto-js em: ${full}`);
          found = true;
        }
      }

      // Também checa package.json (fora de node_modules)
      if (entry.isFile() && entry.name === "package.json") {
        const content = readFileSafe(full);
        if (content && content.includes("plain-crypto-js")) {
          fail(`Referência a plain-crypto-js em: ${full}`);
          found = true;
        }
      }

      if (entry.isDirectory()) {
        scanDir(full, depth + 1);
      }
    }
  }

  scanDir(baseDir, 0);
  if (!found) ok("Lockfiles limpos");
}

// ─── CHECK 5: Artefatos RAT no sistema ──────────────────────────────────────
function checkRATArtifacts() {
  header(5, 6, "Verificando artefatos do RAT no sistema...");
  let found = false;
  const platform = os.platform();

  // Payload dropper
  const tmpPayloads = [
    path.join(os.tmpdir(), "ld.py"),
    "/tmp/ld.py", // fallback explícito pra Linux/macOS
  ];

  for (const p of [...new Set(tmpPayloads)]) {
    if (fileExists(p)) {
      fail(`PAYLOAD DROPPER encontrado: ${p}`);
      found = true;
    }
  }

  // Shell profiles (Linux/macOS)
  if (platform !== "win32") {
    const homeDir = os.homedir();
    const profiles = [".bashrc", ".zshrc", ".bash_profile", ".profile"];

    for (const profile of profiles) {
      const profilePath = path.join(homeDir, profile);
      const content = readFileSafe(profilePath);
      if (!content) continue;

      const lines = content.split("\n");
      for (let i = 0; i < lines.length; i++) {
        for (const pattern of PERSISTENCE_PATTERNS) {
          if (lines[i].includes(pattern)) {
            fail(`PERSISTÊNCIA detectada em ${profilePath} (linha ${i + 1})`);
            info(`  ${lines[i].trim()}`);
            found = true;
          }
        }
      }
    }
  }

  // Registry / Startup (Windows)
  if (platform === "win32") {
    const startupDir = path.join(
      os.homedir(),
      "AppData",
      "Roaming",
      "Microsoft",
      "Windows",
      "Start Menu",
      "Programs",
      "Startup"
    );
    if (dirExists(startupDir)) {
      try {
        const startupFiles = fs.readdirSync(startupDir);
        for (const f of startupFiles) {
          const content = readFileSafe(path.join(startupDir, f));
          if (content) {
            for (const pattern of PERSISTENCE_PATTERNS) {
              if (content.includes(pattern)) {
                fail(`PERSISTÊNCIA detectada em Startup: ${f}`);
                found = true;
              }
            }
          }
        }
      } catch { /* sem acesso */ }
    }

    // Scheduled Tasks com padrões maliciosos
    const taskOutput = shellExec("schtasks /query /fo CSV /nh 2>nul");
    if (taskOutput) {
      for (const pattern of PERSISTENCE_PATTERNS) {
        if (taskOutput.includes(pattern)) {
          fail(`Scheduled Task suspeita contendo '${pattern}'`);
          found = true;
        }
      }
    }
  }

  // Processos suspeitos (cross-platform)
  let procOutput = "";
  if (platform === "win32") {
    procOutput = shellExec('tasklist /FO CSV /NH 2>nul');
    // Também tenta wmic pra linha de comando completa
    const wmicOutput = shellExec('wmic process get CommandLine 2>nul');
    procOutput += "\n" + wmicOutput;
  } else {
    procOutput = shellExec("ps aux 2>/dev/null");
  }
  if (procOutput) {
    for (const pattern of PERSISTENCE_PATTERNS) {
      if (procOutput.includes(pattern)) {
        fail(`PROCESSO SUSPEITO rodando com padrão: '${pattern}'`);
        found = true;
      }
    }
  }

  if (!found) ok("Nenhum artefato RAT detectado");
}

// ─── CHECK 6: Conexões de rede com C2 ──────────────────────────────────────
function checkC2Connections() {
  header(6, 6, "Verificando conexões com C2...");
  let found = false;
  const platform = os.platform();

  let connOutput = "";
  if (platform === "win32") {
    connOutput = shellExec("netstat -an 2>nul");
  } else {
    connOutput = shellExec("ss -tnp 2>/dev/null") || shellExec("netstat -tn 2>/dev/null");
  }

  if (connOutput) {
    if (connOutput.includes(C2_IP)) {
      fail(`CONEXÃO ATIVA com C2: ${C2_IP}`);
      found = true;
    }
    if (connOutput.includes(`:${C2_PORT}`) && connOutput.includes(C2_IP)) {
      fail(`Conexão na porta ${C2_PORT} com IP do C2 detectada!`);
      found = true;
    }
  } else {
    warn("Não foi possível verificar conexões de rede — verifique manualmente");
  }

  // DNS check cross-platform
  let dnsOutput = "";
  if (platform === "win32") {
    dnsOutput = shellExec(`nslookup ${C2_DOMAIN} 2>nul`);
  } else {
    dnsOutput = shellExec(`dig +short ${C2_DOMAIN} 2>/dev/null`) ||
                shellExec(`host ${C2_DOMAIN} 2>/dev/null`);
  }

  if (dnsOutput && dnsOutput.includes(".")) {
    // Filtra respostas que parecem IPs válidos
    const ips = dnsOutput.match(/\d+\.\d+\.\d+\.\d+/g);
    if (ips && ips.length > 0) {
      warn(`Domínio C2 ${C2_DOMAIN} resolve para: ${ips.join(", ")}`);
      info("Considere bloquear no DNS/firewall corporativo");
    }
  }

  if (!found) ok("Sem conexões ativas com C2");
}

// ─── MAIN ───────────────────────────────────────────────────────────────────
function main() {
  const baseDir = path.resolve(process.argv[2] || ".");
  const platform = os.platform();
  const platformName =
    platform === "win32" ? "Windows" :
    platform === "darwin" ? "macOS" : "Linux";

  console.log("");
  console.log(`${c.cyan}${c.bold}════════════════════════════════════════════════════════════════${c.reset}`);
  console.log(`${c.cyan}${c.bold}  🔍 AXIOS SUPPLY CHAIN ATTACK — SCANNER v2.0 (Node.js)${c.reset}`);
  console.log(`${c.cyan}${c.bold}  Incidente: 31/03/2026 | IOCs: StepSecurity / SANS${c.reset}`);
  console.log(`${c.cyan}${c.bold}════════════════════════════════════════════════════════════════${c.reset}`);
  console.log("");
  console.log(`${c.dim}  Plataforma: ${platformName} (${os.arch()})${c.reset}`);
  console.log(`${c.dim}  Node.js:    ${process.version}${c.reset}`);
  console.log(`${c.dim}  Escaneando: ${baseDir}${c.reset}`);
  console.log(`${c.dim}  Início:     ${new Date().toISOString()}${c.reset}`);

  if (!dirExists(baseDir)) {
    console.log(`\n${c.red}  ✖ Diretório não encontrado: ${baseDir}${c.reset}`);
    process.exit(1);
  }

  checkMaliciousPackages(baseDir);
  checkAxiosVersions(baseDir);
  checkVendoredPackages(baseDir);
  checkLockfiles(baseDir);
  checkRATArtifacts();
  checkC2Connections();

  // Resultado final
  console.log("");
  console.log(`${c.cyan}${c.bold}════════════════════════════════════════════════════════════════${c.reset}`);

  if (issuesFound > 0) {
    console.log(`${c.red}${c.bold}  ⚠  RESULTADO: ${issuesFound} PROBLEMA(S) ENCONTRADO(S)${c.reset}`);
    console.log("");
    console.log(`${c.yellow}  AÇÕES IMEDIATAS:${c.reset}`);
    console.log(`  ${c.bold}1.${c.reset} npm install axios@1.14.0  ${c.dim}(ou axios@0.30.3 para 0.x)${c.reset}`);
    console.log(`  ${c.bold}2.${c.reset} Remover node_modules/plain-crypto-js de todos os projetos`);
    console.log(`  ${c.bold}3.${c.reset} npm install --ignore-scripts`);
    console.log(`  ${c.bold}4.${c.reset} Rotacionar TODOS os secrets, tokens, chaves SSH`);
    console.log(`  ${c.bold}5.${c.reset} Bloquear ${C2_DOMAIN} e ${C2_IP} no firewall/DNS`);
    console.log(`  ${c.bold}6.${c.reset} Auditar shell profiles / Startup / Scheduled Tasks`);
    console.log(`  ${c.bold}7.${c.reset} Auditar pipelines CI/CD que rodaram nas últimas 48h`);
    console.log("");
    console.log(`${c.red}  Se o RAT executou, assuma comprometimento total do sistema.${c.reset}`);
  } else {
    console.log(`${c.green}${c.bold}  ✔  RESULTADO: SISTEMA LIMPO — NENHUM IOC DETECTADO${c.reset}`);
    console.log("");
    console.log(`${c.dim}  Recomendações preventivas:${c.reset}`);
    console.log(`${c.dim}  • Use npm install --ignore-scripts como padrão${c.reset}`);
    console.log(`${c.dim}  • Pin versões exatas no package.json (sem ^ ou ~)${c.reset}`);
    console.log(`${c.dim}  • Rode npm audit e npm outdated regularmente${c.reset}`);
    console.log(`${c.dim}  • Habilite 2FA na sua conta npm${c.reset}`);
  }

  console.log("");
  console.log(`${c.dim}  Fim: ${new Date().toISOString()}${c.reset}`);
  console.log(`${c.cyan}${c.bold}════════════════════════════════════════════════════════════════${c.reset}`);
  console.log("");

  process.exit(issuesFound > 0 ? 1 : 0);
}

main();
