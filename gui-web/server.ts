import { parseArgs } from "node:util";
import { access } from "node:fs/promises";
import { isAbsolute, resolve } from "node:path";
import { Backend, resolveBackend } from "./backend";
import { BodyTooLarge, PRIVATE_MEDIA, readPrivateBytes } from "./secret";

interface Session { csrf: string; secret?: Uint8Array; touched: number }
const SESSION_TTL = 12 * 60 * 60 * 1000;
const MAX_BODY = 16384;
const encoder = new TextEncoder();
const cookieName = "gittorrent_session";
const securityHeaders = {
  "Cache-Control": "no-store",
  "X-Content-Type-Options": "nosniff",
  "Referrer-Policy": "no-referrer",
  "Content-Security-Policy": "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; connect-src 'self'; frame-ancestors 'none'; base-uri 'none'; form-action 'self'",
};

function clearSessionSecret(session: Session) {
  session.secret?.fill(0);
  session.secret = undefined;
}

export function createApp(backend: Backend, port: number, javascript: string | (() => Promise<string>), now = Date.now) {
  const sessions = new Map<string, Session>();
  let busy = false;
  const expire = () => {
    for (const [id, session] of sessions) if (now() - session.touched > SESSION_TTL) {
      clearSessionSecret(session);
      sessions.delete(id);
      void backend.stopNode(id);
    }
  };
  const timer = setInterval(expire, 60_000);
  timer.unref();
  const json = (body: unknown, status = 200, headers: Record<string, string> = {}) =>
    Response.json(body, { status, headers: { ...securityHeaders, ...headers } });
  const text = (body: Record<string, unknown>, key: string, optional = false) => {
    const value = body[key];
    if (optional && (value === undefined || value === "")) return "";
    if (typeof value !== "string" || !value.trim() || value.includes("\0")) throw new Error(`Preencha o campo ${key}.`);
    return value;
  };

  async function recoveryInput(command: "check-words" | "restore", mnemonic: string, password?: string) {
    const input = encoder.encode(JSON.stringify({ mnemonic, password }));
    try { return await backend.run(["profile", command], undefined, input); }
    finally { input.fill(0); }
  }

  async function installSecret(session: Session, sid: string, secret: Uint8Array, operation: () => Promise<void>) {
    let installed = false;
    try {
      await operation();
      if (sessions.get(sid) !== session) throw new Error("Sessão encerrada.");
      clearSessionSecret(session);
      session.secret = secret;
      installed = true;
      return { ok: true };
    } finally { if (!installed) secret.fill(0); }
  }

  async function privateRequest(route: string, bytes: Uint8Array, session: Session, sid: string) {
    if (route === "/api/profile/unlock" || route === "/api/profile/restore") {
      const restore = route.endsWith("/restore");
      const length = restore ? (bytes[0] << 8) | bytes[1] : bytes.length;
      if (length < 1 || length > 4096 || (restore && (bytes.length <= length + 2 || bytes.length > 8192))) {
        throw new Error("Dados de identidade inválidos.");
      }
      const secret = restore ? bytes.slice(2, 2 + length) : bytes.slice();
      return json(await installSecret(session, sid, secret, async () => {
        if (secret.includes(0) || secret.at(-1) === 10) throw new Error("Senha inválida.");
        if (restore) {
          await backend.run(["profile", "restore", "--raw"], undefined, bytes);
          backend.log("Identidade local configurada.");
        } else {
          await backend.run(["profile", "unlock"], undefined, secret);
        }
      }));
    }
    const command = route === "/api/profile/generate" ? "generate"
      : route === "/api/profile/check-words" ? "check-words"
      : route === "/api/profile/mnemonic" ? "mnemonic" : undefined;
    if (!command) return json({ error: "Operação desconhecida." }, 404);
    if (command === "mnemonic" && !(await backend.profile(session.secret)).unlocked) {
      throw new Error("Desbloqueie sua identidade para continuar.");
    }
    const words = await backend.privateWords(command, command === "mnemonic" ? session.secret : bytes);
    try {
      // Fetch takes its own copy. The application never turns the words into a string.
      return new Response(words, { headers: { ...securityHeaders, "Content-Type": PRIVATE_MEDIA } });
    } finally { words.fill(0); }
  }

  async function mutate(route: string, body: Record<string, unknown>, session: Session, sid: string) {
    if (route === "/api/profile/generate") return JSON.parse(await backend.run(["profile", "generate"]));
    if (route === "/api/profile/check-words") {
      return JSON.parse(await recoveryInput("check-words", text(body, "mnemonic")));
    }
    if (route === "/api/profile/restore" || route === "/api/profile/unlock") {
      const password = text(body, "password");
      const privateBytes = encoder.encode(password);
      return installSecret(session, sid, privateBytes, async () => {
        if (route === "/api/profile/restore") {
          await recoveryInput("restore", text(body, "mnemonic"), password);
          backend.log("Identidade local configurada.");
        } else {
          await backend.run(["profile", "unlock"], undefined, privateBytes);
        }
      });
    }
    if (route === "/api/profile/lock") {
      clearSessionSecret(session);
      await backend.stopNode(sid);
      return { ok: true };
    }
    const profile = await backend.profile(session.secret);
    if (route.startsWith("/api/profile/") || ["/api/repositories/new", "/api/repositories/fork", "/api/commit", "/api/pr", "/api/node/start"].includes(route)) {
      if (!profile.unlocked) throw new Error("Configure ou desbloqueie sua identidade para continuar.");
    }
    if (route === "/api/profile/mnemonic") return JSON.parse(await backend.run(["profile", "mnemonic"], undefined, session.secret));
    if (route === "/api/profile/export") {
      await backend.run(["profile", "export", "--out", resolve(backend.workspace, text(body, "path"))]);
      return { ok: true };
    }
    if (route === "/api/repositories/open") {
      const repo = await backend.load(text(body, "path"));
      await backend.remember(repo.path);
      backend.log(`Repositório aberto · ${repo.name}`);
      return repo;
    }
    if (route === "/api/repositories/new" || route === "/api/repositories/fork") {
      const name = text(body, "name").trim();
      if ([".", ".."].includes(name) || /[/\\]/.test(name)) throw new Error("Informe apenas o nome da nova pasta.");
      const out = resolve(backend.workspace, text(body, "parent"), name);
      const args = route.endsWith("fork") ? ["fork", "--out", out, "--", text(body, "source")] : ["new", "--", out];
      await backend.run(args, undefined, session.secret);
      const repo = await backend.load(out);
      await backend.remember(repo.path);
      backend.log(`Repositório criado · ${repo.name}`);
      return repo;
    }
    if (route === "/api/repositories/forget") {
      const id = text(body, "id");
      if (backend.node?.repoId === id) throw new Error("Pare o nó antes de remover este repositório da lista.");
      const path = backend.path(id);
      backend.paths = backend.paths.filter(p => p !== path);
      await backend.persist();
      return { ok: true };
    }
    if (route === "/api/node/stop") { await backend.stopNode(); return { ok: true }; }
    if (route === "/api/commit") {
      const path = backend.path(text(body, "id"));
      const output = await backend.run(["commit", `--message=${text(body, "message").trim()}`], path, session.secret);
      backend.log(output || "Commit assinado com sucesso.");
      return await backend.load(path);
    }
    if (route === "/api/pr") {
      const path = backend.path(text(body, "id"));
      const out = resolve(backend.workspace, text(body, "path"));
      if (out.split(/[/\\]/).some(p => p.toLowerCase() === ".p2pgit")) throw new Error("Salve o PR fora dos metadados .p2pgit.");
      let exists = false;
      try { await access(out); exists = true; } catch (error) { if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error; }
      if (exists) throw new Error("O destino já existe. Escolha outro nome para o arquivo de PR.");
      const output = await backend.run(["create-pr", "--out", out, "--", text(body, "target")], path, session.secret);
      backend.log(output || "Pull request criado.");
      return { output, path: out };
    }
    if (route === "/api/node/start") {
      await backend.startNode(text(body, "id"), sid, session.secret);
      return { ok: true };
    }
    if (route === "/api/verify") {
      const output = await backend.run(["verify", ".", "--chain"], backend.path(text(body, "id")));
      backend.log(output || "Cadeia de assinaturas verificada pelo backend.");
      return { output: output || "Cadeia de assinaturas válida." };
    }
    throw new Error("Operação desconhecida.");
  }

  return {
    async close() {
      clearInterval(timer);
      for (const session of sessions.values()) clearSessionSecret(session);
      sessions.clear();
      await backend.stopNode();
    },
    async fetch(request: Request) {
      const url = new URL(request.url);
      const host = request.headers.get("host") ?? url.host;
      if (![ `127.0.0.1:${port}`, `localhost:${port}` ].includes(host)) return json({ error: "Host não autorizado." }, 403);
      if (request.headers.get("sec-fetch-site") === "cross-site") return json({ error: "Origem não autorizada." }, 403);
      const origin = request.headers.get("origin");
      if (origin && origin !== `http://${host}`) return json({ error: "Origem não autorizada." }, 403);
      if (!url.pathname.startsWith("/api/")) {
        if (request.method !== "GET") return json({ error: "Método não permitido." }, 405);
        if (url.pathname === "/app.js") return new Response(typeof javascript === "string" ? javascript : await javascript(), { headers: { ...securityHeaders, "Content-Type": "text/javascript; charset=utf-8" } });
        const files: Record<string, [string, string]> = { "/": ["index.html", "text/html"], "/styles.css": ["styles.css", "text/css"], "/favicon.svg": ["favicon.svg", "image/svg+xml"] };
        const file = files[url.pathname];
        return file ? new Response(Bun.file(resolve(import.meta.dir, "public", file[0])), { headers: { ...securityHeaders, "Content-Type": `${file[1]}; charset=utf-8` } }) : json({ error: "Página não encontrada." }, 404);
      }
      expire();
      let sid = request.headers.get("cookie")?.split(";").map(p => p.trim()).find(p => p.startsWith(`${cookieName}=`))?.slice(cookieName.length + 1);
      let session = sid ? sessions.get(sid) : undefined;
      if (!session && request.method === "GET" && url.pathname === "/api/state") {
        if (sessions.size >= 32) return json({ error: "Muitas sessões abertas. Aguarde ou reinicie o servidor." }, 429);
        sid = crypto.randomUUID();
        session = { csrf: crypto.randomUUID(), touched: now() };
        sessions.set(sid, session);
      }
      if (!session || !sid) return json({ error: "Sessão expirada. Recarregue a página." }, 401);
      session.touched = now();
      try {
        if (request.method === "GET" && url.pathname === "/api/state") {
          let profile = null, profileError;
          try { profile = await backend.profile(session.secret); } catch (error) { profileError = (error as Error).message; }
          return json({ csrf: session.csrf, profile, profileError, repositories: await backend.repositories(),
            node: { running: !!backend.node, repoId: backend.node?.repoId }, activity: backend.activity,
            backend: backend.binary, network: backend.network, workspace: backend.workspace }, 200,
          { "Set-Cookie": `${cookieName}=${sid}; HttpOnly; SameSite=Strict; Path=/; Max-Age=${SESSION_TTL / 1000}` });
        }
        if (request.method === "GET" && url.pathname === "/api/history") return json(await backend.history(url.searchParams.get("id") ?? ""));
        if (request.method !== "POST") return json({ error: "Rota não encontrada." }, 404);
        if (request.headers.get("x-csrf-token") !== session.csrf) return json({ error: "Token de sessão inválido. Recarregue a página." }, 403);
        const contentType = request.headers.get("content-type")?.split(";", 1)[0].trim();
        const raw = contentType === PRIVATE_MEDIA;
        if (!raw && contentType !== "application/json") return json({ error: "Tipo de dados não aceito." }, 415);
        if (!request.body && !raw) return json({ error: "Corpo obrigatório." }, 400);
        const bytes = request.body ? await readPrivateBytes(request.body, MAX_BODY) : new Uint8Array();
        try {
          if (busy) return json({ error: "Outra operação está em andamento. Aguarde." }, 409);
          busy = true;
          try {
            if (raw) return await privateRequest(url.pathname, bytes, session, sid);
            const body = JSON.parse(new TextDecoder().decode(bytes));
            bytes.fill(0);
            if (!body || typeof body !== "object" || Array.isArray(body)) return json({ error: "JSON inválido." }, 400);
            try { return json(await mutate(url.pathname, body, session, sid)); }
            finally { delete body.password; delete body.mnemonic; }
          } finally { busy = false; }
        } finally { bytes.fill(0); }
      } catch (error) {
        if (error instanceof BodyTooLarge) return json({ error: "Dados excedem o limite de 16 KB." }, 413);
        // Secrets and recovery command outputs never enter the activity log.
        return json({ error: (error as Error).message }, 400);
      }
    },
  };
}

if (import.meta.main) {
  try {
    const { values } = parseArgs({ args: Bun.argv.slice(2), options: {
      backend: { type: "string" }, port: { type: "string", default: "4318" },
      workspace: { type: "string" }, "state-file": { type: "string" }, help: { type: "boolean" }, dev: { type: "boolean" },
    } });
    if (values.help) {
      console.log("GitTorrent Web · Bun\n\nbun server.ts [--port 4318] [--backend /caminho/git_torrent] [--workspace /pasta] [--state-file /arquivo.json]");
    } else {
      const port = Number(values.port);
      if (!Number.isInteger(port) || port < 1 || port > 65535) throw new Error("Porta inválida.");
      const workspace = values.workspace ? resolve(values.workspace) : resolve(import.meta.dir, "..");
      if (values["state-file"] && !isAbsolute(values["state-file"])) throw new Error("--state-file deve ser absoluto.");
      const backend = new Backend(await resolveBackend(values.backend), workspace, values["state-file"]);
      await backend.init();
      const buildClient = async () => {
        const bundle = await Bun.build({ entrypoints: [resolve(import.meta.dir, "src/app.ts")], target: "browser", minify: !values.dev });
        if (!bundle.success) throw new Error(bundle.logs.join("\n"));
        return bundle.outputs[0].text();
      };
      const javascript = await buildClient();
      const app = createApp(backend, port, values.dev ? buildClient : javascript);
      const server = Bun.serve({ hostname: "127.0.0.1", port, idleTimeout: 255, maxRequestBodySize: MAX_BODY, fetch: app.fetch });
      console.log(`GitTorrent Web · http://127.0.0.1:${server.port}\nBackend: ${backend.binary}\nCtrl+C para encerrar.`);
      const shutdown = async () => { await app.close(); await server.stop(true); process.exit(0); };
      process.on("SIGINT", shutdown); process.on("SIGTERM", shutdown);
    }
  } catch (error) { console.error((error as Error).message); process.exitCode = 1; }
}
