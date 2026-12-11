import { access, chmod, mkdir, readFile, realpath, rename, writeFile } from "node:fs/promises";
import { constants } from "node:fs";
import { basename, dirname, isAbsolute, join, resolve, sep } from "node:path";
import { homedir } from "node:os";
import type { FileSink } from "bun";
import type { Activity, Commit, Profile, Repository, RepoStatus } from "./src/types";
import { readPrivateBytes } from "./secret";

const stripAnsi = (text: string) => text.replace(/\x1b\[[0-9;]*m/g, "").trim();
export const repoId = (path: string) => Bun.hash(path).toString(16);

async function sendPrivateInput(stdin: FileSink, secret?: Uint8Array) {
  const copy = secret && new Uint8Array(secret);
  try {
    if (copy?.length) {
      stdin.write(copy);
      await stdin.flush();
    }
  } finally {
    try { await stdin.end(); }
    finally { copy?.fill(0); }
  }
}

export async function resolveBackend(explicit?: string) {
  const name = process.platform === "win32" ? "git_torrent.exe" : "git_torrent";
  const root = resolve(import.meta.dir, "..");
  const candidates = explicit ? [Bun.which(explicit) ?? resolve(explicit)] : [
    join(root, "target/debug", name), join(root, "target/release", name), Bun.which(name),
  ];
  for (const candidate of candidates) {
    if (!candidate) continue;
    try { await access(candidate, constants.X_OK); return resolve(candidate); } catch { /* Try next. */ }
  }
  throw new Error("Backend indisponível. Execute cargo build --features network na raiz ou use --backend /caminho/git_torrent.");
}

export class Backend {
  paths: string[] = [];
  activity: Activity[] = [];
  network = false;
  node: { process: Bun.Subprocess; repoId: string; owner: string } | null = null;
  constructor(
    readonly binary: string,
    readonly workspace: string,
    readonly stateFile = join(homedir(), ".p2pgit/web/repositories.json"),
    readonly env: Record<string, string | undefined> = process.env,
  ) {}

  async init() {
    try {
      const paths: unknown = JSON.parse(await readFile(this.stateFile, "utf8"));
      if (!Array.isArray(paths) || !paths.every(p => typeof p === "string" && isAbsolute(p))) throw new Error("Lista de repositórios inválida");
      this.paths = [...new Set(paths)];
    } catch (error) {
      if ((error as NodeJS.ErrnoException).code !== "ENOENT") throw error;
    }
    this.network = /\bdaemon\b/.test(await this.run(["--help"]));
  }

  log(message: string, error = false) {
    this.activity.push({ time: Date.now(), message: stripAnsi(message).slice(-16000), error });
    this.activity = this.activity.slice(-100);
  }

  async run(args: string[], cwd = this.workspace, secret?: Uint8Array) {
    const child = Bun.spawn([this.binary, ...args], {
      cwd, env: { ...this.env, NO_COLOR: "1", P2PGIT_LOG: "info" },
      stdin: "pipe", stdout: "pipe", stderr: "pipe",
    });
    const timeout = setTimeout(() => child.kill(), 180_000);
    try {
      const [out, err, code] = await Promise.all([
        new Response(child.stdout).text(), new Response(child.stderr).text(), child.exited,
        sendPrivateInput(child.stdin, secret),
      ]);
      if (code !== 0) throw new Error(stripAnsi(err || out) || "O backend interrompeu a operação.");
      return stripAnsi(out);
    } finally { clearTimeout(timeout); if (child.exitCode === null) child.kill(); }
  }

  async privateWords(command: "generate" | "mnemonic" | "check-words", input?: Uint8Array) {
    const child = Bun.spawn([this.binary, "profile", command, "--raw"], {
      cwd: this.workspace, env: { ...this.env, NO_COLOR: "1" },
      stdin: "pipe", stdout: "pipe", stderr: "ignore",
    });
    const timeout = setTimeout(() => child.kill(), 180_000);
    try {
      const [output, exited, sent] = await Promise.allSettled([
        readPrivateBytes(child.stdout, 24 * 9), child.exited, sendPrivateInput(child.stdin, input),
      ]);
      if (output.status === "fulfilled") {
        if (output.value.length && exited.status === "fulfilled" && exited.value === 0 && sent.status === "fulfilled") {
          return output.value;
        }
        output.value.fill(0);
      }
      throw new Error(command === "check-words" ? "Confira a ordem e a grafia das 24 palavras." : "Não foi possível obter as palavras de recuperação.");
    } finally { clearTimeout(timeout); if (child.exitCode === null) child.kill(); }
  }

  async profile(secret?: Uint8Array): Promise<Profile> {
    const status = JSON.parse(await this.run(["profile", "status"]));
    return { ...status, unlocked: status.exists && (!status.encrypted || secret !== undefined) };
  }

  async remember(path: string) {
    if (!this.paths.includes(path)) this.paths.push(path);
    await this.persist();
  }

  async persist() {
    await mkdir(dirname(this.stateFile), { recursive: true, mode: 0o700 });
    const temporary = `${this.stateFile}.${crypto.randomUUID()}.tmp`;
    await writeFile(temporary, JSON.stringify(this.paths, null, 2), { mode: 0o600 });
    await chmod(temporary, 0o600);
    await rename(temporary, this.stateFile);
  }

  path(id: string) {
    const path = this.paths.find(p => repoId(p) === id);
    if (!path) throw new Error("Repositório não encontrado. Abra a pasta primeiro.");
    return path;
  }

  async record(path: string, hash: string): Promise<Commit> {
    if (!/^[a-f0-9]{64}$/i.test(hash)) throw new Error("Hash de commit inválido.");
    const root = await realpath(path);
    const metadata = await realpath(join(root, ".p2pgit"));
    if (metadata !== join(root, ".p2pgit")) throw new Error("Metadados não podem apontar para outra pasta.");
    const file = await realpath(join(metadata, `commit_${hash}.json`));
    if (!file.startsWith(metadata + sep)) throw new Error("Caminho de commit inválido.");
    const raw = JSON.parse(await readFile(file, "utf8"));
    // Return only display fields; never expose repository identity files.
    return { hash, message: raw.message, timestamp: raw.timestamp, author_pubkey: raw.author_pubkey,
      files: raw.files, parent_hash: raw.parent_hash, merge_parents: raw.merge_parents ?? [] };
  }

  async load(path: string): Promise<Repository> {
    path = await realpath(resolve(this.workspace, path));
    const status: RepoStatus = JSON.parse(await this.run(["status", "--json"], path));
    const latest = status.head ? await this.record(path, status.head) : undefined;
    return { id: repoId(path), name: basename(path), path, status, latest };
  }

  async repositories() {
    return Promise.all(this.paths.map(async path => {
      try { return await this.load(path); }
      catch (error) { return { id: repoId(path), name: basename(path), path, error: (error as Error).message }; }
    }));
  }

  async history(id: string) {
    const repo = await this.load(this.path(id));
    const queue = repo.status?.head ? [repo.status.head] : [];
    const commits: Commit[] = [], seen = new Set<string>();
    while (queue.length && commits.length < 100) {
      const hash = queue.shift()!;
      if (seen.has(hash)) continue;
      seen.add(hash);
      const commit = await this.record(repo.path, hash);
      commits.push(commit);
      if (commit.parent_hash) queue.push(commit.parent_hash);
      queue.push(...commit.merge_parents);
    }
    return { commits, truncated: queue.length > 0 };
  }

  async startNode(id: string, owner: string, secret?: Uint8Array) {
    if (!this.network) throw new Error("Compile o backend com cargo build --features network para usar a rede DHT.");
    if (this.node) throw new Error("Já existe um nó em execução. Pare-o antes de iniciar outro.");
    const cwd = this.path(id);
    const child = Bun.spawn([this.binary, "daemon"], {
      cwd, env: { ...this.env, NO_COLOR: "1" }, stdin: "pipe", stdout: "pipe", stderr: "pipe",
    });
    const node = { process: child, repoId: id, owner };
    this.node = node;
    try { await sendPrivateInput(child.stdin, secret); }
    catch (error) {
      if (this.node === node) this.node = null;
      child.kill();
      throw error;
    }
    this.log(`Iniciando nó DHT · ${basename(cwd)}`);
    const stream = async (source: ReadableStream<Uint8Array>) => {
      const reader = source.getReader(), decoder = new TextDecoder();
      try { while (true) { const { done, value } = await reader.read(); if (done) break; this.log(decoder.decode(value, { stream: true })); } }
      catch { /* Process shutdown closes streams. */ }
    };
    void Promise.all([stream(child.stdout), stream(child.stderr), child.exited]).then(([, , code]) => {
      if (this.node === node) this.node = null;
      this.log(`Nó DHT encerrado (código ${code}).`, code !== 0);
    });
  }

  async stopNode(owner?: string) {
    if (!this.node || (owner && this.node.owner !== owner)) return;
    const node = this.node;
    node.process.kill("SIGTERM");
    const timer = setTimeout(() => node.process.kill("SIGKILL"), 3000);
    try { await node.process.exited; } finally { clearTimeout(timer); }
    if (this.node === node) this.node = null;
  }
}
