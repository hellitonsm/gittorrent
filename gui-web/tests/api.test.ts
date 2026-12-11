import { afterAll, describe, expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Backend, resolveBackend } from "../backend";
import { createApp } from "../server";
import { PRIVATE_MEDIA, readPrivateBytes } from "../secret";
import type { Repository, State } from "../src/types";

const fixtures: { root: string; app: ReturnType<typeof createApp> }[] = [];
const origin = "http://127.0.0.1:4318";
async function fixture(now?: () => number) {
  const root = await mkdtemp(join(tmpdir(), "gittorrent-web-test-"));
  const home = join(root, "private-home");
  await mkdir(home);
  // Match the Rust integration suite: isolate every profile from the user's key.
  const backend = new Backend(await resolveBackend(process.env.GUI_WEB_TEST_BACKEND), root, join(root, "state/repos.json"), {
    ...process.env, HOME: home, USERPROFILE: home,
  });
  await backend.init();
  const app = createApp(backend, 4318, "console.log('test');", now);
  fixtures.push({ root, app });
  let cookie = "", csrf = "";
  const request = async (path: string, body?: object, headers: Record<string, string> = {}) => {
    const raw = body instanceof Uint8Array;
    const response = await app.fetch(new Request(origin + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { cookie, ...(body === undefined ? {} : { "Content-Type": raw ? PRIVATE_MEDIA : "application/json", "X-CSRF-Token": csrf, origin }), ...headers },
      body: raw ? body as Uint8Array<ArrayBuffer> : JSON.stringify(body),
    }));
    const setCookie = response.headers.get("set-cookie");
    if (setCookie) cookie = setCookie.split(";")[0];
    return response;
  };
  const state = async () => {
    const response = await request("/api/state");
    expect(response.status).toBe(200);
    const state = await response.json() as State;
    csrf = state.csrf;
    return state;
  };
  const post = async <T>(path: string, body: object): Promise<T> => {
    const response = await request(path, body);
    const data = await response.json();
    if (response.status !== 200) throw new Error(`${path}: ${data.error}`);
    return data;
  };
  await state();
  return { root, home, backend, app, request, state, post };
}

afterAll(async () => {
  for (const f of fixtures) { await f.app.close(); await rm(f.root, { recursive: true, force: true }); }
});

describe("Bun API with the real Rust backend", () => {
  test("encrypted identity, signed commits, fork ancestry, verification and remembered repositories", async () => {
    const f = await fixture();
    expect((await f.state()).profile?.exists).toBe(false);
    const generated = await f.post<{ mnemonic: string }>("/api/profile/generate", {});
    expect(generated.mnemonic.split(" ")).toHaveLength(24);
    expect((await f.state()).profile?.exists).toBe(false);
    const password = "a-private-test-password";
    await f.post("/api/profile/restore", { mnemonic: generated.mnemonic, password });
    expect((await f.state()).profile).toMatchObject({ exists: true, encrypted: true, unlocked: true });
    const vault = JSON.parse(await readFile(join(f.home, ".p2pgit/desktop/profile.json"), "utf8"));
    expect(vault.seed).toBeUndefined();
    const repo = await f.post<Repository>("/api/repositories/new", { name: "original", parent: f.root });
    expect(repo.status?.head).toBeNull();
    await mkdir(join(repo.path, "src"));
    const source = '<script>alert("untrusted content")</script>\n';
    await writeFile(join(repo.path, "README.md"), "# A signed repository\n\nCreated by a real backend test.\n");
    await writeFile(join(repo.path, "src/app.txt"), source);
    const first = await f.post<Repository>("/api/commit", { id: repo.id, message: "Primeiro commit" });
    expect(first.latest?.files["src/app.txt"]).toBe(source);
    await writeFile(join(repo.path, "src/app.txt"), "second snapshot\n");
    const second = await f.post<Repository>("/api/commit", { id: repo.id, message: "Segundo commit" });
    expect(second.latest?.parent_hash).toBe(first.status?.head!);
    const h = await (await f.request(`/api/history?id=${repo.id}`)).json();
    expect(h.commits).toHaveLength(2);
    const fork = await f.post<Repository>("/api/repositories/fork", { name: "contribution", parent: f.root, source: repo.path });
    expect(fork.status?.address).not.toBe(repo.status?.address);
    expect(fork.status?.upstream).toBe(repo.status?.address!);
    const forkHistory = await (await f.request(`/api/history?id=${fork.id}`)).json();
    expect(forkHistory.commits).toHaveLength(3);
    await f.post("/api/verify", { id: fork.id });
    const words = await f.post<{ mnemonic: string }>("/api/profile/mnemonic", {});
    expect(words.mnemonic).toBe(generated.mnemonic);
    const backup = join(f.root, "encrypted-backup.json");
    await f.post("/api/profile/export", { path: backup });
    expect(JSON.parse(await readFile(backup, "utf8")).seed).toBeUndefined();
    await f.post("/api/profile/lock", {});
    expect((await f.state()).profile?.unlocked).toBe(false);
    expect((await f.request("/api/commit", { id: repo.id, message: "Denied" })).status).toBe(400);
    expect((await f.request("/api/profile/unlock", { password: "incorrect" })).status).toBe(400);
    await f.post("/api/profile/unlock", { password });
    const current = await f.state();
    expect(current.profile?.unlocked).toBe(true);
    const serialized = JSON.stringify(current);
    expect(serialized).not.toContain(generated.mnemonic);
    expect(serialized).not.toContain(password);
    expect(serialized).not.toContain("ciphertext");
    expect(serialized).not.toContain("private_key_hex");
    const restored = new Backend(f.backend.binary, f.root, f.backend.stateFile, f.backend.env);
    await restored.init();
    expect(restored.paths).toEqual([repo.path, fork.path]);
    await f.post("/api/repositories/forget", { id: fork.id });
    expect((await f.state()).repositories.map(r => r.id)).toEqual([repo.id]);
    expect(await Bun.file(join(fork.path, "src/app.txt")).text()).toBe("second snapshot\n");
  }, 120000);

  test("rejects cross-origin requests, forged hosts, missing CSRF and oversized bodies", async () => {
    const f = await fixture();
    expect((await f.request("/api/state", undefined, { origin: "https://attacker.example" })).status).toBe(403);
    expect((await f.request("/api/state", undefined, { host: "attacker.example:4318" })).status).toBe(403);
    expect((await f.request("/api/state", undefined, { "sec-fetch-site": "cross-site" })).status).toBe(403);
    expect((await f.request("/api/profile/generate", {}, { "x-csrf-token": "invalid" })).status).toBe(403);
    expect((await f.request("/api/profile/generate", { data: "x".repeat(17000) })).status).toBe(413);
    const response = await f.request("/api/state");
    expect(response.headers.get("set-cookie")).toContain("HttpOnly; SameSite=Strict");
    expect(response.headers.get("cache-control")).toBe("no-store");
    expect(response.headers.get("access-control-allow-origin")).toBeNull();
    expect((await f.request("/.p2pgit/identity.json")).status).toBe(404);
  });

  test("does not share an unlocked identity between browser sessions", async () => {
    const f = await fixture();
    const generated = await f.post<{ mnemonic: string }>("/api/profile/generate", {});
    await f.post("/api/profile/restore", { mnemonic: generated.mnemonic, password: "isolated password" });
    expect((await f.state()).profile?.unlocked).toBe(true);
    const other = await f.app.fetch(new Request(origin + "/api/state"));
    expect((await other.json()).profile.unlocked).toBe(false);
  }, 10000);

  test("keeps recovery secrets out of public API state", async () => {
    const f = await fixture();
    const generated = await f.post<{ mnemonic: string }>("/api/profile/generate", {});
    const password = "a-disposable-profile-state-password";
    await f.post("/api/profile/restore", { mnemonic: generated.mnemonic, password });
    const current = await f.state();
    expect(current.profile).toMatchObject({ exists: true, encrypted: true, unlocked: true });
    const serialized = JSON.stringify(current);
    expect(serialized).not.toContain(generated.mnemonic);
    expect(serialized).not.toContain(password);
    expect(serialized).not.toContain("ciphertext");
    expect(serialized).not.toContain("private_key_hex");
  }, 120000);

  test("wipes binary recovery input, output and session password buffers", async () => {
    let time = Date.now();
    const f = await fixture(() => time);
    const captured: Uint8Array[] = [];
    const recovery: Uint8Array[] = [];
    const output: Uint8Array[] = [];
    const original = f.backend.run.bind(f.backend);
    f.backend.run = (args, cwd, input) => {
      if (args[0] === "profile" && args[1] === "unlock" && input) captured.push(input);
      if (args[0] === "profile" && args[1] === "restore" && args[2] === "--raw" && input) {
        recovery.push(input);
      }
      return original(args, cwd, input);
    };
    const originalWords = f.backend.privateWords.bind(f.backend);
    f.backend.privateWords = async (command, input) => {
      if (command === "check-words" && input) recovery.push(input);
      const result = await originalWords(command, input);
      output.push(result);
      return result;
    };
    const encode = (text: string) => new TextEncoder().encode(text);
    const wiped = (bytes: Uint8Array) => bytes.length > 0 && bytes.every(byte => byte === 0);
    expect((await f.request("/api/profile/check-words", encode("invalid test words"))).status).toBe(400);
    expect(wiped(recovery[0])).toBe(true);
    const generated = await f.request("/api/profile/generate", new Uint8Array());
    expect(generated.status).toBe(200);
    expect(generated.headers.get("content-type")).toBe(PRIVATE_MEDIA);
    expect(generated.headers.get("cache-control")).toBe("no-store");
    const words = new Uint8Array(await generated.arrayBuffer());
    expect(wiped(output[0])).toBe(true);
    expect(words.filter(byte => byte === 32)).toHaveLength(23);
    const checked = await f.request("/api/profile/check-words", words);
    expect(checked.status).toBe(200);
    const normalized = new Uint8Array(await checked.arrayBuffer());
    expect(normalized).toEqual(words);
    normalized.fill(0);
    expect(wiped(output[1])).toBe(true);
    expect(wiped(recovery[1])).toBe(true);
    const password = encode('disposable-"é"-test-password');
    const frame = new Uint8Array(2 + password.length + words.length);
    new DataView(frame.buffer).setUint16(0, password.length);
    frame.set(password, 2);
    frame.set(words, 2 + password.length);
    expect((await f.request("/api/profile/restore", new Uint8Array([0, 8, 65]))).status).toBe(400);
    expect((await f.request("/api/profile/restore", frame)).status).toBe(200);
    frame.fill(0);
    expect(wiped(recovery[2])).toBe(true);
    const displayed = await f.request("/api/profile/mnemonic", new Uint8Array());
    expect(displayed.status).toBe(200);
    const displayedBytes = new Uint8Array(await displayed.arrayBuffer());
    expect(displayedBytes).toEqual(words);
    displayedBytes.fill(0);
    words.fill(0);
    expect(wiped(output[2])).toBe(true);
    const unlock = async () => expect((await f.request("/api/profile/unlock", password)).status).toBe(200);
    await unlock();
    expect(wiped(captured[0])).toBe(false);
    expect((await f.request("/api/profile/unlock", encode("incorrect"))).status).toBe(400);
    expect(wiped(captured[1])).toBe(true);
    expect(wiped(captured[0])).toBe(false);
    await unlock();
    expect(wiped(captured[0])).toBe(true);
    await f.post("/api/profile/lock", {});
    expect(wiped(captured[2])).toBe(true);
    await unlock();
    time += 13 * 60 * 60 * 1000;
    await f.state();
    expect(wiped(captured[3])).toBe(true);
    await unlock();
    expect(wiped(captured[4])).toBe(false);
    await f.app.close();
    expect(wiped(captured[4])).toBe(true);
    password.fill(0);
  }, 120000);

  test("wipes transport chunks on success and rejection", async () => {
    const first = Uint8Array.of(1, 2), second = Uint8Array.of(3, 4);
    const stream = () => new ReadableStream<Uint8Array>({ start(c) { c.enqueue(first); c.enqueue(second); c.close(); } });
    const bytes = await readPrivateBytes(stream(), 4);
    expect(bytes).toEqual(Uint8Array.of(1, 2, 3, 4));
    expect([...first, ...second]).toEqual([0, 0, 0, 0]);
    bytes.fill(0);
    first.fill(1);
    second.fill(2);
    await expect(readPrivateBytes(stream(), 3)).rejects.toThrow();
    expect([...first, ...second]).toEqual([0, 0, 0, 0]);
  });

  test("rejects invalid repository names, unsafe backups and escaping commit symlinks", async () => {
    const f = await fixture();
    const generated = await f.post<{ mnemonic: string }>("/api/profile/generate", {});
    const unprotected = await f.request("/api/profile/restore", { mnemonic: generated.mnemonic, password: "" });
    expect(unprotected.status).toBe(400);
    expect((await f.state()).profile?.exists).toBe(false);
    await f.post("/api/profile/restore", { mnemonic: generated.mnemonic, password: "sandbox-profile-password" });
    expect((await f.request("/api/repositories/new", { name: "../escape", parent: f.root })).status).toBe(400);
    const repo = await f.post<Repository>("/api/repositories/new", { name: "safe", parent: f.root });
    expect((await f.request("/api/profile/export", { path: join(repo.path, "secret.json") })).status).toBe(400);
    await writeFile(join(repo.path, "hello.txt"), "hello\n");
    const committed = await f.post<Repository>("/api/commit", { id: repo.id, message: "Snapshot" });
    expect((await f.request("/api/history?id=../../outside")).status).toBe(400);
    expect((await f.request("/api/pr", { id: repo.id, target: repo.status!.address, path: join(repo.path, ".p2pgit/secret.json") })).status).toBe(400);
    const external = join(f.root, "external.json");
    await writeFile(external, JSON.stringify(committed.latest));
    const commitPath = join(repo.path, `.p2pgit/commit_${committed.status!.head}.json`);
    await rm(commitPath);
    await symlink(external, commitPath);
    await expect(f.backend.record(repo.path, committed.status!.head!)).rejects.toThrow("Caminho de commit inválido");
    expect((await f.request("/app.js")).headers.get("content-type")).toContain("text/javascript");
  }, 120000);
});
