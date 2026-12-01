import { afterAll, describe, expect, test } from "bun:test";
import { mkdtemp, mkdir, readFile, rm, symlink, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { Backend, resolveBackend } from "../backend";
import { createApp } from "../server";
import type { Repository, State } from "../src/types";

const fixtures: { root: string; app: ReturnType<typeof createApp> }[] = [];
const origin = "http://127.0.0.1:4318";
async function fixture() {
  const root = await mkdtemp(join(tmpdir(), "gittorrent-web-test-"));
  const home = join(root, "private-home");
  await mkdir(home);
  // Match the Rust integration suite: isolate every profile from the user's key.
  const backend = new Backend(await resolveBackend(process.env.GUI_WEB_TEST_BACKEND), root, join(root, "state/repos.json"), {
    ...process.env, HOME: home, USERPROFILE: home,
  });
  await backend.init();
  const app = createApp(backend, 4318, "console.log('test');");
  fixtures.push({ root, app });
  let cookie = "", csrf = "";
  const request = async (path: string, body?: object, headers: Record<string, string> = {}) => {
    const response = await app.fetch(new Request(origin + path, {
      method: body === undefined ? "GET" : "POST",
      headers: { cookie, ...(body === undefined ? {} : { "Content-Type": "application/json", "X-CSRF-Token": csrf, origin }), ...headers },
      body: body === undefined ? undefined : JSON.stringify(body),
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

  test("rejects invalid repository names, unsafe backups and escaping commit symlinks", async () => {
    const f = await fixture();
    const generated = await f.post<{ mnemonic: string }>("/api/profile/generate", {});
    await f.post("/api/profile/restore", { mnemonic: generated.mnemonic });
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
  }, 10000);
});
