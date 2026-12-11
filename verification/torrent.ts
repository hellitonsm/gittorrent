import { strict as assert } from "node:assert";
import { mkdir, mkdtemp, readFile, rm, writeFile } from "node:fs/promises";
import { tmpdir } from "node:os";
import { delimiter, dirname, join, resolve } from "node:path";

const aria2 = process.env.GITTORRENT_ARIA2 ?? Bun.which("aria2c");
if (!aria2) {
  console.error("aria2c indisponível.");
  process.exit(77);
}
const cli = resolve(process.argv[2] ?? "");
const root = await mkdtemp(join(tmpdir(), "p2pgit-torrent-"));
const source = join(root, "seed");
const destination = join(root, "repo");
const configDir = join(root, ".aria2");
const config = join(configDir, "aria2.conf");
const payload = Buffer.from("GitTorrent integration fixture\n".repeat(1000));
const digest = (algorithm: string, bytes: Uint8Array) => new Bun.CryptoHasher(algorithm).update(bytes).digest();
const bstr = (text: string) => `${Buffer.byteLength(text)}:${text}`;
const pieceLength = 16384;
const pieces: Buffer[] = [];
for (let start = 0; start < payload.length; start += pieceLength) {
  pieces.push(digest("sha1", payload.subarray(start, start + pieceLength)));
}
const info = Buffer.concat([
  Buffer.from(`d6:lengthi${payload.length}e4:name${bstr("source.bin")}12:piece lengthi${pieceLength}e6:pieces${pieces.length * 20}:`),
  ...pieces,
  Buffer.from("e"),
]);
const hash = digest("sha1", info).toString("hex");
let seedReady = false;
let leecherAnnounced = false;
const reserved = Bun.listen({ hostname: "127.0.0.1", port: 0, socket: { data() {} } });
const seedPort = reserved.port;
reserved.stop(true);
const tracker = Bun.serve({
  hostname: "127.0.0.1",
  port: 0,
  fetch(request) {
    const query = new URL(request.url).searchParams;
    const peerPort = Number(query.get("port"));
    if (peerPort === seedPort && query.get("left") === "0") seedReady = true;
    if (peerPort !== seedPort) leecherAnnounced = true;
    const peers = Buffer.alloc(seedReady && peerPort !== seedPort ? 6 : 0);
    if (peers.length > 0) {
      peers.set([127, 0, 0, 1]);
      peers.writeUInt16BE(seedPort, 4);
    }
    return new Response(Buffer.concat([Buffer.from(`d8:intervali2e5:peers${peers.length}:`), peers, Buffer.from("e")]));
  },
});
const announce = `http://127.0.0.1:${tracker.port}/announce`;
const inherited = Object.fromEntries(Object.entries(process.env).filter(([key]) => key.toUpperCase() !== "PATH"));
const env = {
  ...inherited,
  HOME: root,
  USERPROFILE: root,
  XDG_CONFIG_HOME: root,
  PATH: dirname(aria2) + delimiter + process.env.PATH,
};
let seed: ReturnType<typeof Bun.spawn> | undefined;

async function fetchBinaries() {
  const child = Bun.spawn([cli, "fetch-binaries"], {
    cwd: destination, env, stdin: "ignore", stdout: "pipe", stderr: "pipe",
  });
  const timer = setTimeout(() => child.kill(), 45000);
  try {
    const [status, out, err] = await Promise.all([
      child.exited, new Response(child.stdout).text(), new Response(child.stderr).text(),
    ]);
    return { status, diagnostic: out + err };
  } finally {
    clearTimeout(timer);
  }
}

try {
  await Promise.all([source, destination, configDir].map(path => mkdir(path)));
  const settings = [
    "enable-dht=false", "enable-dht6=false", "bt-enable-lpd=false",
    "bt-enable-peer-exchange=false", "bt-stop-timeout=20", "timeout=10",
    "console-log-level=warn", "summary-interval=0", `bt-tracker=${announce}`,
  ].join("\n") + "\n";
  await writeFile(config, settings);
  await mkdir(join(root, "aria2"));
  await writeFile(join(root, "aria2", "aria2.conf"), settings);
  await writeFile(join(source, "source.bin"), payload);
  const torrent = join(source, "fixture.torrent");
  await writeFile(torrent, Buffer.concat([Buffer.from(`d8:announce${bstr(announce)}4:info`), info, Buffer.from("e")]));
  seed = Bun.spawn([aria2, `--conf-path=${config}`, `--dir=${source}`, `--listen-port=${seedPort}`,
    "--check-integrity=true", "--seed-ratio=0", "--seed-time=5", torrent],
  { cwd: source, env, stdin: "ignore", stdout: "ignore", stderr: "inherit" });
  for (let attempt = 0; attempt < 150 && !seedReady && seed.exitCode === null; attempt++) await Bun.sleep(100);
  assert.ok(seedReady, `aria2 não anunciou o seeder em loopback (exit=${seed.exitCode}).`);

  const manifest = {
    file_path: "media/fixture.bin",
    md5_hash: digest("md5", payload).toString("hex"),
    sha256_hash: digest("sha256", payload).toString("hex"),
    torrent_infohash: hash,
    description: "Fixture local do ensaio BitTorrent",
  };
  const manifestPath = join(destination, ".binary");
  const output = join(destination, "binaries", manifest.file_path);
  const lockPath = join(destination, ".p2pgit", "binaries.lock");
  await writeFile(manifestPath, JSON.stringify([manifest]));
  const success = await fetchBinaries();
  assert.equal(success.status, 0, success.diagnostic);
  assert.ok(leecherAnnounced, "O cliente não consultou o tracker local.");
  assert.deepEqual(await readFile(output), payload);
  assert.equal(JSON.parse(await readFile(lockPath, "utf8"))[0].status, "ok");

  await writeFile(manifestPath, JSON.stringify([{ ...manifest, sha256_hash: "0".repeat(64) }]));
  const mismatch = await fetchBinaries();
  assert.notEqual(mismatch.status, 0);
  const failed = JSON.parse(await readFile(lockPath, "utf8"))[0];
  assert.equal(failed.status, "failed");
  assert.match(failed.reason, /integridade.*SHA-256/s);
  assert.deepEqual(await readFile(output), payload);
  console.log("Transferência BitTorrent em loopback, hashes e preservação do destino verificados.");
} finally {
  if (seed) {
    seed.kill();
    await seed.exited;
  }
  tracker.stop(true);
  await rm(root, { recursive: true, force: true });
}
