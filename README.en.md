# p2pgit — decentralized Git over Torrent/DHT in Rust

[Português (Brasil)](README.md) | **English**

p2pgit is a peer-to-peer version control MVP combining:

- **Git:** a commit DAG with `parent_hash` and a second parent for merges.
- **BitTorrent/DHT:** distribution without a central server (Kademlia through libp2p).
- **p2pgit identity:** an address derived from a public key, inspired by the Tor address format (Base32 + checksum + version, with a `.p2pgit` suffix). It does not use the Tor network.
- **Signatures:** each commit is signed with Ed25519 by the repository identity. Repositories and forks have signed creation statements, and pull requests include a verifiable origin chain.

See [Signatures, authorship, and origin](#signatures-authorship-and-origin) and the [core audit](docs/AUDITORIA-PROVENIENCIA.md) for current guarantees, fixes, and trust boundaries. The linked project documents are in Portuguese.

## Requirements

- Rust 1.89 or later (`rust-version` declares the MSRV).
- The real DHT transport is optional and requires the `network` feature.

## Build

```bash
cargo build                     # local MVP
cargo build --features network  # real Kademlia/Gossipsub/Identify node
cargo test --all-targets        # unit and integration tests
cargo test --features network   # includes loopback network tests
cargo test --all-features       # enables all features
cargo clippy --all-targets --all-features
```

The canonical executable is `target/debug/git_torrent`; `p2pgit` is an alias with the same CLI.

## Bun web interface

The web interface in [`gui-web`](gui-web/README.md) uses **Bun, TypeScript, HTML, and CSS**, with a Git hosting-inspired design. It reuses the Rust CLI for identities, repositories, signed commits, forks, pull requests, and the DHT node. It includes file browsing, README previews, history, and activity.

```bash
cargo build --features network
cd gui-web
bun install
bun run dev
```

Open **http://127.0.0.1:4318**. The server runs locally and uses the same profile as the Go GUI. See the [web interface guide](gui-web/README.md) for options, tests, and storage details.

## Go graphical interface

The native Go/Fyne window includes a dark theme, sidebar, repository table, commit history, and file and activity tabs. The Rust backend signs commits, creation statements, and pull requests, and protects the local master key.

Building the GUI requires Go 1.22+, a C compiler, and OpenGL/X11 development libraries. On Ubuntu/Mint, install `build-essential libgl1-mesa-dev xorg-dev`.

From the project root:

```bash
cargo build --features network
go -C gui-go build -o ../target/debug/gittorrent-gui .
./target/debug/git_torrent gui
```

You can also open `./target/debug/gittorrent-gui` directly. Use `--backend /path/to/git_torrent` to select a backend. For distribution, put both executables in the same directory.

The table shows local repositories, their HEADs, files, and latest commits. **Semear** starts the daemon for the selected repository; **Parar nó** stops it. The **Atividade** tab shows backend results, including publication failures. Peer, speed, and geolocation metrics require additional backend telemetry. The window shows the DHT node process state.

On first run, the wizard explains the local identity before creating any key files:

1. **Introduction** explains how the key signs projects and lets you generate an identity or restore existing words.
2. **Recovery words** shows 24 numbered English words that can be written down or saved to a private text file.
3. **Local protection** requires a password. The encrypted key is persisted only at this stage, in `~/.p2pgit/desktop/profile.json`.
4. **Backup** saves an encrypted copy of the key file to another directory.

The words use the [BIP-39](https://github.com/bitcoin/bips/blob/master/bip-0039.mediawiki) word list and checksum to encode the 256-bit GitTorrent master key directly. The local password encrypts the file using PBKDF2-HMAC-SHA-256 (600,000 iterations and a random salt) and AES-256-GCM, independently of the words. The same key can be restored into an installation without a profile using the words and a new password.

A words file contains the unencrypted key. Keep it private and offline. Export refuses to replace existing files and requires a destination outside repository directories to prevent secrets from entering commits. Also back up each project's `.p2pgit` directory, which contains identifiers needed to restore addresses and signatures. Existing profiles can display words and export backups under **Identidade e chave**. Individual keys for repositories created with `init` remain in those repositories and need separate backups.

`init` encrypts the signing key with a repository password. Signing commands prompt without echo on a terminal or accept the password through standard input. `status` uses public metadata. To encrypt an existing plaintext key, use `p2pgit profile protect` for the local profile or `p2pgit profile protect-repository` in the repository. The migration preserves the key, address, and history.

1. Under **Novo repositório**, choose a parent directory and a project name. Each repository gets its own address.
2. Edit files, enter a message, and click **Fazer commit** to sign the current state.
3. Under **Fazer fork**, select a local repository with a commit, a signed commit file, or, with networking enabled, a P2P address. The fork retains the original signature, creates its own signed origin statement, and creates an initial commit linked to the base. The source directory must have complete history and an identity compatible with its HEAD; portable files must include the chain using `export`.
4. Commit in the fork. **Criar pull request** preselects the origin address and lets you choose where to save the signed PR. In local mode, send that JSON to the maintainer for `approve-pr`. With networking enabled, the window also displays the publication result.

## Commands

| Command | Description |
|---|---|
| `p2pgit registry serve [--listen 127.0.0.1:7788] [--data-dir <dir>] [--tls-cert <cert.pem> --tls-key <key.pem>]` | Start the central naming service. TLS is required for non-loopback listeners. |
| `p2pgit server recovery-key generate --out <offline-file>` | Generate a separate Ed25519 recovery key in a restricted-permission file. |
| `p2pgit server setup --registry <host:port> --registry-key <hex> --recovery-key <offline-file> [--registry-ca <ca.pem>] [--registry-tls] [--name <name>]` | Generate or reuse a repository identity and reserve a name with an authorized recovery key. |
| `p2pgit server set-recovery-key --registry <host:port> --registry-key <hex> --recovery-key <offline-file> --name <name>` | Associate or rotate a recovery key, signed by the current owner; also updates legacy records. |
| `p2pgit server recover --registry <host:port> --registry-key <hex> --recovery-key <offline-file> --name <name> [--yes]` | With explicit confirmation, prove possession of the offline key and transfer the name to a new `.p2pgit` identity. |
| `p2pgit server transfer --registry <host:port> --registry-key <hex> --new-identity <identity.json> --recovery-key <offline-file> --name <name>` | Transfer a name with signatures from the current owner and the new identity. |
| `p2pgit server status` | Display the central name and `.p2pgit` address configured in the current directory. |
| `p2pgit registry resolve <name> --registry <host:port> --registry-key <hex> [--registry-ca <ca.pem>] [--registry-tls]` | Resolve a name using remote TLS and validate the certificate, hostname, and signature. |
| `p2pgit init --alias <name>` | Create a repository, key pair, `.p2pgit` address, `.binary` and `.p2pdeps` manifests, and alias. |
| `p2pgit new <new-directory>` | Create a repository with a profile-derived identity and signed creation statement. |
| `p2pgit fork <directory\|commit.json\|address> --out <new-directory>` | Validate the origin chain and create a signed identity, statement, and initial commit linked to the base. Accepts a directory, exported bundle, or P2P address. |
| `p2pgit register-alias <alias> [--namespace open.p2pgit] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Create and sign a BEP-44-style alias record; publish it to the DHT with `network`. |
| `p2pgit commit -m "message" [--force-text]` | Recursively package text files (respecting `.p2pgitignore`) into a signed commit with `parent_hash` = HEAD. The hard commit limit is 512 KB. |
| `p2pgit log` | Validate and list the complete graph using `parent_hash` and `merge_parents`. |
| `p2pgit show [hash]` | Show a commit's details and files (default: HEAD). |
| `p2pgit checkout <hash>` | Require complete valid history, verify the snapshot, and restore the working directory with a detached HEAD. |
| `p2pgit clone <target> [--registry <host:port> --registry-key <hex> --registry-ca <ca.pem>] [--registry-tls] [--out clone] [--bootstrap <addr>...] [--relay <multiaddr>...] [--depth N]` | Validate and clone a JSON commit, `.p2pgit` address, or alias. Remote registry resolution uses TLS. |
| `p2pgit create-pr <address> [--out pr.json] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Create a v2 PR signed by the fork's key with an ancestry proof. The default file is under `.p2pgit/outbox/`. With `network`, publish its DHT record and index entry and announce it via gossipsub. A rejected PR does not invalidate the fork. |
| `p2pgit approve-pr <pr.json>` | Require valid signatures, ancestry, a base in the target history, and no conflicting local changes. Preserve received objects and sign a two-parent merge; reject missing data and conflicts. |
| `p2pgit list-prs [--bootstrap <addr>...] [--relay <multiaddr>...]` | List the target's v2 PRs from the DHT index and inbox, revalidating signatures and ancestry. |
| `p2pgit status` | Show the address, public key, HEAD, and aliases. |
| `p2pgit verify <address\|commit.json\|bundle.json\|directory> [--owner <address>] [--chain]` | Verify the expected signer and, with `--chain` or a directory, the complete origin graph. A standalone commit JSON can still be checked as a snapshot. |
| `p2pgit export --out <bundle.json>` | Export HEAD and signed ancestors without private keys for verification, cloning, or forking on another machine. Does not overwrite an existing destination. |
| `p2pgit check-binary <file> [md5] [--expected-sha256 <64hex>]` | Verify MD5/SHA-256. Without explicit MD5, associate the file with `.binary` using the fetch lock, `binaries/<file_path>`, or the repository root. With explicit MD5, verification is independent: neither `.binary` nor `binaries.lock` is read, and only supplied checksums are verified. Without explicit MD5, a fetch lock is authoritative only while its hashes describe the file; stale records are ignored and file MD5 disambiguates overlapping entries. Ambiguity without a lock is an error. SHA-256 is calculated only when expected. |
| `p2pgit add-binary <file> [--description ...] [--torrent-infohash <40hex>]` | Register a binary in `.binary` with computed MD5 and SHA-256; the binary is excluded from the text commit. |
| `p2pgit fetch-binaries [--out-dir binaries]` | Download entries with `torrent_infohash` via magnet and `aria2c`, verify MD5/SHA-256, and write `.p2pgit/binaries.lock`. Return an error on `failed`; with `--strict`, also on `skipped`. |
| `p2pgit add-dep <address-or-alias> --mount deps/crypto [--pin <hash>] [--name <name>] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Register a hash-pinned dependency in `.p2pdeps`. Without `--pin`, resolve the target HEAD in the DHT. |
| `p2pgit daemon [--bootstrap <peer/multiaddr>...] [--relay <relay/multiaddr>...]` | **`network` feature:** start a DHT node, seed the local HEAD, history, and aliases, and announce new HEADs over gossipsub. Default bootstrap file: `~/.p2pgit/bootstrap.txt`. Relays must be configured explicitly. |

Global security flags apply to `clone`, `checkout`, `approve-pr`, and `verify`:

| Flag | Behavior |
|---|---|
| Default in a TTY | Warn and ask `[s/N]` when suspicious content is detected. |
| `--strict` | Reject suspicious content without prompting. |
| `--yes` | Warn and continue non-interactively. |

Without an interactive TTY, the default is to deny suspicious content automatically.

## Signatures, authorship, and origin

Protocol v2 signs the creation of every repository and fork in `.p2pgit/origin.json`. In forks, the statement binds the new identity to the origin address and base hash. A fork keeps inherited commits and creates its own initial commit; subsequent commits carry the same signed origin. `status` and the GUI obtain upstream from this statement rather than trusting the legacy `.p2pgit/upstream` text file.

Each commit signs content, metadata, origin, and parents. A v2 PR also signs the commit graph proving its base. Approval requires the base in the target history, preserves all objects, and creates a signed merge with the previous HEAD as first parent and the contribution as second parent. Missing or tampered history, conflicts, and local changes that would be discarded block approval before files are replaced.

In the DHT, HEAD remains bound to the requested address's key. Ancestors are immutable `object:<hash>` records fetched by hashes authenticated by their parents. New HEADs have signed sequence numbers, and the local cache rejects rollback after observing them. Open aliases validate the queried name and target key and pin the first owner observed; they do not provide global exclusivity.

Verify a received project against an address learned through a trusted channel:

```bash
git_torrent verify /path/to/project --chain --owner <expected-address>
git_torrent export --out /path/outside/project/project.json
git_torrent verify /path/outside/project/project.json --chain --owner <expected-address>
```

Signatures prove key control and chain integrity relative to an expected identity. They do not certify a person's identity, copyright, first publication, or that the first HEAD observed is the latest. Profile-derived identities remain distinct per project; there is no shared public personal identity certificate.

**Migration:** legacy commit hashes and signatures remain valid. A new commit can add the signed origin without rewriting old commits if all ancestors are available. Old PRs without origin proofs are rejected and must be recreated. An old merge with missing objects requires restoring them from backup. Older clients do not validate the new formats; update peers collaborating over v2. See the [protocol specification](docs/PROTOCOLO.md) and [audit and fixes](docs/AUDITORIA-PROVENIENCIA.md).

## Central name registry

A `.p2pgit` address is a public-key-derived identifier inspired by Tor's format; it is **not** an `.onion` address, and the project does not use the Tor network. The name service is centralized and uses ordinary TCP.

On the registry host:

```bash
p2pgit registry serve --listen 0.0.0.0:7788 \
  --tls-cert registry-fullchain.pem --tls-key registry-key.pem
```

The service stores its identity and names under `~/.p2pgit/registry` (the corresponding user directory on Windows) and prints its public key. Distribute that key through a trusted channel. TLS uses the Mozilla public roots bundled with the binary; supply a trusted private CA or certificate PEM with `--registry-ca` when needed. The certificate SAN must include the hostname or IP used in `--registry`. Remote clients validate the chain and hostname with no plaintext fallback. Certificates and keys use PEM; ACME issuance is not automatic, and the private key is not logged.

In addition to TLS, clients pin the registry's Ed25519 key and validate every response signature and nonce. The v2 mutation protocol signs the nonce, name, identities, recovery key, and expected version; signed responses and TLS remain required.

In the repository to announce:

```bash
p2pgit server setup --registry registry.example:7788 \
  --registry-key <registry-public-key> \
  --recovery-key <offline-file> \
  --registry-ca registry-ca.pem
p2pgit server status
p2pgit commit -m "initial commit"
p2pgit daemon
```

`server setup` asks for a name interactively (or accepts `--name`), creates an identity if necessary, and confirms the name only after an authenticated registry response. Duplicate names are rejected. Local state is stored in `.p2pgit/server.json` and the private key in `.p2pgit/identity.json`. Unix keys receive mode `0600`; Windows uses a protected DACL for the owner, SYSTEM, and administrators. Under Windows Service, hardening also preserves a limited ACE for the service's virtual account.

First generate the recovery key with `p2pgit server recovery-key generate --out <offline-path>`. It is a separate private key file with restricted permissions and is not saved beside the online identity. Keep encrypted offline backups: losing the key prevents recovery, and anyone obtaining it can recover the name. The recovery key does not restore commits or the previous online private key. `server recover` generates a new identity, updates the registered address, and replaces `.p2pgit/identity.json`; restore repository data from backup. In a TTY, type `RECOVER <qualified-name>`; non-interactive use requires `--yes`. If interrupted, repeat the same command to resume with the identity stored in the restricted `.p2pgit/recovery.pending.json` until completion.

For existing installations, `server set-recovery-key` associates a key with a valid signature from the current identity. `server transfer` requires authorization from both the current owner and the new identity (`--new-identity`) and accepts a new recovery key. The registry administrator has no unilateral override. Each update uses a signed nonce and monotonically increasing expected version; a replay or concurrent stale update is rejected and requires resolving the record again.

Legacy persisted records remain resolvable but have no recovery authority until the current owner associates a key by signature. The network mutation protocol is v2; old clients and servers are not interoperable with it. The new registry reads legacy storage and updates it only following an authorized operation.

To clone by name, supply `--registry` and `--registry-key`, and use `--registry-ca <ca.pem>` for private trust. Repository content must still be available in the DHT. Loopback registry clients use plaintext TCP for local development unless `--registry-tls` is set. The server permits plaintext only on loopback and refuses a non-loopback listener without `--tls-cert` and `--tls-key`.

Remote transport uses Rustls, bounded JSON messages, timeouts, and signatures; TLS does not replace the pinned Ed25519 key. Cooperating instances sharing a local filesystem directory use a stable lock and reload data before reserving or resolving names. There is no guarantee for network filesystems, distributed coordination across hosts, or replication.

## Native services (systemd, launchd, and Windows Service)

`registry serve` and `daemon` can still run in the foreground. For persistent installation, create a protected configuration JSON containing paths, never TLS key contents, and use the lifecycle scripts. Enable TLS for a registry exposed beyond loopback. The PEM key receives Unix `0600` or a protected Windows ACL; configuration and data directories receive private permissions. Configure absolute paths and repeat `--relay` as needed:

```bash
cargo build --release --features network
BIN="$PWD/target/release/git_torrent"
mkdir -p "$HOME/.p2pgit/services"
"$BIN" service configure registry \
  --config "$HOME/.p2pgit/services/registry.json" \
  --working-dir "$HOME" --data-dir "$HOME/.local/share/p2pgit/registry" \
  --listen 0.0.0.0:7788 --tls-cert /etc/p2pgit/fullchain.pem \
  --tls-key /etc/p2pgit/private-key.pem
"$BIN" service configure daemon \
  --config "$HOME/.p2pgit/services/daemon.json" \
  --working-dir "$HOME/src/my-repository" \
  --data-dir "$HOME/.local/share/p2pgit/daemon" \
  --bootstrap "/ip4/192.0.2.10/tcp/4001/p2p/<peer-id>" \
  --relay "/ip4/203.0.113.20/tcp/4001/p2p/<relay-peer-id>"
```

On Linux the script installs user `systemd` units (`systemctl --user`); on macOS it installs a per-user `launchd` LaunchAgent active while the user is logged in:

```bash
sh scripts/p2pgit-service.sh install registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh install daemon "$HOME/.p2pgit/services/daemon.json" "$BIN"
sh scripts/p2pgit-service.sh status registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh stop registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh start registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh remove registry "$HOME/.p2pgit/services/registry.json" "$BIN"
```

On Windows, build with `cargo build --release --features network` and run PowerShell **as Administrator**. Each SCM service runs as its own virtual account (`NT SERVICE\p2pgit-registry` or `NT SERVICE\p2pgit-daemon`) without a stored password. The installer grants only the config, dedicated data directory, executable, working directory, and TLS access the account needs. Runtime ACL hardening retains the service's specific access while keeping configuration and keys private:

```powershell
$bin = (Resolve-Path .\target\release\git_torrent.exe).Path
$configDir = Join-Path $env:ProgramData 'p2pgit\services\registry'
New-Item -ItemType Directory -Force $configDir | Out-Null
& $bin service configure registry --config "$configDir\registry.json" `
  --working-dir (Join-Path $env:ProgramData 'p2pgit') `
  --data-dir (Join-Path $env:ProgramData 'p2pgit\registry') `
  --listen 0.0.0.0:7788 --tls-cert C:\p2pgit\fullchain.pem `
  --tls-key C:\p2pgit\private-key.pem
.\scripts\p2pgit-service.ps1 install registry "$configDir\registry.json" $bin
.\scripts\p2pgit-service.ps1 status registry "$configDir\registry.json" $bin
.\scripts\p2pgit-service.ps1 stop registry "$configDir\registry.json" $bin
.\scripts\p2pgit-service.ps1 start registry "$configDir\registry.json" $bin
.\scripts\p2pgit-service.ps1 remove registry "$configDir\registry.json" $bin
```

For a P2P service, use `daemon` with `--bootstrap` and one or more `--relay <multiaddr>` options; `--working-dir` must be the repository to seed. The daemon binary requires `--features network`. systemd and launchd restart on failure and handle SIGTERM; Windows SCM stops the Tokio task gracefully on Stop or Shutdown, and the installer configures restart actions. These scripts install service definitions, not MSI/DEB/RPM/PKG packages. Validate systemd, launchd, and SCM installation on their target platforms. Windows virtual accounts require a supported SCM and elevated administrator for installation. SCM manages the account and service logon; the script never accepts or stores a password. If an existing installation used LocalSystem, remove and reinstall the service to apply the new identity and ACL grants.

## Basic workflow

```bash
git_torrent init --alias my-project
echo 'fn main() { println!("hello"); }' > main.rs
git_torrent commit -m "initial commit"
git_torrent status
git_torrent verify .p2pgit/commit_<hash>.json
git_torrent clone .p2pgit/commit_<hash>.json --out my-clone
```

## `.p2pgitignore` — excluding files from scans

`commit` scans recursively. By default it ignores `.p2pgit/`, `.git/`, `target/`, `node_modules/`, and hidden files and directories except `.p2pgitignore` itself. Additional patterns may be declared:

```text
# comment
draft.txt        # filename at any depth
build/           # entire directory
docs/*.md        # relative path glob
```

## Security (client checks)

For `clone`, `checkout`, and `approve-pr`, `client_download_guard` applies:

1. **Ed25519 signature:** reject tampered commits.
2. **512 KB limit:** reject commits over the limit.
3. **Binary detection:** detect null bytes, invalid UTF-8, and a high density of control characters.
4. **Base64 detection:** detect long continuous payloads (at least 120 characters) obfuscated in code and request explicit confirmation with a risk warning.
5. **Warnings:** list external `.binary` entries and linked `.p2pdeps` repositories.

## `.binary` — binaries outside commits

Text commits do not contain binaries. Binaries are referenced by **MD5** (legacy) and **SHA-256** (preferred), and optionally by torrent `infohash`:

```json
[
  {
    "file_path": "assets/textura.png",
    "md5_hash": "d41d8cd98f00b204e9800998ecf8427e",
    "sha256_hash": "d32b202dbebe7daadc26783c1e279fc535b2e83beceb22993703f9a67012b7d4",
    "torrent_infohash": "8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
    "description": "Main game texture"
  }
]
```

Register and download:

```bash
git_torrent add-binary assets/textura.png --description "Main texture" \
  --torrent-infohash 8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b
git_torrent fetch-binaries          # magnet + aria2c; verifies MD5/SHA-256
git_torrent check-binary assets/textura.png d41d8cd98f00b204e9800998ecf8427e
# Without explicit MD5, use the hashes from the matching .binary entry:
git_torrent check-binary binaries/assets/textura.png
```

During cloning, missing binaries produce a warning suggesting `fetch-binaries`; present binaries are verified immediately, and mismatched hashes block cloning. Download results are stored in `.p2pgit/binaries.lock`.

## Collaboration: forks and network pull requests

```bash
# 1. Clone a fork and generate its own identity
git_torrent clone <address> --out my-fork --bootstrap <node>
cd my-fork && git_torrent init --alias my-fork

# 2. Edit files, commit, and publish the PR (DHT record + gossip)
git_torrent commit -m "my contribution"
git_torrent create-pr <original-address> --out /path/pr.json --bootstrap <node>

# 3. In the original repository, with its daemon running:
git_torrent list-prs --bootstrap <node>    # validate received PRs
git_torrent approve-pr /path/pr.json      # verify proof and perform a three-way merge
```

The PR contains the proven divergence point (`base_commit_hash`) and signed commits in the chain. Approval rejects unreachable bases and incomplete target history. Independent changes are preserved; conflicts in files or manifests require manual resolution. Uncommitted local changes and untracked files that would be overwritten also block the operation. The merge retains both parents and the fork's objects.

The expanded index uses `<target>#prs/v2`; current clients merge its IDs with the legacy `<target>#prs` index. While there is room and the update is safe, new PRs are also added to the legacy array, which is limited to 256 IDs. Once it is full, new PRs are indexed only in v2 and older clients must be updated to discover them and to publish when the legacy index is full. Listings may remain partial until temporarily unavailable shards return. To avoid overwriting entries that were not observed, an index lookup with failed or pending peers prevents that root from being replaced; retry when a complete lookup is possible. If valid replicas contain more than 4,096 distinct roots in aggregate, listings are partial and the update is rejected to preserve their references.

## `.p2pdeps` — linked essential repositories

Each entry identifies another `.p2pgit` address or alias at a **pinned** commit, avoiding bundling dependencies into the repository:

```json
[
  {
    "name": "crypto-utils",
    "target_address_or_alias": "crypto-lib.open.p2pgit",
    "pinned_commit_hash": "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855",
    "mount_path": "deps/crypto"
  }
]
```

Register and use a dependency:

```bash
# Pin the target's DHT HEAD, or pass --pin <full-hash>
git_torrent add-dep crypto-lib.open.p2pgit --mount deps/crypto
git_torrent commit -m "add dependency"

# Clone mounts dependencies under <mount_path> (one level by default)
git_torrent clone <address> --out repo --bootstrap <node>
# -> repo/deps/crypto/<files from the pinned commit>
```

Clone fetches each dependency using `<address>#<pinned_hash>`, verifies its signature **and** pinned hash, and records the result in `.p2pgit/deps.lock`. Cycles such as A→B→A are detected and ignored. `--depth 2` also mounts dependencies of dependencies.

## Code structure

```text
src/
├── identity.rs   # Ed25519, Tor-inspired address, signing and verification
├── sanitizer.rs  # binary and Base64 checks
├── repo.rs       # Commit (512 KB), .binary, .p2pdeps, PullRequest, MD5
├── provenance.rs # origin statements and signed-graph validation
├── trust.rs      # sequenced HEADs and trust cache
├── network.rs    # object, HEAD, alias, and snapshot validation
├── p2p.rs        # libp2p transport (Kademlia + Gossipsub), network feature
├── transaction.rs # transaction journal and recovery
└── main.rs       # clap CLI and application workflows
```

## MVP status and next steps

- Local MVP alias resolution and commits use `.p2pgit/aliases.json` and local commit files indexed by full SHA-256 hashes.
- With `network`, the daemon publishes immutable objects and signed, sequenced HEADs. Clone validates the available graph across identities and rejects incomplete history; dependencies remain pinned to a hash and owner. Open aliases validate lookups and cache owner/sequence information.
- libp2p `identify` lets peers confirm addresses; without it Kademlia may remain in client mode and ignore inbound requests. Bootstrap addresses come from `~/.p2pgit/bootstrap.txt` or `--bootstrap`.
- PRs are signed by the fork's key. `approve-pr` validates the signature, target, and PR-author-to-commit-author correspondence. The merge signs a snapshot with the previous HEAD and proposed commit as parents, preserving the received chain before publishing the new HEAD.
- Commit hashes use canonical JSON with sorted vectors and no signature, and cover every field, including `mount_path` and `torrent_infohash`.
- `fetch-binaries` uses magnet links and `aria2c`, verifies MD5/SHA-256, records output paths in `.p2pgit/binaries.lock`, and reports failures. `check-binary` can recheck downloads, including custom `--out-dir` locations. Torrent availability depends on the network.
- Clone mounts hash-pinned `.p2pdeps` recursively up to `--depth`, detects cycles, and writes `.p2pgit/deps.lock`.
- Network PRs are published as DHT records and to the `p2pgit/pr/<target>/v2` topic. Inbox and listing validate their proofs. The shared index uses union with retries, but does not guarantee transactional discovery under concurrency; signatures do not guarantee availability.
- Optional `network` traversal includes AutoNAT, Circuit Relay v2 client, and DCUtR. Relays are explicitly configured, no public relay is bundled, and real NAT traversal has not been validated across networks.
- See the [implementation guide](docs/GUIA-IMPLEMENTACAO.md) and [backlog](docs/MELHORIAS-PENDENTES.md) for operational details and remaining work.

### Testing the network locally (two daemons)

```bash
cargo build --features network

# Machine or terminal A: publish the current repository
cd /path/to/repo-a && git_torrent daemon

# Terminal B: fetch it while A's daemon is running
git_torrent clone <address>.p2pgit --out repo-b \
  --bootstrap /ip4/127.0.0.1/tcp/<port>/p2p/<peer-id-of-A>
```

`clone` and `register-alias` create an ephemeral node for the operation; they do not require a daemon on the client.

### NAT traversal with operator-configured relays

The optional `network` feature includes AutoNAT, a Circuit Relay v2 client, and DCUtR. Use only relays you operate or trust. This project does not provide, host, or promise public relay infrastructure. Configure each relay directly:

```bash
p2pgit daemon \
  --relay /ip4/203.0.113.20/tcp/4001/p2p/<relay-peer-id>

# Also supported by ephemeral P2P operations:
p2pgit clone <address> --relay /ip4/203.0.113.20/tcp/4001/p2p/<relay-peer-id>
p2pgit register-alias project --relay /ip4/203.0.113.20/tcp/4001/p2p/<relay-peer-id>
```

Repeat `--relay` for multiple relays. Each value must be a direct IPv4/IPv6 TCP endpoint ending in `/p2p/<peer-id>`; circuits, missing or invalid peer IDs, other structures, and port zero are rejected. Relays are separate from `--bootstrap`; existing bootstrap and DHT behavior are unchanged. The node keeps its direct TCP listener and requests a reservation; circuit addresses are announced only after libp2p confirms it. DCUtR attempts to replace a relayed connection with a direct connection when possible.

AutoNAT is an indication, not a reachability guarantee. DCUtR and relay reservations depend on relay support and policy, firewalls, NAT/CGNAT, and timeouts. Operators must provide a stable public TCP endpoint, capacity and resource limits, updates, and abuse handling. Relays observe connection metadata; Noise protects session content but does not hide peers, traffic volume, or timing from the operator. Local tests validate configuration and behavior initialization, not real NAT traversal between networks.
