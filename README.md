# p2pgit — Git descentralizado sobre Torrent/DHT em Rust

MVP de um sistema de controle de versão P2P que combina:

- **Git**: DAG de commits (cada commit aponta para o `parent_hash`).
- **BitTorrent/DHT**: distribuição sem servidor central (Kademlia via libp2p).
- **Identidade p2pgit**: endereço derivado da chave pública, inspirado no formato Tor (Base32 + checksum + versão, sufixo `.p2pgit`); não usa a rede Tor.
- **Bitcoin**: cada commit é assinado com Ed25519 pela chave privada do dono.

## Requisitos

- Rust 1.75+ (testado com 1.95)
- O transporte DHT real é opcional (feature `network`)

## Build

```bash
cargo build                     # MVP local (rápido)
cargo build --features network  # inclui nó Kademlia/Gossipsub/Identify real
cargo test                      # testes unitários
cargo test --features network   # inclui testes de rede em loopback
```

O binário fica em `target/debug/git_torrent`.

## Interface gráfica em Go

A janela nativa usa Go/Fyne, com tema escuro, barra lateral, tabela de repositórios,
histórico de commits e abas de arquivos e atividade. O backend Rust assina as
operações e protege a chave principal local.

Requisitos de compilação da GUI: Go 1.22+, compilador C e bibliotecas de desenvolvimento
OpenGL/X11. Em Ubuntu/Mint, instale `build-essential libgl1-mesa-dev xorg-dev`.

Na raiz do projeto:

```bash
cargo build --features network
go -C gui-go build -o ../target/debug/gittorrent-gui .
./target/debug/git_torrent gui
```

Também é possível abrir `./target/debug/gittorrent-gui` diretamente. A opção
`--backend /caminho/git_torrent` seleciona um backend específico. Para distribuir,
coloque os dois executáveis na mesma pasta.

A tabela mostra os repositórios locais, seus HEADs, arquivos e últimos commits.
**Semear** inicia o daemon no projeto selecionado e **Parar nó** encerra esse processo.
A aba **Atividade** registra os retornos do backend, incluindo falhas de publicação.
As métricas de peers, velocidade e geolocalização dependem de telemetria adicional
do backend. A janela mostra o estado do processo do nó DHT.

No primeiro acesso, **Criar chave e continuar** salva a chave principal em
`~/.p2pgit/desktop/profile.json`. A opção de senha vem marcada. Quando habilitada,
o perfil usa PBKDF2-HMAC-SHA-256 (600.000 iterações, salt aleatório) e AES-256-GCM.
A senha vale para a sessão até **Bloquear** ou fechar a janela. Sem senha, o perfil
fica protegido pelas permissões de arquivo do sistema. Guarde uma cópia do perfil,
da senha e da pasta `.p2pgit` de cada projeto para restaurar as chaves de assinatura.
Repositórios já criados pela CLI continuam usando suas chaves originais.

1. Em **Novo repositório**, escolha a pasta pai e dê um nome ao projeto. Cada repositório recebe seu próprio endereço.
2. Edite os arquivos na pasta criada, informe a mensagem e clique em **Fazer commit** para assinar o estado atual.
3. Em **Fazer fork**, escolha um repositório local com commit, um arquivo de commit assinado ou, na versão com rede, um endereço P2P. O fork parte do snapshot verificado e conserva esse commit como base.
4. Faça um commit no fork. **Criar pull request** já traz o endereço da origem e permite escolher onde salvar o PR assinado. Na versão local, entregue esse JSON ao mantenedor para uso com `approve-pr`. Na versão com rede, a janela também mostra o resultado da tentativa de publicação.

## Comandos

| Comando | Descrição |
|---|---|
| `p2pgit registry serve [--listen 127.0.0.1:7788] [--data-dir <dir>] [--tls-cert <cert.pem> --tls-key <key.pem>]` | Inicia o serviço central de nomes; TLS é obrigatório para escuta não-loopback. |
| `p2pgit server recovery-key generate --out <arquivo-offline>` | Gera uma chave Ed25519 de recuperação separada; o arquivo recebe permissões restritas. |
| `p2pgit server setup --registry <host:porta> --registry-key <hex> --recovery-key <arquivo-offline> [--registry-ca <ca.pem>] [--registry-tls] [--name <nome>]` | Gera/reutiliza identidade do repositório e reserva o nome, associando a chave de recuperação autorizada. |
| `p2pgit server set-recovery-key --registry <host:porta> --registry-key <hex> --recovery-key <arquivo-offline> --name <nome>` | Associa ou gira a chave, assinando com a identidade proprietária atual; também atualiza registros legados. |
| `p2pgit server recover --registry <host:porta> --registry-key <hex> --recovery-key <arquivo-offline> --name <nome> [--yes]` | Com confirmação explícita, comprova a chave offline e transfere o nome para uma identidade `.p2pgit` nova. |
| `p2pgit server transfer --registry <host:porta> --registry-key <hex> --new-identity <identity.json> --recovery-key <arquivo-offline> --name <nome>` | Transfere o nome com assinaturas do proprietário atual e da nova identidade. |
| `p2pgit server status` | Exibe o nome central e o endereço `.p2pgit` configurados no diretório atual. |
| `p2pgit registry resolve <nome> --registry <host:porta> --registry-key <hex> [--registry-ca <ca.pem>] [--registry-tls]` | Resolve um nome usando TLS remoto e valida certificado, hostname e assinatura. |
| `p2pgit init --alias <nome>` | Cria o repositório, gera chave pública/privada, endereço `.p2pgit`, os manifests `.binary` e `.p2pdeps`, e registra o alias. |
| `p2pgit register-alias <alias> [--namespace open.p2pgit] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Cria e assina um registro de alias (BEP-44 style); com a feature `network`, publica na DHT. |
| `p2pgit commit -m "msg" [--force-text]` | Empacota **recursivamente** os arquivos de texto do diretório atual (respeita `.p2pgitignore`) em um commit assinado (limite rígido de 512 KB), com `parent_hash` = HEAD. |
| `p2pgit log` | Lista o histórico seguindo a cadeia `parent_hash` (HEAD → raiz). |
| `p2pgit show [hash]` | Mostra detalhes e arquivos de um commit (padrão: HEAD). |
| `p2pgit checkout <hash>` | Restaura o diretório de trabalho em um commit antigo (HEAD detached), com todas as validações de segurança. |
| `p2pgit clone <alvo> [--registry <host:porta> --registry-key <hex> --registry-ca <ca.pem>] [--registry-tls] [--out clone] [--bootstrap <addr>...] [--relay <multiaddr>...] [--depth N]` | Valida e clona um commit (arquivo `.json`, endereço `.p2pgit` ou alias); resolução remota usa TLS. |
| `p2pgit create-pr <endereço> [--out pr.json] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Gera um Pull Request **assinado pela chave do fork** e, com a feature `network`, publica na DHT (`pr:<alvo>#<id>` + índice `<alvo>#prs`) e no gossipsub. Se recusado, o fork permanece válido. |
| `p2pgit approve-pr <pr.json>` | Verifica assinatura do PR, destinatário, autor do commit, **conflitos de arquivos** e se o fork está desatualizado; faz merge 3-way trivial e aplica no diretório de trabalho. |
| `p2pgit list-prs [--bootstrap <addr>...] [--relay <multiaddr>...]` | Lista os PRs válidos deste repositório (índice na DHT + inbox do daemon), revalidando cada assinatura. |
| `p2pgit status` | Mostra endereço, chave pública, HEAD e aliases. |
| `p2pgit verify <endereço\|commit.json>` | Valida a checksum do endereço ou a assinatura do commit. |
| `p2pgit check-binary <arquivo> <md5>` | Valida o MD5 de um binário baixado contra o manifesto `.binary`. |
| `p2pgit add-binary <arquivo> [--description ...] [--torrent-infohash <40hex>]` | Registra o binário no manifesto `.binary` com MD5 **e SHA-256** calculados (o binário sai do commit de código puro). |
| `p2pgit fetch-binaries [--out-dir binaries]` | Baixa via magnet (`aria2c`) os binários com `torrent_infohash` e valida MD5/SHA-256; grava o resultado em `.p2pgit/binaries.lock`. |
| `p2pgit add-dep <endereço-ou-alias> --mount deps/crypto [--pin <hash>] [--name <nome>] [--bootstrap <addr>...] [--relay <multiaddr>...]` | Registra uma dependência em `.p2pdeps` fixada por hash (sem `--pin`, resolve o HEAD atual do alvo na DHT). |
| `p2pgit daemon [--bootstrap <peer/multiaddr>...] [--relay <relay/multiaddr>...]` | **(feature `network`)** Inicia o nó DHT, semeia o repositório local (HEAD + histórico + aliases) e anuncia novos HEADs via gossipsub. Bootstrap padrão: `~/.p2pgit/bootstrap.txt`; relays são sempre configurados explicitamente. |

Flags globais de segurança (aplicam-se a `clone`, `checkout`, `approve-pr` e `verify`):

| Flag | Comportamento |
|---|---|
| *(padrão em TTY)* | Alerta e pergunta `[s/N]` ao detectar conteúdo suspeito. |
| `--strict` | Rejeita qualquer conteúdo suspeito, sem perguntar. |
| `--yes` | Alerta e prossegue (modo não-interativo). |

Em TTY não-interativo (scripts/daemon) o padrão é negar tudo automaticamente.

## Registry central de nomes

O endereço `.p2pgit` é um identificador inspirado no formato Tor, derivado da
chave pública; ele **não** é um endereço `.onion` e o projeto não usa a rede
Tor. O serviço de nomes é centralizado e usa a rede TCP normal.

No computador que hospedará o registry:

```bash
p2pgit registry serve --listen 0.0.0.0:7788 \
  --tls-cert registry-fullchain.pem --tls-key registry-key.pem
```

O serviço salva sua identidade e os nomes em `~/.p2pgit/registry` (no Windows,
no diretório de usuário correspondente) e imprime a chave pública do registry.
Distribua essa chave por um canal confiável. TLS usa as raízes públicas Mozilla
incluídas no binário; para uma CA/certificado privado, passe o PEM confiável
com `--registry-ca`. O certificado do serviço deve incluir em SAN o hostname ou
IP usado em `--registry`. O cliente valida cadeia e hostname, sem fallback para
TCP claro em conexões remotas. Certificados e chaves são PEM; não há emissão
ACME automática, e a chave privada não é impressa nos logs.

Além do TLS, o cliente fixa a chave Ed25519 do registry e valida a assinatura
e o nonce de cada resposta. O protocolo de mutação v2 assina nonce, nome,
identidades, chave de recuperação e versão esperada; respostas assinadas e TLS
continuam obrigatórios.

No diretório do repositório que será anunciado:

```bash
p2pgit server setup --registry registry.exemplo:7788 \
  --registry-key <chave-publica-do-registry> \
  --recovery-key <arquivo-offline> \
  --registry-ca registry-ca.pem
p2pgit server status
p2pgit commit -m "primeiro commit"
p2pgit daemon
```

`server setup` pergunta o nome em modo interativo (ou recebe `--name`), cria
uma identidade se ainda não existir e só confirma o nome após a resposta
autenticada do registry. Nomes repetidos são recusados; o estado local fica
em `.p2pgit/server.json` e a chave privada em `.p2pgit/identity.json`.
Em Unix a chave recebe permissões `0600`; no Windows a DACL é protegida para
permitir acesso ao proprietário, ao SYSTEM e aos administradores. Sob o
Windows Service, o hardening também mantém uma ACE limitada à conta virtual
daquele serviço para leitura e proteção dos arquivos que ele precisa carregar.
Gere primeiro a chave de recuperação com `p2pgit server recovery-key generate
--out <caminho-em-mídia-offline>`. Ela é um arquivo de chave privada distinto,
com permissões restritas; o programa não a salva ao lado da identidade online.
Mantenha cópias de backup criptografadas e offline, pois perder a chave elimina
a possibilidade de recuperação e qualquer pessoa que a obtenha pode recuperar
o nome. A chave de recuperação não restaura commits nem a chave privada online:
`server recover` gera uma identidade nova, atualiza o endereço registrado e
substitui `.p2pgit/identity.json`; restaure os dados do repositório por backup.
Em TTY, a operação exige digitar `RECOVER <nome-qualificado>`; em modo não
interativo passe `--yes` para confirmar explicitamente.
Se a operação for interrompida, repita o mesmo comando para retomá-la com a
identidade guardada em `.p2pgit/recovery.pending.json`. Esse arquivo guarda a
nova chave online com permissões restritas até a conclusão da recuperação.

Para instalações existentes, associe a chave com
`p2pgit server set-recovery-key ...`; esta operação exige uma assinatura válida
da identidade atualmente registrada. `server transfer` exige autorização
assinada tanto pelo proprietário atual como pela nova identidade (arquivo
`--new-identity`) e permite fornecer uma nova chave de recuperação. Não existe
override unilateral por administrador do registry. Cada atualização usa nonce
assinado e versão esperada monotônica: uma concorrência ou repetição antiga é
rejeitada e requer nova resolução do registro.

Os registros persistidos antigos continuam resolvíveis, mas são marcados como
legados sem autoridade de recuperação. Eles não ganham uma chave de recuperação
por inferência; o proprietário atual deve associar uma por assinatura. O
protocolo de rede de mutação agora é v2 e clientes/servidores antigos não são
interoperáveis com esta versão. O formato persistido legado é lido pelo registry
novo e atualizado somente após uma operação autorizada.
Para clonar por nome, informe `--registry` e `--registry-key` ao `clone`;
use também `--registry-ca <ca.pem>` para confiança privada. O conteúdo ainda
precisa estar publicado na DHT. Em registry de loopback, o cliente usa TCP
claro para desenvolvimento local; `--registry-tls` força TLS em loopback.
O servidor só permite TCP claro em endereço loopback. `registry serve` não
loopback sem `--tls-cert` e `--tls-key` falha no startup.

O transporte nativo usa TLS (Rustls) para conexões remotas, preservando
mensagens JSON limitadas, timeouts e assinaturas. TLS não substitui a chave
Ed25519 fixada. Instâncias cooperantes que compartilham um diretório
em sistema de arquivos local usam um lock estável e relêm os dados antes de
reservar ou resolver nomes. Não há garantia em sistemas de arquivos de rede
nem coordenação distribuída entre hosts; não há replicação.

## Serviços nativos (systemd, launchd e Windows Service)

`registry serve` e `daemon` continuam disponíveis em foreground. Para instalação
persistente, crie uma configuração protegida (JSON com caminhos, nunca contém o
conteúdo da chave TLS) e use os scripts nativos de ciclo de vida. Configure o
registry com TLS quando exposto fora de loopback; a chave PEM é restringida a
`0600` em Unix ou ACL protegida no Windows. As configurações e diretórios de
dados recebem permissões privadas. Configure caminhos absolutos e relays com
`--relay` repetido:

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

Linux installs user `systemd` units (`systemctl --user`); macOS installs a
per-user `launchd` LaunchAgent, active while that user is logged in:

```bash
sh scripts/p2pgit-service.sh install registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh install daemon "$HOME/.p2pgit/services/daemon.json" "$BIN"
sh scripts/p2pgit-service.sh status registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh stop registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh start registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh remove registry "$HOME/.p2pgit/services/registry.json" "$BIN"
```

On Windows, build the binary with `cargo build --release --features network`,
then run PowerShell **as Administrator**. Each SCM service runs under its own
virtual service account (`NT SERVICE\p2pgit-registry` or
`NT SERVICE\p2pgit-daemon`), without a stored password. The installer grants
that account access only to its config, dedicated data directory, executable,
and required working/TLS paths. Runtime ACL hardening retains the service's
specific rights while keeping config and key files private:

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

For a P2P service, use `daemon` and add `--bootstrap` and one or more
`--relay <multiaddr>` options; its `--working-dir` must be the repository to
seed. Daemon services require a binary built with `--features network`. The
systemd and launchd units restart on failure and handle SIGTERM; Windows uses
the Service Control Manager and gracefully stops its Tokio task on Stop or
Shutdown; the installer configures SCM restart actions after failures. These
scripts install service definitions, not MSI/DEB/RPM/PKG
packages. They were not exercised against systemd/launchd/SCM in this Windows
environment; those OS-level steps must be validated on their target platforms.
Windows virtual accounts require a supported Windows SCM and an elevated
administrator for installation. The SCM creates/manages the account and its
service logon; the script never accepts or stores a password. If an existing
installation used LocalSystem, remove/reinstall the service to apply the new
identity and ACL grants.

## Fluxo básico

```bash
git_torrent init --alias meu-projeto
echo 'fn main() { println!("olá"); }' > main.rs
git_torrent commit -m "commit inicial"
git_torrent status
git_torrent verify .p2pgit/commit_<hash>.json
git_torrent clone .p2pgit/commit_<hash>.json --out meu-clone
```

## `.p2pgitignore` — exclusão da varredura

O `commit` varre o diretório recursivamente. Por padrão ele ignora `.p2pgit/`,
`.git/`, `target/`, `node_modules/`, diretórios e arquivos ocultos (exceto o
próprio `.p2pgitignore`). Padrões adicionais podem ser declarados:

```text
# comentário
rascunho.txt     # nome de arquivo em qualquer profundidade
build/           # diretório inteiro
docs/*.md        # glob com caminho relativo
```

## Segurança (bloqueios do cliente)

Ao fazer `clone`, `checkout` ou `approve-pr`, o cliente executa `client_download_guard`:

1. **Assinatura Ed25519** — rejeita commits adulterados na rede.
2. **Limite de 512 KB** — rejeita commits maiores que o permitido.
3. **Anti-binário** — detecta bytes nulos, UTF-8 inválido e alta densidade de caracteres de controle.
4. **Anti-Base64** — detecta payloads longos contínuos (≥120 chars) ofuscados em código. Nesses casos, pede confirmação explícita ao usuário com alerta de risco.
5. **Avisos** — lista binários externos do `.binary` e repositórios linkados do `.p2pdeps`.

## `.binary` — binários fora do commit

O código puro nunca contém binários. Eles são referenciados por **MD5** (legado) e **SHA-256** (preferido), e opcionalmente por `infohash` de torrent:

```json
[
  {
    "file_path": "assets/textura.png",
    "md5_hash": "d41d8cd98f00b204e9800998ecf8427e",
    "sha256_hash": "d32b202dbebe7daadc26783c1e279fc535b2e83beceb22993703f9a67012b7d4",
    "torrent_infohash": "8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b",
    "description": "Textura principal do jogo"
  }
]
```

Registre e baixe com:

```bash
git_torrent add-binary assets/textura.png --description "Textura principal" \
  --torrent-infohash 8a9b3c4d5e6f7a8b9c0d1e2f3a4b5c6d7e8f9a0b
git_torrent fetch-binaries          # usa magnet + aria2c; valida MD5/SHA-256
git_torrent check-binary assets/textura.png d41d8cd98f00b204e9800998ecf8427e
```

No clone, binários ausentes viram aviso com a instrução `fetch-binaries`;
binários presentes são **validados na hora** (divergência de hash bloqueia o
clone). O resultado do download fica em `.p2pgit/binaries.lock`.

## Colaboração: fork + Pull Request pela rede

```bash
# 1. Fork: clonar e gerar identidade própria no clone
git_torrent clone <endereço> --out meu-fork --bootstrap <nó>
cd meu-fork && git_torrent init --alias meu-fork

# 2. Trabalhar e publicar o PR (registro na DHT + gossip)
editar arquivos...
git_torrent commit -m "minha contribuição"
git_torrent create-pr <endereço-do-original> --bootstrap <nó>

# 3. No repositório original (com o daemon rodando):
git_torrent list-prs --bootstrap <nó>     # valida cada PR recebido
git_torrent approve-pr pr_<id>.json      # merge 3-way + conflitos
```

O PR carrega o **ponto de divergência** (`base_commit_hash`), o que permite ao
original detectar forks desatualizados e conflitos sem ter a cadeia do fork.
Conflitos (mesmo arquivo alterado dos dois lados) são recusados para
resolução manual; o merge nunca sobrescreve arquivos que só o autor mudou.

## `.p2pdeps` — repositórios essenciais linkados

Evita inflar o repositório com dependências. Cada entrada aponta para outro endereço `.p2pgit`/alias em um commit **fixado**:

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

Registre e use:

```bash
# fixa o HEAD atual do alvo (resolvido na DHT) ou informe --pin <hash completo>
git_torrent add-dep crypto-lib.open.p2pgit --mount deps/crypto
git_torrent commit -m "adiciona dependência"

# no clone, as dependências são montadas em <mount_path> (padrão: 1 nível)
git_torrent clone <endereço> --out repo --bootstrap <nó>
# → repo/deps/crypto/<arquivos do commit fixado>
```

O clone busca cada dependência pela chave `<endereço>#<pinned_hash>`, valida
assinatura **e** o hash fixado, e grava o resultado em
`.p2pgit/deps.lock`. Ciclos (A→B→A) são detectados e ignorados; `--depth 2`
monta também as dependências das dependências.

## Estrutura do código

```
src/
├── identity.rs   # Ed25519, endereço inspirado no Tor, assinatura/verificação
├── sanitizer.rs  # filtro anti-binário e anti-Base64
├── repo.rs       # Commit (512 KB), .binary, .p2pdeps, PullRequest, MD5
├── network.rs    # AliasRecord, AliasRegistry local, client_download_guard
├── p2p.rs        # transporte libp2p (Kademlia + Gossipsub) — feature "network"
└── main.rs       # CLI (clap) e fluxo completo
```

## Estado do MVP / próximos passos

- A resolução de aliases e commits no MVP local usa um registro em `.p2pgit/aliases.json` e arquivos de commit locais (indexados pelo hash SHA-256 completo).
- **Rede real (feature `network`) — Fase 1 concluída:** o `daemon` publica o repositório local na DHT Kademlia (`kad::Record`), o `clone` busca o HEAD e o histórico completo (`endereço` + `endereço#hash`) com validação em `validate_commit_record`, e o `register-alias` publica um registro mutável assinado (BEP-44, com `seq`). Aliases também são resolvidos na DHT.
- O transporte usa libp2p com `identify`: sem ele o kad fica em modo *Client* e ignora os requests dos pares (veja `docs/GUIA-IMPLEMENTACAO.md`, "Armadilhas reais encontradas na Fase 1").
- Bootstrap padrão lido de `~/.p2pgit/bootstrap.txt` (um multiaddr por linha) ou da flag `--bootstrap`.
- PRs são assinados pela chave do fork (`PullRequest::create`) e `approve-pr` valida assinatura, destinatário e correspondência autor-do-PR ↔ autor-do-commit antes de aceitar.
- O hash do commit é canônico (JSON serializado com vetores ordenados, sem assinatura) e cobre todos os campos, inclusive `mount_path` e `torrent_infohash`.
- A busca de binários por `infohash` em trackers/DHT BitTorrent e a verificação automática pós-download ainda são responsabilidade do cliente/usuário (use `check-binary`).
- O merge de PRs re-assina a árvore proposta como um novo commit filho do commit do fork, preservando o DAG.
- **Binários via BitTorrent — Fase 2 concluída:** `add-binary` grava MD5 + SHA-256 + infohash no `.binary`; `fetch-binaries` baixa via magnet (`aria2c`) e valida a integridade; o guard do clone verifica `binaries/<file_path>` (ausente → aviso, divergente → bloqueio).
- **Dependências `.p2pdeps` — Fase 3 concluída:** `add-dep` fixa um commit por hash (ou resolve o HEAD na DHT); o clone monta cada dependência em `<mount_path>` com recursão (`--depth`) e detecção de ciclo, registrando tudo em `.p2pgit/deps.lock`.
- **PRs pela rede — Fase 4 concluída:** `create-pr` publica o PR na DHT (registro + índice `<alvo>#prs`, já que Kademlia não busca por prefixo) e no gossipsub; o `daemon` recebe PRs do seu tópico em `.p2pgit/inbox-prs.json`; `list-prs` lista e revalida; `approve-pr` recusa conflitos, avisa sobre forks desatualizados e faz merge 3-way sem reverter mudanças suas.
- **Traversal NAT — Fase 3 concluída:** AutoNAT, cliente relay Circuit Relay v2 e DCUtR são opcionais na feature `network`; `--relay` aceita somente multiaddrs TCP com PeerId validável, sem relay público embutido. Os listeners diretos continuam disponíveis e endereços de circuito só entram na lista após confirmação do libp2p. Não há integração de relay-server fornecida pelo projeto nem validação de NAT real entre redes. Consulte `docs/GUIA-IMPLEMENTACAO.md`.
- Próximos passos planejados: ver `docs/GUIA-IMPLEMENTACAO.md` (Fase 4 — endurecimento e produção).

### Testando a rede localmente (2 daemons)

```bash
cargo build --features network

# Máquina/terminal A: publica o repositório atual
cd /caminho/do/repo-a && git_torrent daemon

# Terminal B: busca (o daemon de A precisa estar no ar)
git_torrent clone <endereço>.p2pgit --out repo-b \
  --bootstrap /ip4/127.0.0.1/tcp/<porta>/p2p/<peer_id-de-A>
```

Os comandos `clone` e `register-alias` criam um nó **efêmero** (sobe, faz a
operação, desce) — não exigem daemon rodando no lado do cliente.

### Traversal NAT com relays configurados pelo operador

A feature opcional `network` inclui AutoNAT, cliente Circuit Relay v2 e DCUtR.
Use somente relays que você opera ou cujo operador você confia; este projeto
não fornece, hospeda nem promete infraestrutura pública de relay. Configure
cada endereço diretamente no comando:

```bash
p2pgit daemon \
  --relay /ip4/203.0.113.20/tcp/4001/p2p/<peer-id-do-relay>

# Também disponível nas operações P2P efêmeras:
p2pgit clone <endereço> --relay /ip4/203.0.113.20/tcp/4001/p2p/<peer-id-do-relay>
p2pgit register-alias projeto --relay /ip4/203.0.113.20/tcp/4001/p2p/<peer-id-do-relay>
```

Repita `--relay` para configurar mais de um. O valor precisa ser um endpoint
TCP direto IPv4/IPv6 com `/p2p/<peer-id>` terminal; circuitos, peer IDs
ausentes/inválidos e outras estruturas são recusados com erro de configuração.
Porta TCP zero também é recusada.
Relays são distintos de `--bootstrap`: os endereços de bootstrap existentes e
o comportamento DHT permanecem inalterados. O nó mantém o listener TCP direto
e tenta reservar endereço no relay configurado; endereços de circuito só são
anunciados depois que o libp2p confirma a reserva. DCUtR tenta trocar uma
conexão relay por uma conexão direta quando possível, sem remover o caminho
direto nem depender de relay para nós alcançáveis diretamente.

AutoNAT é uma indicação, não uma garantia de alcance. DCUtR e reservas de
relay dependem de suporte e políticas do relay, firewall, NAT/CGNAT e timeout;
redes restritivas podem continuar inacessíveis. O operador do relay deve
manter um endpoint TCP público e estável, capacidade/limites adequados,
atualizações e política de abuso. O relay encaminha tráfego e observa
metadados de conexão; o transporte Noise protege o conteúdo da sessão, mas
não oculta os pares ou o volume/tempo do tráfego do operador. Os testes locais
validam configuração e inicialização de comportamentos; não comprovam
traversal NAT real entre redes.
