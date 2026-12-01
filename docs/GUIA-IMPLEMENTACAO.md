# Guia de implementação — estado atual do p2pgit

Este guia descreve o MVP presente no código, não a especificação histórica.
Consulte `README.md` para requisitos, exemplos de uso e a tabela completa de
comandos. A compilação padrão mantém a rede P2P opcional:

```bash
cargo build
cargo build --features network
cargo test --all-targets
cargo test --features network
cargo test --all-features --all-targets
```

## Estado do MVP

| Área | Implementado |
|---|---|
| Identidade e commits locais | Identidade Ed25519 e endereço `.p2pgit` derivado da chave; commits assinados, conteúdo de texto limitado a 512 KB, histórico local (`log`, `show`, `checkout`) e verificações de segurança. |
| Criação e origem de forks | Declaração de criação assinada, identidade distinta, base autenticada e commit inicial de fork; validação da cadeia completa. |
| Rede P2P (`network`) | Kademlia para publicar/buscar commits e aliases, histórico por hash, descoberta Identify e anúncios/gossip de PRs. O swarm tem event-loop em background. |
| Binários | Manifesto `.binary`, verificação MD5/SHA-256 e download via `aria2c` quando disponível. Não há cliente BitTorrent embutido nem criação de torrents. |
| Dependências | Manifesto `.p2pdeps`, dependências fixadas, montagem recursiva com limite de profundidade e detecção de ciclos. |
| Pull requests | PRs v2 com prova assinada de ancestralidade; aprovação exige a base no destino e persiste a cadeia e os dois pais. Dados ausentes e conflitos bloqueiam o merge. |
| Nomes centrais | `registry serve`, `server setup/status`, `server recovery-key`, `server set-recovery-key`, `server recover`, `server transfer` e `registry resolve`; registro v2 com recuperação/transferência assinadas e TLS Rustls nativo. |
| Traversal NAT (`network`) | AutoNAT, cliente Circuit Relay v2 e DCUtR; relays de confiança informados pelo operador via `--relay`. |
| Serviços nativos | `service configure/run/unit`, `scripts/p2pgit-service.sh` para systemd/launchd e `scripts/p2pgit-service.ps1` com Windows Service Control Manager; config privada com TLS por caminho e relays persistidos. |

O nome `.p2pgit` é apenas um identificador inspirado no formato Tor: não é um
endereço `.onion`, e o programa não se conecta à rede Tor.

Assinaturas comprovam integridade e controle da chave correspondente; a
verificação de origem exige também uma identidade esperada e uma cadeia válida.
A [auditoria de proveniência](AUDITORIA-PROVENIENCIA.md) descreve o que foi
testado e as correções aplicadas. A [especificação v2](PROTOCOLO.md) documenta
formatos, migração, verificação de proprietário e limites de confiança.

## Comandos do MVP

- **Repositório local e desktop:** `gui`, `profile`, `new`, `fork`, `init`,
  `commit`, `log`, `show`, `checkout`, `status`, `verify` e `export`.
- **Rede e aliases:** `daemon`, `register-alias` e `clone`; a DHT só é incluída
  com `--features network`.
- **Nomes centrais:** `registry serve`, `registry resolve`, `server setup`,
  `server status`, `server recovery-key generate`, `server set-recovery-key`,
  `server recover` e `server transfer`; `clone` aceita `--registry`,
  `--registry-key`, `--registry-ca` e `--registry-tls`.
- **Conteúdo complementar:** `add-binary`, `fetch-binaries`, `check-binary` e
  `add-dep`.
- **Colaboração:** `create-pr`, `list-prs` e `approve-pr`.

Sintaxes completas e exemplos de flags estão na tabela de comandos do
`README.md`.

## Fase 4: ciclo de vida de serviços nativos

Os modos existentes `registry serve` e `daemon` continuam sendo foreground e
não são apresentados como serviços por si só. `service configure` cria JSON de
versão 1 com diretórios absolutos, parâmetros de listen/TLS e arrays de
bootstrap/relays. A chave TLS não é copiada ao JSON: somente seu caminho é
armazenado, e o CLI protege o arquivo. Arquivo e diretório de configuração,
diretório de dados e identidade gerada recebem permissões privadas (Unix
`0600`/`0700`, Windows DACL protegida). Escolha diretórios dedicados ao serviço;
não use como diretório de config a raiz do projeto ou um diretório compartilhado.

Compile o daemon com rede e gere um binário release. Exemplo Linux/macOS:

```bash
cargo build --release --features network
BIN="$PWD/target/release/git_torrent"
mkdir -p "$HOME/.p2pgit/services"
"$BIN" service configure registry --config "$HOME/.p2pgit/services/registry.json" \
  --working-dir "$HOME" --data-dir "$HOME/.local/share/p2pgit/registry" \
  --listen 0.0.0.0:7788 --tls-cert /etc/p2pgit/fullchain.pem \
  --tls-key /etc/p2pgit/private-key.pem
"$BIN" service configure daemon --config "$HOME/.p2pgit/services/daemon.json" \
  --working-dir "$HOME/src/my-repository" \
  --data-dir "$HOME/.local/share/p2pgit/daemon" \
  --bootstrap "/ip4/192.0.2.10/tcp/4001/p2p/<peer-id>" \
  --relay "/ip4/203.0.113.20/tcp/4001/p2p/<relay-peer-id>"
sh scripts/p2pgit-service.sh install registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh install daemon "$HOME/.p2pgit/services/daemon.json" "$BIN"
sh scripts/p2pgit-service.sh status registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh stop registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh start registry "$HOME/.p2pgit/services/registry.json" "$BIN"
sh scripts/p2pgit-service.sh remove registry "$HOME/.p2pgit/services/registry.json" "$BIN"
```

O script instala units de usuário systemd e LaunchAgents de usuário, com
restart em falha; o LaunchAgent só roda durante a sessão do usuário. Para
cada serviço, o mesmo script aceita `start`, `stop`, `status` e `remove`.
systemd usa `systemctl --user`; verifique se o user manager está habilitado
para execução sem login caso necessário. Os units chamam `service run` com
caminho explícito de configuração, `WorkingDirectory` estável, e finalizam
graciosamente com SIGTERM.

No Windows, abra PowerShell elevado e use o executável `.exe` (configuração
equivalente, incluindo `--relay` repetido quando aplicável):

```powershell
cargo build --release --features network
$bin = (Resolve-Path .\target\release\git_torrent.exe).Path
$dir = Join-Path $env:ProgramData 'p2pgit\services\registry'
New-Item -ItemType Directory -Force $dir | Out-Null
& $bin service configure registry --config "$dir\registry.json" `
  --working-dir (Join-Path $env:ProgramData 'p2pgit') `
  --data-dir (Join-Path $env:ProgramData 'p2pgit\registry') `
  --listen 0.0.0.0:7788 --tls-cert C:\p2pgit\fullchain.pem `
  --tls-key C:\p2pgit\private-key.pem
.\scripts\p2pgit-service.ps1 install registry "$dir\registry.json" $bin
.\scripts\p2pgit-service.ps1 status registry "$dir\registry.json" $bin
.\scripts\p2pgit-service.ps1 stop registry "$dir\registry.json" $bin
.\scripts\p2pgit-service.ps1 start registry "$dir\registry.json" $bin
.\scripts\p2pgit-service.ps1 remove registry "$dir\registry.json" $bin
```

O host usa APIs Windows Service, publica `STOP_PENDING` durante encerramento e
converte Stop/Shutdown do SCM em encerramento do listener/task. O script também
configura reinício após falhas. Cada serviço roda em sua própria conta virtual
(`NT SERVICE\p2pgit-registry` ou `NT SERVICE\p2pgit-daemon`), sem senha salva.
O instalador concede somente leitura/execução no executável e diretório de
trabalho necessários, acesso ao diretório de dados dedicado e leitura da
configuração/chave TLS; o daemon também recebe acesso ao `.p2pgit` do repositório
para identidade e estado que ele grava. O carregamento da configuração e dos
segredos mantém uma ACE específica da conta durante o hardening DACL de startup.
Execute o instalador como Administrador. Contas virtuais dependem de suporte do
SCM do Windows; o ambiente de desenvolvimento não instala nem inicia serviços
SCM, portanto valide a instalação em um host Windows alvo. Isto instala serviços,
não empacotamento MSI/DEB/RPM/PKG.

## Nomes e armazenamento do registry

Por padrão, a identidade do serviço e `names.json` ficam em
`~/.p2pgit/registry` (no diretório de usuário correspondente no Windows).
Use `registry serve --data-dir <dir>` para escolher outro diretório. A chave
pública impressa no primeiro início deve ser distribuída por um canal
confiável e fixada pelos clientes com `--registry-key`.

O registry usa um arquivo de lock estável junto ao banco (`names.json.lock`).
Cada mutação e consulta adquire um lock exclusivo entre processos, relê
`names.json` enquanto o lock está retido e, para reserva, persiste a alteração
com escrita atômica. Assim, processos independentes que compartilham o mesmo
diretório local não podem confirmar reservas concorrentes para o mesmo nome;
consultas também observam a reserva persistida mais recente. Os processos que
escrevem precisam cooperar com esse lock. Não há garantia para diretórios em
sistemas de arquivos de rede nem coordenação distribuída entre hosts.

O protocolo continua usando JSON delimitado por newline, limites de frame,
timeouts e assinaturas Ed25519/nonces. Para uma escuta não-loopback, informe
`--tls-cert <cert.pem>` e `--tls-key <key.pem>`; sem ambos, o startup é
recusado. O certificado deve ter SAN correspondente ao hostname/IP acessado.
Não há provisionamento ACME automático, e o processo não imprime material da
chave TLS nos logs.

Clientes remotos (`registry resolve`, `server setup` e `clone --registry`)
negociam TLS obrigatoriamente e validam a cadeia contra as raízes públicas
Mozilla distribuídas com Rustls e o hostname do registry. Uma CA ou certificado
PEM privado pode ser adicionado com `--registry-ca <ca.pem>`. Falha de TLS
encerra a conexão: não há downgrade para texto claro. Em loopback, texto claro
continua habilitado para desenvolvimento; `--registry-tls` força TLS também
nesses endereços. Mesmo com TLS, a chave Ed25519 fixada em `--registry-key`
continua sendo a identidade da aplicação. As respostas seguem assinadas; o
protocolo de requisições passou a v2 para autorizar mutações e versões.

### Recuperação e transferência de nomes (protocolo v2)

Uma reserva nova exige uma chave Ed25519 de recuperação distinta da identidade
online. Crie-a com `p2pgit server recovery-key generate --out <arquivo>` e
guarde o arquivo em backup criptografado, mídia offline separada. O CLI aplica
permissões restritas e não grava a chave privada no diretório `.p2pgit`. Nunca
copie o arquivo de recuperação para o servidor de uso diário. A perda dessa
chave impede recuperação; seu comprometimento permite que seu portador recupere
o nome.

`server setup` requer `--recovery-key <arquivo>`. Para reservas antigas, o
proprietário atual pode executar `server set-recovery-key` para associar/rotar a
chave, assinando com a identidade registrada. `server recover` exige a chave
offline e registra um novo endereço/identidade `.p2pgit`, substituindo a
identidade online local. Antes da mutação, o TTY pede digitar
`RECOVER <nome-qualificado>`; execução não interativa exige `--yes`. Isso não
recupera a chave privada anterior nem os dados/commits; esses dependem de
backups. A transferência normal via
`server transfer` exige assinatura do proprietário atual e prova de posse da
nova identidade, e aceita uma nova chave offline. O registry não possui
override administrativo unilateral.

Cada atualização inclui nonce aleatório assinado, chave/identidades afetadas e
versão esperada. A versão avança monotonicamente e a mutação ocorre sob o lock
interprocesso já usado pelo armazenamento, seguida por escrita atômica. Replays
e atualizações concorrentes com versão antiga são recusados; o cliente deve
resolver a versão corrente antes de tentar novamente.

Os registros persistidos antigos continuam podendo ser consultados. São
interpretados como versão legada, versão zero e **sem chave de recuperação**,
mesmo que campos desconhecidos estejam presentes; recuperação permanece
desabilitada até o proprietário atual associar uma chave com assinatura válida.
O protocolo de rede agora exige v2: versões antigas de clientes/servidores não
interoperam com mutações ou consultas v2. O armazenamento v2 lê os registros
legados, sem converter silenciosamente sua autoridade.

## Notas operacionais da rede

- `identify` é necessário para que os nós confirmem endereços externos e o
  Kademlia possa responder a consultas inbound.
- O `Swarm` é conduzido por uma task de eventos em background; sem ela,
  comandos efêmeros como `clone` e `register-alias` não atendem à rede.
- O peer remoto pode ainda estar em modo Client quando uma consulta inicial
  começa; a implementação espera a identificação e tenta novamente quando não
  há respostas.
- Um alias pode terminar em `.p2pgit`; distinguir endereços pelo formato da
  chave/endereço, não apenas pelo sufixo.
- Os limites padrão do Kademlia são ajustados para os commits do projeto. O
  armazenamento da DHT continua sendo o armazenamento do libp2p, não um
  serviço durável de replicação global.
- Para clonar por nome, passe registry e chave ao `clone`. A resolução só
  fornece o endereço do repositório; o conteúdo ainda precisa estar publicado
  e acessível pela DHT.

### Relays e traversal NAT (Fase 3)

O daemon e operações P2P efêmeras aceitam uma ou mais flags `--relay
<multiaddr>`. O formato permitido é um endpoint TCP direto com peer ID, por
exemplo `/ip4/203.0.113.20/tcp/4001/p2p/<peer-id>`; IPv6 também é aceito.
Porta zero, endereços de circuito, peer ID ausente ou estrutura inválida falham
antes de iniciar a operação, com indicação do relay inválido. Os relays são
configuração explícita do usuário e não são gravados no bootstrap existente.
`--bootstrap` continua apontando para nós de entrada/DHT e sua semântica não
muda.

O transporte TCP/Noise/Yamux existente permanece ativo e é preferido para o
primeiro caminho. O cliente conecta diretamente ao relay configurado e pede
uma reserva Circuit Relay v2; o endereço circuitado só é considerado ouvindo
após o evento de confirmação do libp2p, nunca é inventado nem anunciado por
antecipação. AutoNAT estima se o nó é alcançável; DCUtR tenta estabelecer
conexão direta entre pares inicialmente ligados por relay. Nenhum deles garante
conectividade: a política do relay, NAT/CGNAT e firewall podem impedir a
reserva ou o hole punching.

O projeto implementa apenas o cliente relay. Não inclui nem opera servidores
públicos; configure relays próprios ou operados por terceiros em que confia.
Quem opera o relay é responsável por exposição TCP, disponibilidade,
capacidade, limites de recursos, atualizações e resposta a abuso. Noise protege
o conteúdo transportado entre peers, mas o operador ainda vê metadados
(identidades de peers, duração e volume aproximado das conexões).

Os testes cobrem validação de multiaddrs e inicialização da composição de
comportamentos, além do teste de DHT em loopback já existente. Não há teste
integrado com um servidor relay nem comprovação de traversal em redes NAT
reais; trate esse caminho como best-effort e verifique em sua própria topologia.

## Limitações e trabalho futuro

- Proveniência v2: criação/fork assinados, PRs com prova, dois pais e objetos
  imutáveis implementados. Ainda não há certificado público de identidade pessoal
  comum, relógio confiável, consenso global de HEAD ou exclusividade de aliases
  livres. O índice compartilhado de PRs não é transacional. Detalhes:
  [protocolo](PROTOCOLO.md) e [auditoria](AUDITORIA-PROVENIENCIA.md).
- O registry central ainda é um único serviço e um único arquivo de dados:
  não há replicação, failover ou coordenação entre hosts. Recuperação e
  transferência dependem do registry disponível e do backup de chaves. O lock
  entre processos aplica-se a armazenamento local cooperante, não a filesystems
  de rede.
- O TLS do registry não provisiona certificados automaticamente; o operador
  deve instalar e renovar certificado/chave PEM e manter o DNS/SAN correto.
- Os scripts instalam serviços nativos, mas não fornecem MSI/DEB/RPM/PKG; a
  integração deve ser validada no host systemd/launchd ou em instalação SCM de
  produção antes de operar publicamente.
- O download de binários depende de `aria2c`; não há cliente BitTorrent
  integrado. MD5 permanece para compatibilidade com manifests existentes;
  prefira SHA-256 quando disponível.
- Operação de relay em produção, integração como serviço do sistema e operação
  distribuída continuam fora desta fase.
- Testes de loopback verificam fluxos P2P em desenvolvimento, mas não
  substituem testes de interoperabilidade entre redes, sistemas de arquivos
  ou instalações de produção.

## Referências para manutenção

- CLI e exemplos completos: `README.md`.
- Identidades/assinaturas: `src/identity.rs`, `src/repo.rs`.
- Origem, grafo e confiança: `src/provenance.rs`, `src/trust.rs`, [protocolo](PROTOCOLO.md).
- Protocolo de nomes e persistência: `src/naming.rs`.
- Validação de registros e aliases: `src/network.rs`.
- Nó Kademlia, anúncios e integração de rede: `src/p2p.rs`.
