# Protocolo de origem e colaboração v2

O protocolo autentica identidades de repositório, snapshots e relações entre
commits. O endereço `.p2pgit` codifica a chave pública Ed25519; a confiança em um
proprietário começa com um endereço esperado obtido por um canal confiável ou
com a resolução pelo registry central cuja chave foi fixada.

## Criação de repositórios e forks

`new` e `init` gravam uma `RepositoryOrigin` assinada em `.p2pgit/origin.json`.
`fork` grava outra declaração e um commit inicial assinado pela identidade nova,
com o snapshot herdado e a base como primeiro pai. Os objetos originais conservam
seus autores e assinaturas. As chaves privadas não entram nessas declarações.

| Campo da declaração | Significado |
|---|---|
| `version` | Versão própria da declaração: `1` |
| `address`, `author_pubkey` | Endereço e chave pública da nova identidade; devem corresponder |
| `created_at` | Momento declarado pelo signatário, sem certificação de tempo |
| `upstream` | `null` para uma raiz, ou `{address, commit_hash}` para derivação |
| `signature` | Ed25519 sobre domínio e JSON canônico da declaração com a assinatura vazia |

O domínio é `p2pgit repository origin v1\0`, seguido dos bytes JSON serializados
pela estrutura Rust. A validação exige versão suportada e endereço/chave
compatíveis; uma origem de fork deve apontar para outro endereço válido e hash
SHA-256 completo. A cadeia deve alcançar exatamente essa base e o autor da base
deve corresponder à chave do endereço de origem.

Um fork de pasta local exige que o autor do HEAD corresponda à identidade
declarada pela pasta. O arquivo de texto legado `.p2pgit/upstream` permanece por
compatibilidade, mas `status` e a GUI usam a declaração assinada. Para transferir
uma cadeia por arquivo, use `export --out projeto.json`: um JSON isolado de
commit não contém automaticamente seus pais.

Não é necessária assinatura de consentimento do autor original para criar um
fork. A assinatura nova comprova a declaração de derivação feita por quem
controla a nova chave, preservando a autoria criptográfica dos objetos herdados.

## Commits e grafo

Os campos originais continuam presentes: `parent_hash`, `author_pubkey`,
`timestamp`, `message`, `files`, `external_binaries`, `linked_repos`, `signature`.
No formato novo há também:

- `origin`: a declaração assinada da identidade autora;
- `merge_parents`: lista de pais adicionais; atualmente no máximo um.

O SHA-256 é calculado sobre o commit serializado com `signature` vazia, arquivos
em `BTreeMap`, binários ordenados por `file_path` e dependências por `name`.
A assinatura de um commit com `origin` cobre o domínio `p2pgit commit v2\0`
seguido do hash hexadecimal em ASCII. Origem e pais entram nesse hash.

Campos desconhecidos nas estruturas do protocolo são recusados.
Uma assinatura válida exige hashes de pais bem formados, origem válida e
compatível com o autor, e pais distintos no merge. A verificação completa ainda
exige todos os objetos alcançáveis, hashes corretos, assinaturas válidas, caminhos
seguros, snapshots dentro do limite, ausência de ciclos/objetos excedentes e
consistência da declaração de origem ao longo da linhagem do primeiro pai.

No merge, `parent_hash` conserva o HEAD anterior do mantenedor e
`merge_parents[0]` conserva o commit proposto. Os dois ramos são armazenados e
percorridos pelo validador e pelo comando `log`.

## Pull requests

Um PR v2 contém `protocol_version: 2`, destino canônico, chave do fork, hash do
HEAD proposto, base e commit proposto, além de `ancestry`, com todos os demais
objetos alcançáveis. `pr_id` é o hash completo do commit proposto.

A assinatura externa cobre `p2pgit pull request v2\0` seguido do PR serializado
com assinatura externa vazia e ancestrais ordenados por hash. Isso inclui as
assinaturas internas dos commits. O arquivo padrão fica em
`.p2pgit/outbox/pr_<hash>.json`, fora da varredura de arquivos de trabalho.

A validação exige:

1. Versão suportada, endereço de destino válido e identidade de fork distinta.
2. Correspondência entre autor do PR e autor do snapshot; declaração de origem
   presente; `fork_head_hash == proposed_commit.compute_hash() == pr_id`.
3. Assinatura externa e todas as assinaturas internas válidas.
4. Grafo completo e consistente. A base deve estar na linhagem do primeiro pai
   do snapshot proposto e ser assinada pela identidade do destino.
5. Na aprovação, a base precisa existir e ser alcançável no histórico local do
   HEAD atual. Um objeto meramente presente na pasta não basta.

O merge 3-way recusa conflitos e falta de dados. Manifests também são comparados
com base, mantenedor e fork; alterações exclusivas do mantenedor são preservadas.
O fluxo recusa mudanças locais que seriam descartadas, colisões com arquivos
não rastreados e PRs já integrados. Exclusões de arquivos rastreados e mudanças
de manifests são aplicadas ao diretório de trabalho.

As operações locais de escrita usam um lock de repositório. A aprovação prepara
objetos, registro do merge, HEAD e arquivos antes de substituir os destinos;
publica `.binary`, `.p2pdeps`, objetos e HEAD por último. Isso não constitui uma transação global do filesystem:
um erro de disco durante a publicação pode exigir restaurar o diretório de
trabalho, mantendo o HEAD anterior se a operação não o publicou.

## Distribuição e autoridade do HEAD

| Chave DHT | Valor / validação |
|---|---|
| `<endereço>` | `HeadRecord` v2, com endereço, sequência, commit e assinatura do dono |
| `object:<hash>` | Commit imutável; assinatura e hash solicitado são conferidos |
| `<endereço>#<hash>` | Registro compatível de commit assinado pelo dono do endereço |
| `alias:<namespace>:<alias>` | Alias assinado e envelope com sequência |
| `pr:<destino>#<pr_id>` | PR v2 completo |
| `<destino>#prs` | Índice legado: array de até 256 IDs de PRs |
| `<destino>#prs/v2` | Índice ampliado, com suporte a shards e raízes incompletas |

Clientes atuais mesclam os dois índices. Publicações também atualizam o array legado enquanto houver espaço e todas as suas réplicas observadas forem compatíveis; ao atingir 256 entradas, novos IDs ficam apenas no v2. Clientes antigos precisam ser atualizados para descobrir esses PRs e publicar quando o índice legado estiver cheio. A migração preserva IDs legados recuperáveis no índice v2 e não sobrescreve raízes legadas incompletas. Uma consulta de raiz com falhas de pares, requisições pendentes ou respostas descartadas é inconclusiva e não autoriza sobrescrever essa raiz; a listagem pode retornar dados parciais. Se a expansão de réplicas válidas exceder o orçamento agregado de 4096 raízes distintas, a escrita também é recusada, pois as referências omitidas não poderiam ser preservadas.

O HEAD assinado usa domínio `p2pgit head v2\0` e uma tupla JSON contendo versão,
endereço, sequência e hash do commit. Autor do commit, signatário e endereço
devem corresponder. A sequência deve ser positiva.

O publicador mantém `.p2pgit/published-head.json` sob lock: repete a sequência em
uma tentativa do mesmo HEAD e avança quando o HEAD muda. Publica os objetos
antes do ponteiro mutável. Um checkout antigo publicado deliberadamente pelo
dono recebe uma sequência nova; isso é diferente de reapresentar um anúncio
antigo sem nova autorização.

O clone restaura `.binary`, `.p2pdeps`, objetos assinados e `origin.json`. Um `.json` local é aceito como commit único ou `CommitBundle`, validado integralmente; o clone resultante contém `.p2pgit`, `.p2pdeps`, `.binary`, `HEAD` e `origin.json` quando houver origem. O clone começa pelo HEAD autenticado e segue os hashes assinados dos pais,
buscando `object:<hash>` entre identidades. A alternativa de leitura dos registros
legados fixados também exige o hash e a assinatura. Não é removida a checagem
de dono do HEAD. Ausência ou adulteração de qualquer ancestral aborta o clone.

O cache `~/.p2pgit/trust.json`, protegido por permissões e lock, recusa sequências
de HEAD menores que a conhecida, conflitos na mesma sequência e downgrade para
HEAD sem sequência depois de observar v2. O cache é atualizado após validar a
cadeia completa. Não há consenso global: na primeira consulta, um HEAD antigo
ainda legitimamente assinado pode ser o primeiro observado.

Aliases livres exigem correspondência de alias/namespace com a consulta e entre
signatário e chave do endereço. O cache fixa o primeiro dono observado e recusa
troca de chave e retrocesso de sequência. Essa política é confiança no primeiro
uso, não uma reserva global do nome. Transferências de nomes devem usar um
registry confiável e seu protocolo de autorização.

PRs usam o tópico `p2pgit/pr/<destino>/v2`; inbox e listagem revalidam a prova.
O índice de descoberta ainda usa união com retry e pode perder atualizações
concorrentes: assinaturas e integridade não garantem disponibilidade na DHT.

## Compatibilidade, limites e verificação

Campos novos vazios são omitidos em commits legados. A serialização e a
assinatura antiga sobre o hash ASCII permanecem válidas, sem reescrever hashes.
Ao continuar um repositório legado, o núcleo pode assinar uma declaração de
adoção da linhagem disponível; isso não cria uma prova retroativa da data de
criação. Recuperação/transferência autorizada pelo registry grava a nova origem
ligada ao histórico anterior, que permanece assinado pelas chaves antigas.

PRs antigos sem a prova v2 são recusados. Gere novamente o PR após fazer um
commit com o backend novo. Objetos ausentes de merges antigos precisam ser
restaurados de backups/artefatos originais; o núcleo não inventa assinaturas nem
pais que não existiam no formato antigo. Atualize também os peers: clientes
antigos não verificam os novos formatos.

Os limites atuais são 512 KiB de texto por snapshot, 2 MiB por objeto codificado,
1.024 objetos e 8 MiB por grafo/prova; PRs e bundles completos também devem caber
em 8 MiB. Os limites são erros explícitos, sem aceitação de cadeia parcial.

```bash
git_torrent verify /caminho/projeto --chain --owner <endereço-esperado>
git_torrent export --out /caminho/projeto.json
git_torrent verify /caminho/projeto.json --chain --owner <endereço-esperado>
git_torrent fork /caminho/projeto.json --out nova-pasta
```

Sem `--chain`, um arquivo de commit isolado verifica o snapshot e, se informado,
o proprietário esperado. Uma pasta sempre exige o grafo completo. `status`
valida identidade, declaração e objeto HEAD; não substitui a auditoria completa
de `verify --chain`. As chaves são identidades criptográficas por repositório:
não certificam pessoas, direitos autorais, primeira publicação ou ausência de
conteúdo malicioso.
