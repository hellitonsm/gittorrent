# Auditoria de assinaturas e origem — correções do protocolo

Revisão e implementação locais em 30/11/2026. A auditoria inicial encontrou
assinaturas de commits e PRs, mas nenhuma declaração assinada de fork, prova
incompleta de ancestralidade e perda de relações/objetos no merge. As correções
abaixo implementam o protocolo v2; formatos e migração estão em
[PROTOCOLO.md](PROTOCOLO.md).

## Resultado das correções

| Lacuna identificada | Correção aplicada | Evidência no código |
|---|---|---|
| Fork sem prova assinada de criação | Declaração assinada com identidade, origem e hash base; commit inicial próprio | `src/provenance.rs`, `src/desktop.rs` |
| Upstream local atribuído a outra identidade | Verificação autor/endereço do HEAD de origem; status usa a declaração assinada | `fork_base`, `Commands::Status` |
| PR com assinatura interna inválida, hash divergente ou base não comprovada | Validação única de versão, hashes, assinaturas e grafo até a base do destino | `PullRequest::validate`, `src/repo.rs` |
| Aprovação sem base local/ancestralidade | Base obrigatória no grafo alcançável do HEAD local; ausência/conflito bloqueia aplicação | `Commands::ApprovePr`, `src/main.rs` |
| Merge perdendo ramo anterior e objeto do fork | Primeiro pai mantém HEAD anterior, segundo pai é a proposta; todos os objetos são preparados/persistidos | `merge_parents`, `Commands::ApprovePr` |
| Ancestrais de outros autores rejeitados na DHT | Namespace imutável por hash e verificação completa do grafo, mantendo a autoridade do HEAD | `validate_object_record`, `fetch_objects`, `src/p2p.rs` |
| Alias aceito com consulta/dono divergentes | Verificações de nome, namespace, signatário/endereço e pin local do dono | `AliasRecord::is_valid`, `trust::accept_alias` |
| Objetos locais carregados sem conferir hash/assinatura | Carregamento validado, prefixos ambíguos recusados e cadeia completa antes de continuar | `load_object`, `load_graph`, `load_commit` |
| Verificação sem proprietário esperado | `verify --owner <endereço> --chain`, pastas e bundles portáteis | `Commands::Verify`, `Commands::Export` |
| Reapresentação de HEAD/alias conhecido | Sequência assinada, cache persistente e recusa de retrocesso/downgrade | `src/trust.rs` |

A aprovação também preserva alterações independentes, recusa edições locais que
seriam descartadas e atualiza manifests/exclusões junto dos arquivos. Operações
de escrita são exclusivas por repositório; o HEAD é publicado por último.

## Testes e alcance

Os testes permanentes cobrem:

- Adulteração individual de conteúdo, metadados e assinaturas dos commits.
- Outra chave principal recusada ao tentar assinar um projeto gerenciado.
- Declaração de origem adulterada, falsa atribuição de upstream e mudança de
  origem no meio de uma linhagem, mesmo assinada pelo dono.
- PRs com assinatura externa/interna inválida, hash divergente, base arbitrária,
  prova incompleta e versão antiga, inclusive alegações reassinadas pelo fork.
- Base existente mas fora da história do destino e ancestrais ausentes.
- Merge com os dois pais, objetos preservados, alterações independentes,
  exclusões, manifests, proteção de mudanças locais e recusa de reaplicação.
- Exportação/restauração de cadeia por bundle e verificação de dono esperado.
- Estabilidade da serialização/hash/assinatura legados e transição autorizada
  de identidade sem reescrever objetos antigos.
- Objetos entre identidades aceitos por hash sem enfraquecer o dono do HEAD.
- Sequência estável em retries, recusa de retrocesso e troca de dono de alias.
- Exclusão mútua das operações locais.

Resultado local atual: **103 testes Rust** com `cargo test --all-features --all-targets` e
**4 testes da GUI Go** com `go test ./...` passaram. `go vet`, formatação e diffs
foram conferidos; os executáveis nativos foram recompilados.

Arquivos: `tests/provenance.rs`, `tests/desktop.rs` e testes dos módulos
`provenance`, `repo`, `network`, `trust`, `worktree` e `p2p`.
Foi acrescentado também um teste entre dois nós para buscar um merge completo
com autores diferentes. Nesta execução, o teste entre dois nós não pôde abrir o socket: o ambiente
retornou `Operation not permitted (os error 1)`. Os outros testes que exigem
sockets foram excluídos da execução local; validação local não equivale a
comprovação de operação distribuída.

```bash
cargo test --test provenance --test desktop
cargo test --bin git_torrent
cargo test --features network --bin git_torrent
```

## Limites da garantia

A prova vincula o histórico a chaves criptográficas e a uma identidade esperada;
não certifica identidade civil, propriedade intelectual ou cronologia global.
Projetos do mesmo perfil continuam com chaves distintas, sem um certificado
público de identidade pessoal comum. Essa vinculação pública seria outra
funcionalidade, com implicações de privacidade.

A primeira consulta ainda depende de confiança no endereço/registry ou do
primeiro uso para aliases livres. Um cache não prova que o primeiro HEAD visto
é o mais recente. A DHT pode estar indisponível e o índice compartilhado de PRs
não oferece transação distribuída. Históricos legados incompletos precisam de
restauração de objetos; não há migração que invente pais ou assinaturas ausentes.
Os limites de prova/tamanho e a política de compatibilidade estão documentados
na [especificação](PROTOCOLO.md).
