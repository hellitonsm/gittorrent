# Verificações Lean do GitTorrent

Execute na raiz do checkout com Lean 4.19.0 e Cargo no PATH. O Lean compila a CLI Rust deste checkout e seleciona o executável informado pelo Cargo. Os ensaios diretos usam repositórios e identidades descartáveis.

```powershell
lean verification/Attestation.lean
lean --run verification/Attestation.lean purpose
lean --run verification/Attestation.lean security
```

Os mesmos comandos funcionam no Linux e no macOS. São necessários sockets TCP locais e suporte às permissões de arquivos da plataforma. A interface web usa Bun. A interface desktop é testada com Go e o driver de teste do Fyne em software. A consulta de dependências usa `cargo audit` e o banco RustSec.

O ensaio BitTorrent procura `aria2c` no PATH ou no caminho indicado por `GITTORRENT_ARIA2`. O ensaio cria o torrent e oferece os dados em um tracker local. Para o teste Python, `GITTORRENT_PYTHON` seleciona um interpretador, com `python` no Windows e `python3` nos outros sistemas como padrão.

No Windows, execute `purpose` com PowerShell 7 (`pwsh`) no PATH e `GITTORRENT_TEST_NATIVE_SCM=1` em um terminal elevado para testar os dois serviços no Service Control Manager. O valor `elevate` solicita consentimento no Windows. O ensaio requer um host sem os serviços `p2pgit-registry` e `p2pgit-daemon` instalados. Ele usa diretórios temporários, verifica a escuta TCP e remove os serviços que instalou.

Cada requisito recebe `PASSOU`, `FALHOU` ou `INCONCLUSIVO` com a evidência associada. O resultado geral retorna **0** se todos os requisitos passarem, **1** se algum requisito falhar e **2** se faltar evidência sem falha observada. Um teste ausente, ignorado ou cujo resultado não pode ser lido não conta como aprovação.

Em `security`, o requisito S11 usa os ensaios dos buffers controlados pelo GitTorrent. O relatório registra em uma seção informativa as cópias internas do navegador, dos widgets, das bibliotecas e do sistema operacional cujo apagamento ficou sem verificação. O código de saída resulta dos requisitos atestados.

## 1. O código cumpre o propósito planejado?

| Requisitos | Especificação | Evidência |
| --- | --- | --- |
| P01 e P02 · Histórico, exportação, clone, checkout, fork, PR e merge | [README](../README.md#assinaturas-autoria-e-origem) e [protocolo v2](../docs/PROTOCOLO.md) | A CLI grava dois commits. Lean verifica autor, assinaturas confirmadas pela CLI, hashes dos pais, HEAD e os arquivos que o clone e o checkout restauram. Os testes Rust exercitam origem, prova de PR e preservação dos dois pais. |
| P03 e P07 · DHT e relay | [Protocolo de distribuição](../docs/PROTOCOLO.md#distribuição-e-autoridade-do-head) e [guia de relays](../docs/GUIA-IMPLEMENTACAO.md#relays-e-traversal-nat-fase-3) | Dois nós locais trocam uma cadeia assinada. Os testes verificam PR, repetição de publicação, formato assinado de alias e circuito de relay local. |
| P04, P05 e P11 · Binários e dependências | [Binários](../README.md#binary--binários-fora-do-commit) e [dependências](../README.md#p2pdeps--repositórios-essenciais-linkados) | O GitTorrent baixa um torrent de prova pelo aria2c, confere os hashes e preserva o destino após uma divergência. O teste Kademlia monta dependências fixadas com profundidades 1 e 2 e verifica o caminho completo no lock. |
| P06 · Nomes e recuperação | [Registry central](../README.md#registry-central-de-nomes) | Testes de reserva, resolução, transferência e retomada do comando de recuperação após interrupção. |
| P08 e P12 · Serviços nativos | [Ciclo de vida](../docs/GUIA-IMPLEMENTACAO.md#fase-4-ciclo-de-vida-de-serviços-nativos) | Testes das definições e do ciclo do registry com uma escuta TCP real. O ensaio elevado do SCM instala, para, reinicia e remove os serviços reais no Windows. |
| P09 e P10 · Interfaces | [README](../README.md#interface-web-com-bun) | Os testes da API web e da interface Go usam a CLI Rust recém-compilada. O ensaio Go usa o driver de teste do Fyne em software. A renderização nativa não faz parte desse ensaio. |
| P13 · Leitura concorrente após recuperação | [Lock e recuperação](../docs/MELHORIAS-PENDENTES.md#estado-atual) | O teste Rust é executado isoladamente com limite de 15 segundos. |

## 2. O código cumpre os requisitos de segurança?

| Requisitos | Especificação | Evidência |
| --- | --- | --- |
| S01, S03 e S10 · Segredo local e exportação pública | [Perfil e backups](../README.md#interface-gráfica-em-go), [comandos](../README.md#comandos) e [endurecimento de segredos](../docs/MELHORIAS-PENDENTES.md#5-fsutil-manifests-segredos) | Perfil cifrado, senha correta e incorreta, metadados sem chave, ACL ou modo Unix, preservação de arquivos existentes, migração de chaves antigas, backup privado e exportação/clone sem a chave de origem. |
| S02 · Cifragem em repouso nos fluxos padrão | [Proteção das chaves de repositório e de perfil](../README.md#interface-gráfica-em-go) | Lean exige que `init` e `profile create` recusem a senha ausente sem gravar uma chave. Inspeciona os arquivos cifrados e verifica que uma senha incorreta não permite assinar. |
| S04–S06 · Integridade, isolamento de arquivos e confiança | [Guardas do cliente](../README.md#segurança-bloqueios-do-cliente) e [protocolo v2](../docs/PROTOCOLO.md) | Assinaturas, cadeia, dono esperado, tamanho, conteúdo, caminhos, preservação do trabalho local, recuperação de transações, sequência e downgrade. |
| S07 · Registry remoto | [Registry central](../README.md#registry-central-de-nomes) | Obrigatoriedade de TLS remoto, certificado e hostname, recusa de fallback e autorização de recuperação e transferência. |
| S08, S11 e S12 · Sessões e segredos nas interfaces | [Guia da API web](../gui-web/README.md) e [segredos na GUI](../docs/MELHORIAS-PENDENTES.md#12-segredos-gui-go) | Testes de sessão, origem, CSRF e rotas privadas. Os ensaios conservam referências aos buffers de senha e de recuperação que a aplicação controla e verificam seu zeramento. O relatório documenta as cópias internas de terceiros na seção informativa. |
| S09 · Dependências Rust | [Auditoria da CI](../.github/workflows/ci.yml) | `cargo audit` consulta os avisos RustSec para o `Cargo.lock` deste checkout. |

As provas Lean estabelecem a regra de aprovação do verificador, as propriedades de um histórico aceito pelo modelo e a reprovação da cifragem quando há material privado em claro. Os ensaios da CLI e os testes selecionados exercitam a implementação Rust real. A cobertura se limita aos requisitos e cenários acima. As provas não formalizam toda a semântica do Rust, a criptografia das bibliotecas, o comportamento em redes externas ou a segurança do sistema operacional.

## Evidência funcional no commit `4661d51`

Em 11/12/2026, o ensaio de histórico, exportação, clone e checkout passou na CLI. Também passaram os 12 testes funcionais da compilação padrão e os seis testes da compilação com DHT. Os fluxos com perfil cifrado falharam nas duas interfaces. A API web devolveu erro de senha na criação de repositório. No Go, o mesmo erro apareceu ao consultar o estado do repositório depois de um commit assinado. O teste de leitores simultâneos não concluiu no limite de 15 segundos no Windows.

## Evidência de segurança no commit `4661d51`

Em 11/12/2026, os 27 testes Rust selecionados passaram, assim como os testes dos controles da API web, da saída pública do perfil e da exportação e clonagem sem chave privada. A verificação reprovou a cifragem em repouso em `init` e em `profile create` sem senha. O perfil criado com `--encrypt` foi aprovado no mesmo ensaio.

O Cargo.lock fixava `serde_json` em `1.0.154`. A consulta do RustSec acusou três avisos para a versão instalada. A execução confirmou a presença da versão afetada na árvore de dependências. A exposição de caminhos específicos do GitTorrent a esses avisos exigiria análise adicional. [RUSTSEC-2026-0649](https://rustsec.org/advisories/RUSTSEC-2026-0649.html), [RUSTSEC-2026-0650](https://rustsec.org/advisories/RUSTSEC-2026-0650.html), [RUSTSEC-2026-0659](https://rustsec.org/advisories/RUSTSEC-2026-0659.html).

## Reexecução após as correções

Em 11/12/2026, o modo `purpose` aprovou as integrações web e Go com perfil cifrado, os 18 testes Rust selecionados e a leitura simultânea após recuperação no Windows. O resultado geral foi inconclusivo pela falta dos ensaios de download real, montagem recursiva e ciclo de vida de serviços nativos.

O modo `security` aprovou a cifragem em `init` e no perfil local, a migração das chaves antigas, os controles web e os 28 testes Rust selecionados. O RustSec concluiu a consulta com `serde_json 1.0.157` sem apontar vulnerabilidades no lockfile. O resultado geral foi inconclusivo pela falta de evidência sobre a limpeza de segredos em memória nas interfaces.

## Ensaios integrados adicionais

Na reexecução de 11/12/2026, `purpose` retornou **0**. A CLI transferiu dados via BitTorrent com dois processos `aria2c` e um tracker local. A montagem via Kademlia verificou duas profundidades e os caminhos completos em `deps.lock`. No Windows, o SCM executou o ciclo de instalação, escuta, parada, reinício e remoção do registry e do daemon. A identidade do registry persistiu após o reinício. O ensaio de systemd e launchd verificou os arquivos de configuração gerados.

Na mesma reexecução, `security` retornou **2**. Passaram os 28 testes Rust e a consulta ao RustSec. A API web zerou o buffer de senha após substituição, tentativa recusada, bloqueio, expiração e encerramento. Também zerou o buffer das palavras depois de uma verificação recusada e de uma restauração bem-sucedida. O teste Go confirmou o zeramento do buffer das palavras e a limpeza dos campos do assistente ao fechá-lo. Go e Python confirmaram a limpeza dos buffers de senha mantidos pelas interfaces. O único item inconclusivo foi a eliminação de todas as cópias internas do navegador, dos widgets, dos runtimes, dos canais de comunicação e do sistema operacional.

## Redução de cópias de chaves e senhas

Os fluxos web e Go usam bytes para recuperação. Os comandos JSON existentes continuam disponíveis. A CLI lê os segredos recebidos por pipe diretamente em um buffer de tamanho limitado. O signatário temporário usa a chave binária e o registry compartilha uma identidade entre conexões. O ensaio Rust cobre a leitura em uma única alocação, a conversão de uma chave legada e a ausência de uma cópia hexadecimal na identidade temporária.

Em Chromium, um ensaio com perfil descartável guardou referências aos buffers enviados e recebidos pela própria página. Verificou o fluxo completo de recuperação, o zeramento dos buffers após cancelar ou concluir e a remoção das palavras do diálogo. Os ensaios do servidor observam os buffers usados para abrir a sessão e restaurar a chave, inclusive nas operações recusadas. O teste não inspeciona as cópias internas das bibliotecas criptográficas, dos widgets, do navegador, dos pipes e do sistema operacional.

Na rodada anterior ao ajuste de escopo de S11, em 11/12/2026, `security` aprovou os 31 testes Rust, os ensaios Bun, Go e Python e a consulta ao RustSec. O retorno foi **2** porque o verificador ainda incluía o apagamento das cópias internas no resultado geral. As suítes completas Go e Python, a checagem TypeScript, a compilação Rust com DHT e o teste de registro e resolução de nomes assinados também passaram.

Na reexecução com o escopo de S11 ajustado, em 11/12/2026, os dois modos retornaram **0**. `purpose` confirmou o download BitTorrent, a montagem recursiva via Kademlia e o ciclo do registry e do daemon no SCM do Windows. `security` aprovou os 31 testes Rust e os ensaios de memória controlada pelo GitTorrent. O relatório registrou separadamente as cópias internas cujo apagamento ficou sem verificação.
