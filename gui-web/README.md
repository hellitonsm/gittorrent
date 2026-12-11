# GitTorrent Web · Bun

Interface web local do GitTorrent, com navegação de repositórios inspirada em plataformas Git para a web. Usa **Bun + TypeScript, HTML e CSS**, sem React e sem dependências de runtime. O servidor executa a mesma CLI Rust usada por `gui-go`.

## Iniciar

Requisitos: Bun 1.3.14+ e o backend Rust compilado. Na raiz do projeto:

```bash
cargo build --features network
cd gui-web
bun install
bun run dev
```

Abra **http://127.0.0.1:4318**. Para executar sem o modo de observação:

```bash
bun start
```

O servidor compila o TypeScript do navegador ao iniciar. No modo `dev`, o bundle é recompilado a cada carregamento da página; recarregue depois de editar a interface. Alterações nos módulos do servidor reiniciam o processo. Reiniciar o servidor encerra o nó e remove as senhas das sessões. As identidades criptografadas precisam ser desbloqueadas novamente.

Opções (executadas dentro de `gui-web`):

```bash
bun server.ts --port 4320 --workspace /caminho/dos/projetos
bun server.ts --backend /caminho/git_torrent
bun server.ts --state-file /caminho/absoluto/repositorios.json
bun server.ts --help
```

O backend é encontrado automaticamente em `target/debug`, `target/release` ou no `PATH`. Sem `--workspace`, a pasta inicial é a raiz deste projeto. Caminhos de pastas e backups são do **computador que executa o servidor**.

## Funcionalidades

- Lista de repositórios persistida, busca e filtros de projetos locais e forks.
- Criação, abertura e remoção da lista, sem apagar arquivos do projeto.
- Navegação por pastas e arquivos do último snapshot; prévia segura e simplificada de `README.md`, sem executar HTML.
- Histórico do grafo (incluindo pais de merges), até 100 commits por consulta.
- Commits assinados, forks de pastas/bundles/endereços P2P e criação de PRs assinados em arquivos novos.
- Identidade compartilhada com a GUI Go: geração e restauração das 24 palavras, cifragem obrigatória por senha, desbloqueio por sessão, recuperação e backup da chave.
- Início e parada de um nó DHT por servidor, saída do processo na aba Atividade e verificação da cadeia pelo backend Rust.
- Layout responsivo, atalhos de busca (`/`) e navegação por teclado.

Os arquivos exibidos pertencem ao **último commit**, não às edições ainda sem commit. Edite os arquivos no disco e use **Fazer commit** para atualizar o snapshot. A interface usa o modelo atual do GitTorrent (HEAD e grafo de commits); o backend não oferece branches Git convencionais. Peers e taxas de transferência não são simulados: o backend ainda não expõe essas métricas.

Se o backend foi compilado sem `--features network`, as operações locais continuam disponíveis; semear e fontes remotas exigem a feature. Criar um PR com rede também tenta publicá-lo; confira o resultado para distinguir um arquivo salvo de uma publicação bem-sucedida.

## Dados locais e sessão

O perfil permanece em `~/.p2pgit/desktop/profile.json`, usando os mecanismos existentes no Rust. A lista de projetos fica em `~/.p2pgit/web/repositories.json`, separada das preferências da GUI Go. Palavras e senhas não são incluídas nessa lista nem no registro de atividade. A senha desbloqueada permanece na memória do servidor, associada à sessão do navegador, por até 12 horas de inatividade; bloquear a identidade também encerra o nó iniciado por essa sessão.

A interface envia senhas e palavras de recuperação em buffers binários. O servidor encaminha os bytes pela entrada padrão da CLI e zera seus buffers temporários. No navegador, o formulário apaga os campos privados ao enviar, e o diálogo remove as palavras e zera o buffer da frase ao fechar. O transporte HTTP e os controles do navegador ainda podem manter cópias internas.

A aplicação escuta exclusivamente em `127.0.0.1`, valida Host e Origin e protege escritas com cookie `HttpOnly`/`SameSite=Strict` e token CSRF. Ela é uma ferramenta local para o usuário da máquina, sem autenticação para hospedagem pública ou uso compartilhado. Não exponha esta porta por proxy ou túnel público.

Na primeira execução, configure a identidade e guarde as palavras antes de salvar a chave. Backups da chave devem usar um nome de arquivo novo, fora dos repositórios. Preserve também os metadados `.p2pgit` dos projetos.

## Validação

```bash
bun run check
bun run build
bun test
```

Os testes de integração usam a CLI Rust real e perfis isolados em pastas temporárias. Verificam identidade criptografada, isolamento de sessões, commits e forks assinados, persistência, validação de cadeia e proteção da API. O binário precisa estar compilado; opcionalmente selecione-o com `GUI_WEB_TEST_BACKEND=/caminho/git_torrent bun test`.

`bun run build` gera `dist/app.js` para verificar o bundle do navegador. O servidor serve HTML/CSS locais e cria seu próprio bundle na inicialização; o diretório `dist` sozinho não contém a aplicação completa.
