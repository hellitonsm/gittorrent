use crate::{
    client_download_guard_at, commit_record_path, profile::RepositoryKey, save_commit, worktree,
    write_commit_files, Commit, GuardPolicy, RepoIdentity, BINARIES_FILE, DEPS_FILE, HEAD_FILE,
    IDENTITY_FILE,
};
use anyhow::{ensure, Context};
use std::{fs, path::Path, process::Command};

pub fn launch() -> anyhow::Result<()> {
    let backend = std::env::current_exe()?;
    let name = if cfg!(windows) {
        "gittorrent-gui.exe"
    } else {
        "gittorrent-gui"
    };
    let gui = backend
        .parent()
        .context("Diretório do executável indisponível")?
        .join(name);
    let status = Command::new(&gui)
        .arg("--backend")
        .arg(&backend)
        .status()
        .with_context(|| format!("Compile a GUI em Go e coloque {} ao lado do backend. Na raiz do projeto: go -C gui-go build -o ../target/debug/gittorrent-gui .", gui.display()))?;
    ensure!(
        status.success(),
        "A interface gráfica Go foi encerrada com erro."
    );
    Ok(())
}

pub struct ForkBase {
    head: Commit,
    ancestors: Vec<Commit>,
    address: String,
}

pub async fn fork_base(source: &str, out: &Path) -> anyhow::Result<ForkBase> {
    ensure!(
        !out.try_exists()?,
        "Escolha um nome de pasta que ainda não exista."
    );
    let path = Path::new(source);
    let mut ancestors = Vec::new();
    let mut upstream = None;
    let head: Commit = if path.is_dir() {
        let hash = fs::read_to_string(path.join(HEAD_FILE))
            .context("A origem precisa ter pelo menos um commit.")?;
        let hash = hash.trim();
        ensure!(
            hash.len() == 64 && hash.bytes().all(|b| b.is_ascii_hexdigit()),
            "HEAD de origem inválido"
        );
        let commit: Commit =
            serde_json::from_slice(&fs::read(path.join(commit_record_path(hash)))?)?;
        ensure!(
            commit.compute_hash() == hash,
            "Commit de origem diverge do HEAD"
        );
        let root = worktree::open_existing_root(path)?.context("Origem ausente")?;
        if let Some(file) = worktree::read_existing_file(&root, Path::new(IDENTITY_FILE))? {
            let identity: RepoIdentity = serde_json::from_reader(file)?;
            RepoIdentity::verify_address(&identity.onion_like_address)?;
            upstream = Some(identity.onion_like_address.clone());
        }
        let mut parent = commit.parent_hash.clone();
        let mut visited = std::collections::HashSet::new();
        while let Some(hash) = parent {
            ensure!(
                hash.len() == 64
                    && hash.bytes().all(|b| b.is_ascii_hexdigit())
                    && visited.insert(hash.clone()),
                "Histórico de origem inválido"
            );
            let Some(file) = worktree::read_existing_file(&root, &commit_record_path(&hash))?
            else {
                break;
            };
            let ancestor: Commit = serde_json::from_reader(file)?;
            ensure!(
                ancestor.compute_hash() == hash,
                "Hash de ancestral inválido"
            );
            client_download_guard_at(&ancestor, GuardPolicy::DenyAll, out)?;
            parent = ancestor.parent_hash.clone();
            ancestors.push(ancestor);
        }
        commit
    } else if path.is_file() {
        serde_json::from_slice(&fs::read(path)?)?
    } else {
        #[cfg(feature = "network")]
        {
            let fetched = crate::p2p::fetch_commit(
                source,
                &crate::p2p::default_bootstrap(),
                &[],
                GuardPolicy::DenyAll,
            )
            .await?;
            ancestors = fetched.chain;
            upstream = Some(fetched.address);
            fetched.head
        }
        #[cfg(not(feature = "network"))]
        anyhow::bail!("Selecione uma pasta ou arquivo de commit existente. Para usar um endereço P2P, compile com --features network.");
    };
    client_download_guard_at(&head, GuardPolicy::DenyAll, out)?;
    let bytes: [u8; 32] = hex::decode(&head.author_pubkey)?
        .try_into()
        .map_err(|_| anyhow::anyhow!("Autor inválido"))?;
    let address =
        RepoIdentity::derive_tor_address(&ed25519_dalek::VerifyingKey::from_bytes(&bytes)?);
    Ok(ForkBase {
        head,
        ancestors,
        address: upstream.unwrap_or(address),
    })
}

pub fn create_repository(out: &Path, base: Option<ForkBase>) -> anyhow::Result<()> {
    let key = RepositoryKey::new()?;
    // Exclusive creation prevents a fork from overwriting a user's files.
    fs::create_dir(out).with_context(|| {
        format!(
            "Não foi possível criar {}. Escolha uma pasta nova.",
            out.display()
        )
    })?;
    let root = worktree::open_root(out)?;
    let (mut binaries, mut deps) = (Vec::new(), Vec::new());
    if let Some(base) = base {
        write_commit_files(&root, &base.head)?;
        for ancestor in base.ancestors {
            crate::write_commit_record(&root, &ancestor, &ancestor.compute_hash())?;
        }
        save_commit(&root, &base.head)?;
        worktree::write_file(
            &root,
            Path::new(".p2pgit/upstream"),
            base.address.as_bytes(),
        )?;
        binaries = base.head.external_binaries;
        deps = base.head.linked_repos;
    }
    worktree::write_file(
        &root,
        Path::new(BINARIES_FILE),
        serde_json::to_vec_pretty(&binaries)?.as_slice(),
    )?;
    worktree::write_file(
        &root,
        Path::new(DEPS_FILE),
        serde_json::to_vec_pretty(&deps)?.as_slice(),
    )?;
    worktree::write_file(
        &root,
        Path::new(IDENTITY_FILE),
        serde_json::to_vec_pretty(&key)?.as_slice(),
    )?;
    Ok(())
}
