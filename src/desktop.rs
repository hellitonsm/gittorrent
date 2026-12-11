use crate::{
    client_download_guard_at, profile::RepositoryKey, save_commit, worktree, write_commit_files,
    Commit, GuardPolicy, RepoIdentity, BINARIES_FILE, DEPS_FILE, IDENTITY_FILE,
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
    let ancestors;
    let mut upstream = None;
    let head: Commit = if path.is_dir() {
        let root = worktree::open_existing_root(path)?.context("Origem ausente")?;
        let _reader_lock = crate::recover_for_readers(&root, path)?;
        let commit = crate::provenance::local_head(&root)?
            .context("A origem precisa ter pelo menos um commit")?;
        if let Some(file) = worktree::read_existing_file(&root, Path::new(IDENTITY_FILE))? {
            let identity: RepoIdentity = serde_json::from_reader(file)?;
            RepoIdentity::verify_address(&identity.onion_like_address)?;
            upstream = Some(identity.onion_like_address.clone());
        }
        ancestors = crate::provenance::load_graph(&root, &commit)?;
        if let Some(address) = &upstream {
            ensure!(crate::provenance::address_key(address)? == commit.author_pubkey,
                "Identidade da origem não corresponde ao autor do HEAD; faça um commit próprio antes de criar outro fork");
        }
        if let Some(origin) = crate::provenance::load_origin(&root)? {
            ensure!(
                commit.origin.as_ref() == Some(&origin),
                "Declaração de origem diverge do HEAD"
            );
        }
        commit
    } else if path.is_file() {
        let bundle = crate::provenance::read_bundle(path)?;
        ancestors = bundle.ancestry;
        bundle.head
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
    let (key, signer) = RepositoryKey::new_with_signer()?;
    let source = base
        .as_ref()
        .map(|base| {
            Ok::<_, anyhow::Error>(crate::provenance::ForkSource {
                address: base.address.clone(),
                commit_hash: base.head.compute_hash()?,
            })
        })
        .transpose()?;
    let origin = crate::provenance::RepositoryOrigin::create(&signer, source)?;
    let initial = if let Some(base) = &base {
        let mut commit = Commit::create_signed(
            &signer,
            Some(base.head.compute_hash()?),
            format!("Fork de {}", base.address),
            base.head.files.clone(),
            base.head.external_binaries.clone(),
            base.head.linked_repos.clone(),
            false,
        )?;
        commit.set_provenance(&signer, origin.clone(), vec![])?;
        let mut ancestry = base.ancestors.clone();
        ancestry.push(base.head.clone());
        crate::provenance::validate_graph(&commit, &ancestry)?;
        Some(commit)
    } else {
        None
    };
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
            crate::write_commit_record(&root, &ancestor, &ancestor.compute_hash()?)?;
        }
        crate::write_commit_record(&root, &base.head, &base.head.compute_hash()?)?;
        if let Some(initial) = initial.as_ref() {
            save_commit(&root, out, initial)?;
        }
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
        Path::new(crate::provenance::ORIGIN_FILE),
        serde_json::to_vec(&origin)?.as_slice(),
    )?;
    worktree::write_file(
        &root,
        Path::new(IDENTITY_FILE),
        serde_json::to_vec_pretty(&key)?.as_slice(),
    )?;
    Ok(())
}
