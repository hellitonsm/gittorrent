use std::path::{Component, Path};

/// Nomes reservados no Windows; não podem ser usados como arquivo ou diretório.
const WINDOWS_RESERVED_NAMES: &[&str] = &[
    "CON", "PRN", "AUX", "NUL", "CONIN$", "CONOUT$", "CLOCK$", "COM0", "COM1", "COM2", "COM3",
    "COM4", "COM5", "COM6", "COM7", "COM8", "COM9", "LPT0", "LPT1", "LPT2", "LPT3", "LPT4", "LPT5",
    "LPT6", "LPT7", "LPT8", "LPT9",
];

/// Caminhos que nunca podem ser criados/sobrescritos a partir de dados assinados
/// por terceiros. A proteção é case-insensitive para funcionar em Windows.
const PROTECTED_COMPONENTS: &[&str] = &[".p2pgit", ".git", ".binary", ".p2pdeps"];

/// Valida um caminho relativo seguro.
///
/// Regras conservadoras (cross-platform):
/// - não vazio, sem NUL;
/// - sem `\` (no Windows é separador; no Unix seria nome ambíguo);
/// - sem `:` (Windows drive/ADS; portabilidade);
/// - sem componente absoluto/raiz/prefixo;
/// - sem `.`/`..`;
/// - sem `.p2pgit`, `.git`, `.binary`, `.p2pdeps`;
/// - sem nomes reservados do Windows (`CON`, `NUL`, `COM1`, ...);
/// - sem nome com trailing `.`/espaço.
pub fn validate_relative_path(relative: &str) -> anyhow::Result<()> {
    if relative.is_empty() {
        anyhow::bail!("caminho relativo vazio não é permitido");
    }
    if relative.contains('\0') {
        anyhow::bail!("caminho contém byte NUL");
    }
    if relative.contains('\\') {
        anyhow::bail!("separador '\\\\' não é permitido; use '/': {relative:?}");
    }
    if relative.contains(':') {
        anyhow::bail!("caminho contém ':' não permitido: {relative:?}");
    }
    if relative.starts_with('/') || relative.starts_with("//") {
        anyhow::bail!("caminho absoluto não é permitido: {relative:?}");
    }
    if relative.ends_with('/') {
        anyhow::bail!("separador final não é permitido: {relative:?}");
    }

    for segment in relative.split('/') {
        if segment.is_empty() {
            anyhow::bail!("componente vazio não é permitido: {relative:?}");
        }
        if segment == "." || segment == ".." {
            anyhow::bail!("componente '.'/'..' não é permitido: {relative:?}");
        }
    }

    let path = Path::new(relative);
    if path.is_absolute() {
        anyhow::bail!("caminho absoluto não é permitido: {relative:?}");
    }

    for component in path.components() {
        match component {
            Component::CurDir => anyhow::bail!("componente '.' não é permitido: {relative:?}"),
            Component::ParentDir => anyhow::bail!("componente '..' não é permitido: {relative:?}"),
            Component::RootDir => anyhow::bail!("componente raiz não é permitido: {relative:?}"),
            Component::Prefix(_) => {
                anyhow::bail!("prefixo de dispositivo não é permitido: {relative:?}")
            }
            Component::Normal(name) => validate_component(name.to_string_lossy().as_ref())?,
        }
    }

    Ok(())
}

fn validate_component(name: &str) -> anyhow::Result<()> {
    if name.is_empty() {
        anyhow::bail!("componente vazio não é permitido");
    }
    if name.ends_with('.') || name.ends_with(' ') {
        anyhow::bail!("componente com trailing '.'/espaço não é permitido: {name:?}");
    }
    if PROTECTED_COMPONENTS
        .iter()
        .any(|p| name.eq_ignore_ascii_case(p))
    {
        anyhow::bail!("componente protegido não pode ser usado: {name}");
    }
    let reserved_key = name
        .trim_end_matches(['.', ' '])
        .split('.')
        .next()
        .unwrap_or(name)
        .to_ascii_uppercase();
    if WINDOWS_RESERVED_NAMES.contains(&reserved_key.as_str()) {
        anyhow::bail!("nome reservado no Windows não é permitido: {name}");
    }
    Ok(())
}

/// Componentes que nunca podem ser destino de escrita recuperável: escrever
/// `.p2pgitignore` a partir de um commit remoto permitiria ao autor mudar
/// quais arquivos locais as varreduras ignoram.
const PROTECTED_OUTPUT_COMPONENTS: &[&str] = &[".p2pgitignore"];

/// Como `validate_relative_path`, mas rejeita destinos de escrita reservados.
pub fn validate_output_relative_path(relative: &str) -> anyhow::Result<()> {
    validate_relative_path(relative)?;
    for component in Path::new(relative).components() {
        if let Component::Normal(name) = component {
            if PROTECTED_OUTPUT_COMPONENTS
                .iter()
                .any(|p| name.to_string_lossy().eq_ignore_ascii_case(p))
            {
                anyhow::bail!(
                    "destino reservado não pode ser sobrescrito: {}",
                    name.to_string_lossy()
                );
            }
        }
    }
    Ok(())
}

/// Rejeita symlink no próprio caminho. `NotFound` é aceito.
pub fn ensure_no_symlink(path: &Path) -> anyhow::Result<()> {
    match path.symlink_metadata() {
        Ok(metadata) if metadata.file_type().is_symlink() => {
            anyhow::bail!("symlink não é permitido: {}", path.display())
        }
        Ok(_) => Ok(()),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(error.into()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_traversal_absolute_and_windows_paths() {
        for bad in [
            "",
            "..",
            ".",
            "a/../b",
            "../x",
            "/etc/passwd",
            "\\etc\\passwd",
            "C:\\Windows\\x",
            "C:x",
            "x\\y",
            "x/y:z",
            ".p2pgit/identity.json",
            ".P2PGIT/identity.json",
            ".git/config",
            "a/.p2pgit/identity.json",
            "CON",
            "con.txt",
            "NUL",
            "COM1",
            "LPT1.txt",
            "x.",
            "x ",
        ] {
            assert!(
                validate_relative_path(bad).is_err(),
                "deveria rejeitar {bad:?}"
            );
        }
    }

    #[test]
    fn accepts_normal_relative_paths() {
        for good in [
            "a.rs",
            "src/main.rs",
            "a/b/c.txt",
            ".p2pgitignore",
            "binário.txt",
        ] {
            assert!(
                validate_relative_path(good).is_ok(),
                "deveria aceitar {good:?}"
            );
        }
    }
}
