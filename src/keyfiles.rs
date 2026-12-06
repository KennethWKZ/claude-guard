//! Key and credential file names, shared by the Read guard (`read`) and the Bash guard (`bash::key_files`), so
//! both refuse the same files.
//!
//! - Key files by name, anywhere: certificate stores and private keys by suffix or prefix (`.pem`, `.key`, `.p12`,
//!   `_deploy_key`, `private_key_*`), ssh's default key names and their variants (`id_rsa`, `id_ed25519-work`;
//!   not `.pub`), and a few machine keys by the end of their path.
//! - Credential files of tools, by their path under a home folder (`HOME_CREDENTIALS`).

use regex::Regex;
use std::sync::LazyLock;

pub(crate) const KEY_SUFFIXES: &[&str] = &[
    ".pem",
    ".key",
    ".p12",
    ".pfx",
    ".jks",
    ".keystore",
    "_deploy_key",
    "_private_key",
];
pub(crate) const KEY_PREFIXES: &[&str] = &["private_key_"];
pub(crate) const KEY_NAMES: &[&str] = &[
    "id_rsa",
    "id_dsa",
    "id_ecdsa",
    "id_ed25519",
    "id_ecdsa_sk",
    "id_ed25519_sk",
    "private_key",
];
pub(crate) const KEY_PATH_ENDINGS: &[&str] = &["/.lima/_config/user", "/_lima/_config/user"];
/// Tools' credential files, relative to the home folder; an entry ending in `/` is a folder of them.
pub(crate) const HOME_CREDENTIALS: &[&str] = &[
    ".npmrc",
    ".yarnrc.yml",
    ".pypirc",
    ".netrc",
    ".git-credentials",
    ".pgpass",
    ".my.cnf",
    ".vault-token",
    ".docker/config.json",
    ".kube/config",
    ".config/gh/hosts.yml",
    ".claude/.credentials.json",
    ".codex/auth.json",
    ".local/share/opencode/auth.json",
    ".graphmind/config.json",
    ".config/stripe/config.toml",
    ".config/auth0/config.json",
    ".config/configstore/firebase-tools.json",
    ".terraform.d/credentials.tfrc.json",
    ".composer/auth.json",
    ".config/composer/auth.json",
    ".cargo/credentials.toml",
    ".cargo/credentials",
    ".gem/credentials",
    ".gnupg/private-keys-v1.d/",
    ".aws/credentials",
    ".config/gcloud/application_default_credentials.json",
    ".config/gcloud/credentials.db",
    ".config/gcloud/access_tokens.db",
    ".config/gcloud/legacy_credentials/",
    ".azure/accessTokens.json",
    ".azure/msal_token_cache.json",
];

static KEY_NAME_PATTERN: LazyLock<Regex> = LazyLock::new(|| {
    // INFALLIBLE: a literal pattern, compiled by the unit tests.
    Regex::new(r"^id_(?:rsa|dsa|ecdsa|ed25519|ecdsa_sk|ed25519_sk)[-_.]").expect("key name regex")
});

/// True if the path names a private key or certificate store by its name (case-insensitive).
pub(crate) fn is_key_file(path: &str) -> bool {
    let path = path.to_lowercase();
    let name = crate::pyfs::basename(&path);
    KEY_SUFFIXES.iter().any(|s| name.ends_with(s))
        || KEY_PREFIXES.iter().any(|p| name.starts_with(p))
        || KEY_NAMES.contains(&name)
        || (KEY_NAME_PATTERN.is_match(name) && !name.ends_with(".pub"))
        || KEY_PATH_ENDINGS.iter().any(|e| path.ends_with(e))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn key_names() {
        for p in [
            "/x/id_rsa",
            "id_ed25519",
            "~/.ssh/id_rsa-work",
            "server.KEY",
            "a/b.pem",
            "c.p12",
            "repo_deploy_key",
            "private_key_1",
            "/Users/_x/.lima/_config/user",
        ] {
            assert!(is_key_file(p), "{p}");
        }
        for p in [
            "id_rsa.pub",
            "id_ed25519-work.pub",
            "cert.crt",
            "x.csr",
            "notes.md",
            "keys",
        ] {
            assert!(!is_key_file(p), "{p}");
        }
    }
}
