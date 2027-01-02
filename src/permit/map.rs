//! The environment map for `claude-guard permit`: `environments.toml` plus an optional `environments.local.toml`
//! next to it. Read with a strict subset of TOML (the shapes the schema uses, nothing else), validated whole: any
//! error turns the handler off.

use std::path::Path;

pub const SCHEMA: i64 = 1;
const MAX_BYTES: u64 = 1_000_000;
const MAX_ALTERNATIVES: usize = 256;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Env {
    Nonprod,
    Prod,
    Shared,
}

impl Env {
    pub fn name(self) -> &'static str {
        match self {
            Env::Nonprod => "nonprod",
            Env::Prod => "prod",
            Env::Shared => "shared",
        }
    }
}

#[derive(Debug, Clone)]
pub struct StackRule {
    pub repo: String,
    pub env: Env,
    /// Where the rule came from, for logs: `environments.toml stacks[2] stacks/staging/**`.
    pub label: String,
    glob: Glob,
}

#[derive(Debug, Clone)]
pub struct ScriptRule {
    pub repo: String,
    pub path: String,
    pub arg: usize,
    pub label: String,
    nonprod: Vec<Glob>,
}

impl ScriptRule {
    pub fn nonprod_arg(&self, arg: &str) -> bool {
        self.nonprod.iter().any(|g| g.matches(arg))
    }
}

/// What runs without a prompt in the GitHub repositories `repo` names (`owner/repo`, or `owner/*` for all of an owner's).
#[derive(Debug, Clone)]
pub struct GithubRule {
    pub repo: String,
    pub allow: Vec<super::github::Action>,
    /// The part of `allow` a subagent gets too.
    pub subagents: Vec<super::github::Action>,
    pub label: String,
    ask_branches: Vec<Glob>,
    workflows: Vec<Glob>,
}

impl GithubRule {
    pub fn asks_for(&self, branch: &str) -> bool {
        self.ask_branches.iter().any(|g| g.matches(branch))
    }

    pub fn runs(&self, workflow: &str) -> bool {
        self.workflows.iter().any(|g| g.matches(workflow))
    }
}

/// A package.json script that deploys a non-prod stage, and what must hold for it to run without a prompt.
#[derive(Debug, Clone)]
pub struct DeployRule {
    pub repo: String,
    pub script: String,
    pub aws_profile: String,
    /// The only region the command may name; without one it may name none.
    pub aws_region: Option<String>,
    /// The branch on origin whose newest commit the checkout must hold.
    pub up_to_date_with: String,
    /// The exact text of the script and of every script it runs.
    pub runs: Vec<String>,
    pub label: String,
}

/// Which merged branches of the repositories `repo` names (`owner/repo`, or `owner/*`) may be deleted on GitHub without a
/// prompt.
#[derive(Debug, Clone)]
pub struct BranchDeleteRule {
    pub repo: String,
    /// One of these must hold every commit of the branch.
    pub merged_into: Vec<String>,
    /// Branches that always ask.
    pub keep: Vec<Glob>,
    pub subagents: bool,
    pub label: String,
}

/// `[temp_deps]`: the temp folders dependencies may go in (`*` stands for one name), and whether another one
/// is blocked or only logged.
#[derive(Debug, Clone)]
pub struct TempDeps {
    pub block: bool,
    pub folders: Vec<String>,
}

impl TempDeps {
    /// `real`: an absolute folder, links followed.
    pub fn allows(&self, real: &str) -> bool {
        self.folders.iter().any(|f| {
            let fixed = f.split("/*").next().unwrap_or_default();
            let Ok(root) = crate::pyfs::realpath(fixed) else {
                return false;
            };
            let want = format!("{root}{}", &f[fixed.len()..]);
            let (want, got) = (want.split('/'), real.split('/'));
            want.clone().count() == got.clone().count()
                && want.zip(got).all(|(w, g)| w == "*" || w == g)
        })
    }
}

/// `[public_text]`: the check for text posted in public, and the repositories (`owner/repo`, `owner/*`) that aren't.
#[derive(Debug, Clone)]
pub struct PublicText {
    pub check: String,
    pub private: Vec<String>,
}

/// Whether `rule` (`owner/repo`, or `owner/*`) names the repository `slug`.
pub fn names(rule: &str, slug: &str) -> bool {
    match rule.strip_suffix("/*") {
        Some(owner) => slug
            .split_once('/')
            .is_some_and(|(o, _)| o.eq_ignore_ascii_case(owner)),
        None => rule.eq_ignore_ascii_case(slug),
    }
}

#[derive(Debug, Clone)]
pub struct Map {
    pub enabled: bool,
    pub stacks: Vec<StackRule>,
    pub scripts: Vec<ScriptRule>,
    pub stages: Vec<String>,
    /// EC2 instances whose read-only SSM commands are approved: only ever from the local file.
    pub ssm_read: Vec<String>,
    /// GitHub writes that don't ask, the first match for a repository counting: only ever from the local file.
    pub github: Vec<GithubRule>,
    /// SSH aliases of github.com (`Host` entries in ~/.ssh/config): only ever from the local file.
    pub github_hosts: Vec<String>,
    pub public: Option<PublicText>,
    pub temp_deps: Option<Box<TempDeps>>,
    /// Deploy scripts that don't ask: only ever from the local file.
    pub deploys: Box<[DeployRule]>,
    /// Deletes of merged branches that don't ask, the first match counting: only ever from the local file.
    pub branch_deletes: Box<[BranchDeleteRule]>,
}

#[derive(Debug)]
pub enum Load {
    Missing,
    Invalid(String),
    Ready(Box<Map>),
}

fn repo_matches(rule: &str, slug: &str) -> bool {
    rule == "*" || rule.eq_ignore_ascii_case(slug)
}

impl Map {
    /// The first stack rule for `slug` whose glob matches `rel` (a path relative to the git top level).
    pub fn stack(&self, slug: &str, rel: &str) -> Option<&StackRule> {
        self.stacks
            .iter()
            .find(|r| repo_matches(&r.repo, slug) && r.glob.matches(rel))
    }

    pub fn github(&self, slug: &str) -> Option<&GithubRule> {
        self.github.iter().find(|r| names(&r.repo, slug))
    }

    pub fn branch_delete(&self, slug: &str) -> Option<&BranchDeleteRule> {
        self.branch_deletes.iter().find(|r| names(&r.repo, slug))
    }

    pub fn deploy(&self, slug: &str, script: &str) -> Option<&DeployRule> {
        self.deploys
            .iter()
            .find(|r| r.script == script && repo_matches(&r.repo, slug))
    }

    pub fn script(&self, slug: &str, rel: &str) -> Option<&ScriptRule> {
        self.scripts
            .iter()
            .find(|r| repo_matches(&r.repo, slug) && r.path == rel)
    }
}

/// `environments.local.toml` next to `environments.toml` (any `<name>.toml` gives `<name>.local.toml`).
pub fn local_path(map: &str) -> String {
    match map.strip_suffix(".toml") {
        Some(stem) => format!("{stem}.local.toml"),
        None => format!("{map}.local.toml"),
    }
}

fn read(path: &str) -> Result<Option<String>, String> {
    let p = Path::new(path);
    match std::fs::metadata(p) {
        Err(e) if e.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(format!("{path}: {e}")),
        Ok(m) if m.len() > MAX_BYTES => return Err(format!("{path}: over {MAX_BYTES} bytes")),
        Ok(_) => {}
    }
    std::fs::read_to_string(p)
        .map(Some)
        .map_err(|e| format!("{path}: {e}"))
}

/// The map at `path` and its local file. A missing map is `Missing` even when a local file exists.
pub fn load(path: &str) -> Load {
    let team = match read(path) {
        Ok(None) => return Load::Missing,
        Ok(Some(t)) => t,
        Err(e) => return Load::Invalid(e),
    };
    let local_file = local_path(path);
    let local = match read(&local_file) {
        Ok(l) => l,
        Err(e) => return Load::Invalid(e),
    };
    match build(&team, local.as_deref()) {
        Ok(m) => Load::Ready(Box::new(m)),
        Err((which, e)) => {
            let name = if which { &local_file } else { path };
            Load::Invalid(format!("{name}: {e}"))
        }
    }
}

struct Part {
    enabled: Option<bool>,
    stacks: Vec<StackRule>,
    scripts: Vec<ScriptRule>,
    stages: Vec<String>,
    ssm_read: Vec<String>,
    github: Vec<GithubRule>,
    github_hosts: Vec<String>,
    public: Option<PublicText>,
    temp_deps: Option<Box<TempDeps>>,
    deploys: Vec<DeployRule>,
    branch_deletes: Vec<BranchDeleteRule>,
}

/// The team map and the local file merged. The local file only adds: its `prod` and `shared` stack rules go before
/// the team's (they can only tighten), its `nonprod` rules and scripts after (a team rule for the same path wins).
/// Err's bool is true when the local file is at fault.
pub fn build(team: &str, local: Option<&str>) -> Result<Map, (bool, String)> {
    let t = part(team, "environments.toml", false).map_err(|e| (false, e))?;
    let mut map = Map {
        enabled: t.enabled.unwrap_or(true),
        stacks: t.stacks,
        scripts: t.scripts,
        stages: t.stages,
        ssm_read: Vec::new(),
        github: Vec::new(),
        github_hosts: Vec::new(),
        public: None,
        temp_deps: None,
        deploys: Box::default(),
        branch_deletes: Box::default(),
    };
    if let Some(local) = local {
        let l = part(local, "environments.local.toml", true).map_err(|e| (true, e))?;
        let (tight, loose): (Vec<_>, Vec<_>) =
            l.stacks.into_iter().partition(|r| r.env != Env::Nonprod);
        map.stacks = tight.into_iter().chain(map.stacks).chain(loose).collect();
        map.scripts.extend(l.scripts);
        map.ssm_read = l.ssm_read;
        map.github = l.github;
        map.github_hosts = l.github_hosts;
        map.public = l.public;
        map.temp_deps = l.temp_deps;
        map.deploys = l.deploys.into();
        map.branch_deletes = l.branch_deletes.into();
        for s in l.stages {
            if !map.stages.contains(&s) {
                map.stages.push(s);
            }
        }
    }
    Ok(map)
}

fn part(text: &str, file: &str, local: bool) -> Result<Part, String> {
    let doc = parse(text)?;
    let mut p = Part {
        enabled: None,
        stacks: Vec::new(),
        scripts: Vec::new(),
        stages: Vec::new(),
        ssm_read: Vec::new(),
        github: Vec::new(),
        github_hosts: Vec::new(),
        public: None,
        temp_deps: None,
        deploys: Vec::new(),
        branch_deletes: Vec::new(),
    };
    let mut schema = None;
    for (k, v) in &doc.root {
        match (k.as_str(), v) {
            ("schema", Value::Int(n)) => schema = Some(*n),
            ("enabled", Value::Bool(_)) if local => {
                return Err("enabled can only be set in the team map".into());
            }
            ("enabled", Value::Bool(b)) => p.enabled = Some(*b),
            ("schema" | "enabled", _) => return Err(format!("{k} has the wrong type")),
            _ => return Err(format!("unknown key {k}")),
        }
    }
    match schema {
        Some(SCHEMA) => {}
        None if local => {}
        None => return Err("schema is missing".into()),
        Some(n) => {
            return Err(format!(
                "schema {n} is not supported (this build reads {SCHEMA})"
            ));
        }
    }
    for (name, table) in &doc.tables {
        if name == "ssm" {
            p.ssm_read = ssm_read(table, local)?;
            continue;
        }
        if name == "public_text" {
            if !local {
                return Err("[public_text] can only be set in environments.local.toml".into());
            }
            only_keys(table, &["check", "private"])?;
            let check = get_str(table, "check")?.ok_or("public_text.check is missing")?;
            if !(check.starts_with('/') || check.starts_with("~/")) {
                return Err("public_text.check must be an absolute path or start with ~/".into());
            }
            let private = match table.iter().find(|(k, _)| k == "private") {
                Some((_, v)) => strings(v, "public_text.private")?,
                None => Vec::new(),
            };
            for r in &private {
                check_repo(&r.replace("/*", "/any"))?;
            }
            p.public = Some(PublicText {
                check: check.to_string(),
                private,
            });
            continue;
        }
        if name == "temp_deps" {
            if !local {
                return Err("[temp_deps] can only be set in environments.local.toml".into());
            }
            p.temp_deps = Some(Box::new(temp_deps(table)?));
            continue;
        }
        if name == "github_ssh" {
            if !local {
                return Err("[github_ssh] can only be set in environments.local.toml".into());
            }
            only_keys(table, &["hosts"])?;
            for (_, v) in table {
                p.github_hosts = strings(v, "github_ssh.hosts")?;
            }
            continue;
        }
        if name != "serverless" {
            return Err(format!("unknown table [{name}]"));
        }
        for (k, v) in table {
            match k.as_str() {
                "nonprod_stages" => {
                    for s in strings(v, "serverless.nonprod_stages")? {
                        let ok = !s.is_empty()
                            && s.chars()
                                .all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_');
                        if !ok {
                            return Err(format!("serverless.nonprod_stages: bad stage {s:?}"));
                        }
                        if prod_word(&s) {
                            return Err(format!("serverless.nonprod_stages: {s} names prod"));
                        }
                        if !p.stages.contains(&s) {
                            p.stages.push(s);
                        }
                    }
                }
                _ => return Err(format!("unknown key serverless.{k}")),
            }
        }
    }
    for (name, tables) in &doc.arrays {
        match name.as_str() {
            "stacks" => {
                for (i, t) in tables.iter().enumerate() {
                    p.stacks
                        .push(stack_rule(t).map_err(|e| format!("stacks[{}]: {e}", i + 1))?);
                    let n = p.stacks.len();
                    let path = &p.stacks[n - 1].label;
                    p.stacks[n - 1].label = format!("{file} stacks[{}] {path}", i + 1);
                }
            }
            "scripts" => {
                for (i, t) in tables.iter().enumerate() {
                    p.scripts
                        .push(script_rule(t).map_err(|e| format!("scripts[{}]: {e}", i + 1))?);
                    let n = p.scripts.len();
                    let path = &p.scripts[n - 1].path;
                    p.scripts[n - 1].label = format!("{file} scripts[{}] {path}", i + 1);
                }
            }
            "github" if !local => {
                return Err("[[github]] can only be set in environments.local.toml".into());
            }
            "github" => {
                for (i, t) in tables.iter().enumerate() {
                    let mut r = github_rule(t).map_err(|e| format!("github[{}]: {e}", i + 1))?;
                    r.label = format!("{file} github[{}] {}", i + 1, r.repo);
                    p.github.push(r);
                }
            }
            "branch_delete" if !local => {
                return Err("[[branch_delete]] can only be set in environments.local.toml".into());
            }
            "branch_delete" => {
                for (i, t) in tables.iter().enumerate() {
                    let mut r = branch_delete_rule(t)
                        .map_err(|e| format!("branch_delete[{}]: {e}", i + 1))?;
                    r.label = format!("{file} branch_delete[{}] {}", i + 1, r.repo);
                    p.branch_deletes.push(r);
                }
            }
            "deploy_script" if !local => {
                return Err("[[deploy_script]] can only be set in environments.local.toml".into());
            }
            "deploy_script" => {
                for (i, t) in tables.iter().enumerate() {
                    let mut r =
                        deploy_rule(t).map_err(|e| format!("deploy_script[{}]: {e}", i + 1))?;
                    if p.deploys
                        .iter()
                        .any(|d| d.script == r.script && d.repo.eq_ignore_ascii_case(&r.repo))
                    {
                        return Err(format!("deploy_script[{}]: {} twice", i + 1, r.script));
                    }
                    r.label = format!("{file} deploy_script[{}]", i + 1);
                    p.deploys.push(r);
                }
            }
            _ => return Err(format!("unknown table [[{name}]]")),
        }
    }
    Ok(p)
}

fn ssm_read(table: &Table, local: bool) -> Result<Vec<String>, String> {
    if !local {
        return Err("[ssm] can only be set in environments.local.toml".into());
    }
    only_keys(table, &["read_only_instances"])?;
    let mut ids = Vec::new();
    for (_, v) in table {
        ids = strings(v, "ssm.read_only_instances")?;
    }
    let is_id = |s: &String| {
        s.strip_prefix("i-").is_some_and(|h| {
            matches!(h.len(), 8 | 17) && h.chars().all(|c| matches!(c, '0'..='9' | 'a'..='f'))
        })
    };
    match ids.iter().find(|i| !is_id(i)) {
        Some(i) => Err(format!(
            "ssm.read_only_instances: {i:?} isn't an instance id"
        )),
        None => Ok(ids),
    }
}

/// `prod` or `production` as a whole word (split at anything but letters and digits), any case.
pub fn prod_word(text: &str) -> bool {
    text.split(|c: char| !c.is_ascii_alphanumeric())
        .any(|w| w.eq_ignore_ascii_case("prod") || w.eq_ignore_ascii_case("production"))
}

fn temp_deps(table: &Table) -> Result<TempDeps, String> {
    only_keys(table, &["mode", "folders"])?;
    let block = match get_str(table, "mode")? {
        None | Some("log") => false,
        Some("block") => true,
        Some(_) => return Err("temp_deps.mode must be \"log\" or \"block\"".into()),
    };
    let folders = match table.iter().find(|(k, _)| k == "folders") {
        Some((_, v)) => strings(v, "temp_deps.folders")?,
        None => Vec::new(),
    };
    let fits = |f: &String| {
        f.starts_with('/')
            && f[1..].split('/').all(|c| {
                !matches!(c, "" | "." | "..") && (c == "*" || !c.contains(['*', '?', '[', '{']))
            })
    };
    if folders.is_empty() || !folders.iter().all(fits) {
        return Err(
            "temp_deps.folders must list absolute folders, with * only for one whole name".into(),
        );
    }
    Ok(TempDeps { block, folders })
}

fn strings(v: &Value, what: &str) -> Result<Vec<String>, String> {
    let Value::Arr(items) = v else {
        return Err(format!("{what} must be a list of strings"));
    };
    items
        .iter()
        .map(|i| match i {
            Value::Str(s) => Ok(s.clone()),
            _ => Err(format!("{what} must be a list of strings")),
        })
        .collect()
}

fn get_str<'a>(t: &'a Table, k: &str) -> Result<Option<&'a str>, String> {
    match t.iter().find(|(key, _)| key == k) {
        None => Ok(None),
        Some((_, Value::Str(s))) => Ok(Some(s)),
        Some(_) => Err(format!("{k} must be a string")),
    }
}

fn only_keys(t: &Table, allowed: &[&str]) -> Result<(), String> {
    match t.iter().find(|(k, _)| !allowed.contains(&k.as_str())) {
        Some((k, _)) => Err(format!("unknown key {k}")),
        None => Ok(()),
    }
}

fn check_repo(repo: &str) -> Result<(), String> {
    if repo == "*" {
        return Ok(());
    }
    let segs: Vec<&str> = repo.split('/').collect();
    let ok = segs.len() >= 2
        && segs.iter().all(|s| {
            !s.is_empty()
                && *s != "."
                && *s != ".."
                && s.chars()
                    .all(|c| c.is_ascii_alphanumeric() || "-_.".contains(c))
        });
    if ok {
        Ok(())
    } else {
        Err(format!("repo {repo:?} is not \"*\" or owner/repo"))
    }
}

fn stack_rule(t: &Table) -> Result<StackRule, String> {
    only_keys(t, &["repo", "path", "env"])?;
    let repo = get_str(t, "repo")?.ok_or("repo is missing")?;
    check_repo(repo)?;
    let path = get_str(t, "path")?.ok_or("path is missing")?;
    let glob = Glob::new(path)?;
    let env = match get_str(t, "env")?.ok_or("env is missing")? {
        "nonprod" => Env::Nonprod,
        "prod" => Env::Prod,
        "shared" => Env::Shared,
        other => return Err(format!("env {other:?} is not nonprod, prod or shared")),
    };
    Ok(StackRule {
        repo: repo.to_string(),
        env,
        label: path.to_string(),
        glob,
    })
}

fn github_rule(t: &Table) -> Result<GithubRule, String> {
    only_keys(
        t,
        &["repo", "allow", "subagents", "ask_branches", "workflows"],
    )?;
    let repo = get_str(t, "repo")?.ok_or("repo is missing")?;
    check_repo(&repo.replace("/*", "/any"))?;
    if repo == "*" || repo.matches('/').count() != 1 {
        return Err(format!("repo {repo:?} is not owner/repo or owner/*"));
    }
    let list = |k: &str| match t.iter().find(|(key, _)| key == k) {
        Some((_, v)) => strings(v, k),
        None => Ok(Vec::new()),
    };
    let globs =
        |k: &str| -> Result<Vec<Glob>, String> { list(k)?.iter().map(|g| Glob::new(g)).collect() };
    if !t.iter().any(|(k, _)| k == "allow") {
        return Err("allow is missing (an empty list keeps every prompt)".into());
    }
    use super::github::Action;
    let actions = |k: &str| -> Result<Vec<Action>, String> {
        list(k)?
            .iter()
            .map(|a| {
                Action::parse(a)
                    .ok_or_else(|| format!("{k}: {a:?} is not {}", super::github::ACTIONS))
            })
            .collect()
    };
    let allow = actions("allow")?;
    let subagents = actions("subagents")?;
    if subagents.contains(&Action::Merge) {
        return Err("subagents: merge is never a subagent's".into());
    }
    if subagents.iter().any(|a| !allow.contains(a)) {
        return Err("subagents: it must also be in allow".into());
    }
    Ok(GithubRule {
        repo: repo.to_string(),
        allow,
        subagents,
        label: String::new(),
        ask_branches: globs("ask_branches")?,
        workflows: globs("workflows")?,
    })
}

fn branch_delete_rule(t: &Table) -> Result<BranchDeleteRule, String> {
    only_keys(t, &["repo", "merged_into", "keep", "subagents"])?;
    let repo = get_str(t, "repo")?.ok_or("repo is missing")?;
    check_repo(&repo.replace("/*", "/any"))?;
    if repo == "*" || repo.matches('/').count() != 1 {
        return Err(format!("repo {repo:?} is not owner/repo or owner/*"));
    }
    let value = |k: &str| t.iter().find(|(key, _)| key == k).map(|(_, v)| v);
    let merged_into = strings(
        value("merged_into").ok_or("merged_into is missing")?,
        "merged_into",
    )?;
    let plain = |b: &String| {
        !b.is_empty()
            && !b.starts_with(['-', '/', '.'])
            && !b.starts_with("refs/")
            && b.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_./".contains(c))
    };
    if merged_into.is_empty() || !merged_into.iter().all(plain) {
        return Err("merged_into must list branch names".into());
    }
    let keep = match value("keep") {
        Some(v) => strings(v, "keep")?,
        None => Vec::new(),
    };
    Ok(BranchDeleteRule {
        repo: repo.to_string(),
        merged_into,
        keep: keep
            .iter()
            .map(|g| Glob::new(g))
            .collect::<Result<Vec<_>, _>>()?,
        subagents: match value("subagents") {
            None => false,
            Some(Value::Bool(b)) => *b,
            Some(_) => return Err("subagents must be true or false".into()),
        },
        label: String::new(),
    })
}

fn deploy_rule(t: &Table) -> Result<DeployRule, String> {
    only_keys(
        t,
        &[
            "repo",
            "script",
            "aws_profile",
            "aws_region",
            "up_to_date_with",
            "runs",
        ],
    )?;
    // Every key but the region is required: each one is a condition.
    let need = |k: &str| -> Result<String, String> {
        let v = get_str(t, k)?.ok_or_else(|| format!("{k} is missing"))?;
        let plain = !v.is_empty()
            && !v.starts_with('-')
            && v.chars()
                .all(|c| c.is_ascii_alphanumeric() || "-_.:/@+".contains(c));
        if !plain {
            return Err(format!("{k} {v:?} isn't a plain name"));
        }
        Ok(v.to_string())
    };
    let repo = need("repo")?;
    check_repo(&repo)?;
    let runs = match t.iter().find(|(k, _)| k == "runs") {
        Some((_, v)) => strings(v, "runs")?,
        None => return Err("runs is missing".into()),
    };
    if runs.is_empty() || runs.iter().any(|r| r.trim().is_empty()) {
        return Err("runs must list the text of the script and of every script it runs".into());
    }
    // `run-s "build:*"` starts scripts the text doesn't name.
    if let Some(r) = runs.iter().find(|r| r.contains('*')) {
        return Err(format!("runs: {r:?} has a pattern; name each script"));
    }
    let rule = DeployRule {
        repo,
        script: need("script")?,
        aws_profile: need("aws_profile")?,
        aws_region: match t.iter().any(|(k, _)| k == "aws_region") {
            true => Some(need("aws_region")?),
            false => None,
        },
        up_to_date_with: need("up_to_date_with")?,
        runs,
        label: String::new(),
    };
    let texts = rule.runs.iter().chain([&rule.script, &rule.aws_profile]);
    if let Some(t) = texts.into_iter().find(|t| prod_word(t)) {
        return Err(format!("{t:?} names prod"));
    }
    Ok(rule)
}

fn script_rule(t: &Table) -> Result<ScriptRule, String> {
    only_keys(t, &["repo", "path", "arg", "nonprod"])?;
    let repo = get_str(t, "repo")?.unwrap_or("*");
    check_repo(repo)?;
    let path = get_str(t, "path")?.ok_or("path is missing")?;
    let plain = !path.is_empty()
        && !path.starts_with('/')
        && path
            .split('/')
            .all(|s| !s.is_empty() && s != "." && s != "..")
        && !path.contains(['*', '?', '[', ']', '{', '}', '\\']);
    if !plain {
        return Err(format!(
            "path {path:?} must be a plain path relative to the top level"
        ));
    }
    let arg = match t.iter().find(|(k, _)| k == "arg") {
        Some((_, Value::Int(n))) if (1..=32).contains(n) => *n as usize,
        Some(_) => return Err("arg must be a whole number from 1 to 32".into()),
        None => return Err("arg is missing".into()),
    };
    let v = t
        .iter()
        .find(|(k, _)| k == "nonprod")
        .map(|(_, v)| v)
        .ok_or("nonprod is missing")?;
    let pats = strings(v, "nonprod")?;
    if pats.is_empty() {
        return Err("nonprod is empty".into());
    }
    let nonprod = pats
        .iter()
        .map(|p| Glob::new(p))
        .collect::<Result<Vec<_>, _>>()?;
    Ok(ScriptRule {
        repo: repo.to_string(),
        path: path.to_string(),
        arg,
        label: String::new(),
        nonprod,
    })
}

// ---------------------------------------------------------------------------------------------------------------
// Globs: `*`, `?` and `[...]` within one path segment, `**` as a whole segment for zero or more segments, and
// `{a,b}` alternatives (not nested).

#[derive(Debug, Clone)]
enum Tok {
    Lit(char),
    Star,
    One,
    Class(bool, Vec<(char, char)>),
}

#[derive(Debug, Clone)]
enum Seg {
    Any,
    Pat(Vec<Tok>),
}

#[derive(Debug, Clone)]
pub struct Glob {
    alts: Vec<Vec<Seg>>,
}

fn expand_braces(p: &str, out: &mut Vec<String>) -> Result<(), String> {
    let Some(open) = p.find('{') else {
        if p.contains('}') {
            return Err(format!("unbalanced }} in {p:?}"));
        }
        out.push(p.to_string());
        return Ok(());
    };
    let close = p[open..]
        .find('}')
        .map(|i| open + i)
        .ok_or_else(|| format!("unbalanced {{ in {p:?}"))?;
    let inner = &p[open + 1..close];
    if inner.contains('{') {
        return Err(format!("nested {{ in {p:?}"));
    }
    if p[..open].contains('}') {
        return Err(format!("unbalanced }} in {p:?}"));
    }
    for alt in inner.split(',') {
        expand_braces(&format!("{}{alt}{}", &p[..open], &p[close + 1..]), out)?;
        if out.len() > MAX_ALTERNATIVES {
            return Err(format!("too many alternatives in {p:?}"));
        }
    }
    Ok(())
}

fn parse_seg(s: &str, whole: &str) -> Result<Seg, String> {
    if s == "**" {
        return Ok(Seg::Any);
    }
    if s.contains("**") {
        return Err(format!("** must be a whole path segment in {whole:?}"));
    }
    let c: Vec<char> = s.chars().collect();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < c.len() {
        match c[i] {
            '*' => toks.push(Tok::Star),
            '?' => toks.push(Tok::One),
            '\\' => {
                i += 1;
                let ch = *c
                    .get(i)
                    .ok_or_else(|| format!("trailing \\ in {whole:?}"))?;
                toks.push(Tok::Lit(ch));
            }
            '[' => {
                let mut j = i + 1;
                let neg = matches!(c.get(j), Some('!' | '^'));
                if neg {
                    j += 1;
                }
                let mut items = Vec::new();
                loop {
                    let ch = *c.get(j).ok_or_else(|| format!("unclosed [ in {whole:?}"))?;
                    if ch == ']' && !items.is_empty() {
                        break;
                    }
                    if c.get(j + 1) == Some(&'-') && c.get(j + 2).is_some_and(|&e| e != ']') {
                        let hi = c[j + 2];
                        if hi < ch {
                            return Err(format!("bad range in {whole:?}"));
                        }
                        items.push((ch, hi));
                        j += 3;
                    } else {
                        items.push((ch, ch));
                        j += 1;
                    }
                }
                toks.push(Tok::Class(neg, items));
                i = j;
            }
            ']' => return Err(format!("unbalanced ] in {whole:?}")),
            ch => toks.push(Tok::Lit(ch)),
        }
        i += 1;
    }
    Ok(Seg::Pat(toks))
}

fn seg_match(t: &[Tok], s: &[char]) -> bool {
    match t.first() {
        None => s.is_empty(),
        Some(Tok::Star) => (0..=s.len()).any(|k| seg_match(&t[1..], &s[k..])),
        Some(tok) => {
            let Some(&ch) = s.first() else { return false };
            let ok = match tok {
                Tok::Lit(l) => *l == ch,
                Tok::One => true,
                Tok::Class(neg, items) => items.iter().any(|&(a, b)| a <= ch && ch <= b) != *neg,
                Tok::Star => unreachable!("handled above"),
            };
            ok && seg_match(&t[1..], &s[1..])
        }
    }
}

fn path_match(segs: &[Seg], parts: &[&str]) -> bool {
    match segs.first() {
        None => parts.is_empty(),
        Some(Seg::Any) => (0..=parts.len()).any(|k| path_match(&segs[1..], &parts[k..])),
        Some(Seg::Pat(t)) => {
            !parts.is_empty()
                && seg_match(t, &parts[0].chars().collect::<Vec<_>>())
                && path_match(&segs[1..], &parts[1..])
        }
    }
}

impl Glob {
    pub fn new(pattern: &str) -> Result<Glob, String> {
        let mut alts = Vec::new();
        expand_braces(pattern, &mut alts)?;
        let mut out = Vec::new();
        for a in alts {
            if a.is_empty() || a.starts_with('/') || a.ends_with('/') {
                return Err(format!(
                    "{pattern:?} must be a relative path pattern (no leading or trailing /)"
                ));
            }
            let mut segs = Vec::new();
            for s in a.split('/') {
                if s.is_empty() || s == "." || s == ".." {
                    return Err(format!("{pattern:?} has an empty, . or .. segment"));
                }
                segs.push(parse_seg(s, pattern)?);
            }
            out.push(segs);
        }
        Ok(Glob { alts: out })
    }

    /// `path` relative, segments split at `/`; the empty string is the top level itself (matched only by `**`).
    pub fn matches(&self, path: &str) -> bool {
        let parts: Vec<&str> = if path.is_empty() {
            Vec::new()
        } else {
            path.split('/').collect()
        };
        if parts
            .iter()
            .any(|p| p.is_empty() || *p == "." || *p == "..")
        {
            return false;
        }
        self.alts.iter().any(|segs| path_match(segs, &parts))
    }
}

// ---------------------------------------------------------------------------------------------------------------
// A strict TOML subset: bare keys, `[table]` and `[[array]]` headers with bare names, basic and literal one-line
// strings, decimal integers, booleans and arrays of those (over several lines, trailing comma allowed), comments.

#[derive(Debug, Clone, PartialEq)]
pub enum Value {
    Str(String),
    Int(i64),
    Bool(bool),
    Arr(Vec<Value>),
}

pub type Table = Vec<(String, Value)>;

#[derive(Debug, Default)]
pub struct Doc {
    pub root: Table,
    pub tables: Vec<(String, Table)>,
    pub arrays: Vec<(String, Vec<Table>)>,
}

enum Target {
    Root,
    Table(usize),
    Array(usize),
}

struct Parser {
    c: Vec<char>,
    i: usize,
}

impl Parser {
    fn err(&self, msg: &str) -> String {
        let line = self.c[..self.i.min(self.c.len())]
            .iter()
            .filter(|&&c| c == '\n')
            .count()
            + 1;
        format!("line {line}: {msg}")
    }

    fn peek(&self) -> Option<char> {
        self.c.get(self.i).copied()
    }

    fn skip_blank(&mut self) {
        while matches!(self.peek(), Some(' ' | '\t')) {
            self.i += 1;
        }
    }

    fn skip_comment(&mut self) {
        if self.peek() == Some('#') {
            while !matches!(self.peek(), None | Some('\n')) {
                self.i += 1;
            }
        }
    }

    /// Blanks, newlines and comments (inside an array).
    fn skip_all(&mut self) {
        loop {
            self.skip_blank();
            self.skip_comment();
            match self.peek() {
                Some('\n') => self.i += 1,
                Some('\r') if self.c.get(self.i + 1) == Some(&'\n') => self.i += 2,
                _ => return,
            }
        }
    }

    fn end_of_line(&mut self) -> Result<(), String> {
        self.skip_blank();
        self.skip_comment();
        match self.peek() {
            None => Ok(()),
            Some('\n') => {
                self.i += 1;
                Ok(())
            }
            Some('\r') if self.c.get(self.i + 1) == Some(&'\n') => {
                self.i += 2;
                Ok(())
            }
            Some(_) => Err(self.err("unexpected text after the value")),
        }
    }

    fn bare_key(&mut self) -> Result<String, String> {
        let start = self.i;
        while self
            .peek()
            .is_some_and(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            self.i += 1;
        }
        if self.i == start {
            return Err(self.err("expected a bare key"));
        }
        Ok(self.c[start..self.i].iter().collect())
    }

    fn string(&mut self, quote: char) -> Result<String, String> {
        if self.c.get(self.i + 1) == Some(&quote) && self.c.get(self.i + 2) == Some(&quote) {
            return Err(self.err("multi-line strings are not supported"));
        }
        self.i += 1;
        let mut out = String::new();
        loop {
            let ch = self.peek().ok_or_else(|| self.err("unterminated string"))?;
            self.i += 1;
            if ch == quote {
                return Ok(out);
            }
            if (ch as u32) < 0x20 && ch != '\t' || ch == '\u{7f}' {
                return Err(self.err("control character in a string"));
            }
            if ch == '\\' && quote == '"' {
                let e = self.peek().ok_or_else(|| self.err("unterminated string"))?;
                self.i += 1;
                match e {
                    '"' => out.push('"'),
                    '\\' => out.push('\\'),
                    'n' => out.push('\n'),
                    't' => out.push('\t'),
                    'r' => out.push('\r'),
                    'b' => out.push('\u{8}'),
                    'f' => out.push('\u{c}'),
                    'u' | 'U' => {
                        let n = if e == 'u' { 4 } else { 8 };
                        let hex: String = self.c[self.i..(self.i + n).min(self.c.len())]
                            .iter()
                            .collect();
                        let ch = (hex.len() == n)
                            .then(|| u32::from_str_radix(&hex, 16).ok())
                            .flatten()
                            .and_then(char::from_u32)
                            .ok_or_else(|| self.err("bad unicode escape"))?;
                        self.i += n;
                        out.push(ch);
                    }
                    _ => return Err(self.err("bad escape in a string")),
                }
            } else {
                out.push(ch);
            }
        }
    }

    fn value(&mut self, depth: usize) -> Result<Value, String> {
        if depth > 4 {
            return Err(self.err("arrays nested too deep"));
        }
        match self.peek() {
            Some(q @ ('"' | '\'')) => self.string(q).map(Value::Str),
            Some('[') => {
                self.i += 1;
                let mut items = Vec::new();
                loop {
                    self.skip_all();
                    if self.peek() == Some(']') {
                        self.i += 1;
                        return Ok(Value::Arr(items));
                    }
                    items.push(self.value(depth + 1)?);
                    self.skip_all();
                    match self.peek() {
                        Some(',') => self.i += 1,
                        Some(']') => {
                            self.i += 1;
                            return Ok(Value::Arr(items));
                        }
                        _ => return Err(self.err("expected , or ] in an array")),
                    }
                }
            }
            Some(c) if c.is_ascii_alphanumeric() || c == '-' || c == '+' => {
                let start = self.i;
                while self
                    .peek()
                    .is_some_and(|c| c.is_ascii_alphanumeric() || "+-_.:".contains(c))
                {
                    self.i += 1;
                }
                let word: String = self.c[start..self.i].iter().collect();
                match word.as_str() {
                    "true" => Ok(Value::Bool(true)),
                    "false" => Ok(Value::Bool(false)),
                    w => {
                        let digits = w.strip_prefix(['+', '-']).unwrap_or(w);
                        let plain = !digits.is_empty()
                            && digits.chars().all(|c| c.is_ascii_digit())
                            && (digits == "0" || !digits.starts_with('0'));
                        if !plain {
                            return Err(self.err(&format!("unsupported value {w:?}")));
                        }
                        w.parse()
                            .map(Value::Int)
                            .map_err(|_| self.err("integer out of range"))
                    }
                }
            }
            _ => Err(self.err("expected a value")),
        }
    }
}

pub fn parse(text: &str) -> Result<Doc, String> {
    let mut p = Parser {
        c: text.chars().collect(),
        i: 0,
    };
    let mut doc = Doc::default();
    let mut target = Target::Root;
    loop {
        p.skip_all();
        let Some(ch) = p.peek() else { break };
        if ch == '[' {
            let array = p.c.get(p.i + 1) == Some(&'[');
            p.i += if array { 2 } else { 1 };
            p.skip_blank();
            let name = p.bare_key()?;
            p.skip_blank();
            let close = if array { "]]" } else { "]" };
            for want in close.chars() {
                if p.peek() != Some(want) {
                    return Err(
                        p.err("expected ] after a table name (dotted names are not supported)")
                    );
                }
                p.i += 1;
            }
            p.end_of_line()?;
            let clash = doc.root.iter().any(|(k, _)| *k == name)
                || doc.tables.iter().any(|(k, _)| *k == name)
                || (!array && doc.arrays.iter().any(|(k, _)| *k == name));
            if clash {
                return Err(p.err(&format!("{name} is defined twice")));
            }
            if array {
                match doc.arrays.iter().position(|(k, _)| *k == name) {
                    Some(i) => {
                        doc.arrays[i].1.push(Vec::new());
                        target = Target::Array(i);
                    }
                    None => {
                        doc.arrays.push((name, vec![Vec::new()]));
                        target = Target::Array(doc.arrays.len() - 1);
                    }
                }
            } else {
                doc.tables.push((name, Vec::new()));
                target = Target::Table(doc.tables.len() - 1);
            }
            continue;
        }
        let key = p.bare_key()?;
        p.skip_blank();
        if p.peek() != Some('=') {
            return Err(p.err("expected = after a key (dotted or quoted keys are not supported)"));
        }
        p.i += 1;
        p.skip_blank();
        let v = p.value(0)?;
        p.end_of_line()?;
        let table = match target {
            Target::Root => &mut doc.root,
            Target::Table(i) => &mut doc.tables[i].1,
            // INFALLIBLE: an Array target always has the table its header pushed.
            Target::Array(i) => doc.arrays[i].1.last_mut().unwrap(),
        };
        if table.iter().any(|(k, _)| *k == key) {
            return Err(p.err(&format!("{key} is defined twice")));
        }
        table.push((key, v));
    }
    Ok(doc)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn globs() {
        let g = Glob::new("stacks/staging/**").unwrap();
        assert!(g.matches("stacks/staging"));
        assert!(g.matches("stacks/staging/a/b"));
        assert!(!g.matches("stacks/stagingx/a"));
        assert!(!g.matches("stacks"));
        let g = Glob::new("stacks/{shared,accounts}/**").unwrap();
        assert!(g.matches("stacks/accounts/x") && !g.matches("stacks/other/x"));
        let g = Glob::new("**/*-role/**").unwrap();
        assert!(g.matches("a/b/web-role") && g.matches("web-role/x") && !g.matches("a/role"));
        let g = Glob::new("**/*iam*/**").unwrap();
        assert!(g.matches("x/team-iam-sso/y"));
        let g = Glob::new("*/st[a-g]").unwrap();
        assert!(g.matches("x/stg") && !g.matches("x/stz") && !g.matches("stg"));
        assert!(Glob::new("**").unwrap().matches(""));
        for bad in [
            "",
            "/abs",
            "a/",
            "a//b",
            "a/../b",
            "./a",
            "a**b",
            "a/[b",
            "a/{b",
            "a}b",
            "a/{b,{c}}",
            "a/]",
            "x\\",
        ] {
            assert!(Glob::new(bad).is_err(), "{bad:?}");
        }
        assert!(!Glob::new("a/*").unwrap().matches("a/.."));
    }

    #[test]
    fn toml_subset() {
        let d = parse(
            "schema = 1 # c\nenabled = false\n[[stacks]]\nrepo = \"a/b\"\npath = 'x/**'\n[[stacks]]\nrepo=\"*\"\n[serverless]\nnonprod_stages = [\n \"stg\", # c\n \"dev\",\n]\n",
        )
        .unwrap();
        assert_eq!(doc_len(&d), (2, 2, 1));
        for bad in [
            "a = 1\na = 2",
            "a.b = 1",
            "\"a\" = 1",
            "a = 1.5",
            "a = 2026-01-01",
            "a = \"\"\"x\"\"\"",
            "a = \"x",
            "a = [1,",
            "[a.b]",
            "[a]\n[a]",
            "[a]\n[[a]]",
            "a = 1 b",
            "a = 01",
            "a = \"\\q\"",
            "a = {x = 1}",
        ] {
            assert!(parse(bad).is_err(), "{bad:?}");
        }
    }

    fn doc_len(d: &Doc) -> (usize, usize, usize) {
        (
            d.root.len(),
            d.arrays.iter().map(|(_, t)| t.len()).sum(),
            d.tables.len(),
        )
    }
}
