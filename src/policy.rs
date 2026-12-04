use crate::model::*;
use arc_swap::{ArcSwap, Guard};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::{
    path::Path,
    sync::{
        Arc,
        atomic::{AtomicBool, Ordering},
    },
};
use uuid::Uuid;

pub const DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS: u64 = 30;
pub const MAX_AIFM_POLICY_BYTES: usize = 256 * 1024;

const REQUIRED_DENIED_EXECUTABLES: &[&str] = &[
    "sh", "bash", "sudo", "su", "rm", "dd", "mkfs", "curl", "wget", "docker", "podman", "nsenter",
    "unshare", "mount", "umount",
];

const FORBIDDEN_ALLOWED_EXECUTABLES: &[&str] = &[
    // Shells
    "sh", "bash", "dash", "zsh", "ash", "csh", "tcsh", "ksh", "fish", "rbash", "pwsh",
    // Launchers, interpreters, privilege wrappers, container/network tools
    "env", "busybox", "toybox", "python", "python2", "python3", "perl", "ruby", "node", "nodejs",
    "deno", "bun", "php", "lua", "awk", "gawk", "mawk", "nawk", "sed", "find", "xargs", "timeout",
    "nice", "nohup", "stdbuf", "setsid", "setpriv", "sudo", "su", "doas", "chroot", "unshare",
    "nsenter", "mount", "umount", "kubectl", "docker", "podman", "crictl", "nerdctl", "ssh", "scp",
    "curl", "wget", "nc", "ncat", "socat", "exec", "eval",
];

const VERSIONED_FORBIDDEN_PREFIXES: &[&str] = &[
    "python", "perl", "ruby", "node", "nodejs", "php", "lua", "deno", "bun", "bash", "zsh", "ksh",
    "csh", "tcsh", "fish", "dash", "ash", "rbash", "pwsh", "gawk", "mawk", "nawk", "awk", "mkfs",
];

fn is_forbidden_executable_name(name_lower: &str) -> bool {
    if FORBIDDEN_ALLOWED_EXECUTABLES.contains(&name_lower) {
        return true;
    }
    for prefix in VERSIONED_FORBIDDEN_PREFIXES {
        if let Some(suffix) = name_lower.strip_prefix(prefix) {
            if suffix.is_empty() {
                return true;
            }
            let first = suffix.as_bytes()[0];
            let valid_version_suffix = (first.is_ascii_digit()
                || (*prefix == "mkfs" && first == b'.'))
                && suffix.bytes().all(|b| {
                    b.is_ascii_digit() || b.is_ascii_lowercase() || matches!(b, b'.' | b'-' | b'_')
                });
            if valid_version_suffix {
                return true;
            }
        }
    }
    false
}

fn normalized_basename_lower(token: &str) -> String {
    Path::new(token)
        .file_name()
        .and_then(|name| name.to_str())
        .unwrap_or("")
        .to_ascii_lowercase()
}

fn token_references_forbidden_executable(token: &str, denied_lower: &[String]) -> bool {
    let check_candidate = |candidate: &str| {
        let base = normalized_basename_lower(candidate);
        if base.is_empty() {
            return false;
        }
        is_forbidden_executable_name(&base) || denied_lower.iter().any(|denied| denied == &base)
    };
    if check_candidate(token) {
        return true;
    }
    if let Some((_, rhs)) = token.split_once('=')
        && check_candidate(rhs)
    {
        return true;
    }
    false
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Policy {
    pub allowed_argv: Vec<Vec<String>>,
    pub denied_executables: Vec<String>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct StrictPolicyWire {
    allowed_argv: Vec<Vec<String>>,
    denied_executables: Vec<String>,
}

impl Policy {
    /// Strict parser and privilege-ceiling validator for remote AIFM policy revisions.
    pub fn parse_strict_aifm(raw_bytes: &[u8]) -> Result<Self, &'static str> {
        if raw_bytes.is_empty() || raw_bytes.len() > MAX_AIFM_POLICY_BYTES {
            return Err("policy bytes empty or exceed limit");
        }
        let value = crate::json::decode_unique(raw_bytes, 16)
            .map_err(|_| "policy JSON is invalid or contains duplicate keys")?;
        let strict: StrictPolicyWire =
            serde_json::from_value(value).map_err(|_| "policy schema invalid or unknown fields")?;
        let policy = Self {
            allowed_argv: strict.allowed_argv,
            denied_executables: strict.denied_executables,
        };
        policy.validate_aifm_ceiling()?;
        Ok(policy)
    }

    /// Strict Mode 2 AIFM default policy that satisfies the full privilege ceiling.
    /// Mode 1 Standalone continues to use `Policy::default()` untouched.
    pub fn default_aifm() -> Self {
        Self {
            allowed_argv: [
                vec!["/usr/bin/id"],
                vec!["/bin/pwd"],
                vec!["/bin/echo", "sandbox-ok"],
                vec!["/usr/bin/printf", "sandbox-ok\\n"],
            ]
            .into_iter()
            .map(|a| a.into_iter().map(str::to_string).collect())
            .collect(),
            denied_executables: [
                "sh", "bash", "rm", "dd", "mkfs", "mount", "umount", "sudo", "su", "docker",
                "podman", "nsenter", "unshare", "curl", "wget", "reboot", "shutdown",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }

    pub fn validate_aifm_ceiling(&self) -> Result<(), &'static str> {
        if self.allowed_argv.len() > 256 || self.denied_executables.len() > 256 {
            return Err("policy entry count exceeds limit");
        }
        let mut denied_lower = Vec::with_capacity(self.denied_executables.len());
        for denied in &self.denied_executables {
            if denied.is_empty()
                || denied.len() > 128
                || denied.contains('/')
                || denied.contains('\\')
                || denied.contains("..")
                || denied.contains('*')
                || denied.contains('\0')
                || denied.chars().any(char::is_whitespace)
                || denied.chars().any(char::is_control)
            {
                return Err("policy denied_executables contains invalid name");
            }
            denied_lower.push(denied.to_ascii_lowercase());
        }
        for required in REQUIRED_DENIED_EXECUTABLES {
            if !denied_lower.iter().any(|entry| entry == required) {
                return Err(
                    "policy violates privilege ceiling: required denied executable missing",
                );
            }
        }
        for argv in &self.allowed_argv {
            if argv.is_empty()
                || argv.len() > 64
                || argv.iter().map(String::len).sum::<usize>() > 32_768
                || argv
                    .iter()
                    .any(|arg| arg.contains('\0') || arg.chars().any(char::is_control))
            {
                return Err("policy allowed_argv entry is invalid");
            }
            let executable = argv[0].as_str();
            if executable.is_empty()
                || executable.starts_with('-')
                || executable.contains('*')
                || executable.contains('\\')
                || executable.contains("..")
                || executable.contains("/./")
                || executable.contains("//")
                || executable.ends_with('/')
                || executable.chars().any(char::is_whitespace)
                || !(executable.starts_with("/usr/bin/")
                    || executable.starts_with("/bin/")
                    || executable.starts_with("/usr/local/bin/"))
            {
                return Err(
                    "policy violates privilege ceiling: allowed executable path is relative, wildcarded, or outside allowed directories",
                );
            }
            let base_lower = normalized_basename_lower(executable);
            if base_lower.is_empty()
                || is_forbidden_executable_name(&base_lower)
                || denied_lower.iter().any(|denied| denied == &base_lower)
            {
                return Err("policy allowed executable violates privilege ceiling");
            }
            for arg in &argv[1..] {
                if arg.contains('*') || arg.contains("..") {
                    return Err(
                        "policy violates privilege ceiling: wildcard or path traversal in allowed command arguments",
                    );
                }
                if token_references_forbidden_executable(arg, &denied_lower) {
                    return Err(
                        "policy violates privilege ceiling: forbidden shell, wrapper, or interpreter in allowed command arguments",
                    );
                }
            }
        }
        Ok(())
    }
}

pub fn canonical_policy_sha256(raw_bytes: &[u8]) -> String {
    format!("sha256:{}", hex::encode(Sha256::digest(raw_bytes)))
}

#[derive(Clone, Debug)]
pub struct ActivePolicySnapshot {
    pub policy: Policy,
    pub revision: String,
    pub generation: u64,
    pub content_sha256: String,
    pub activated_at: i64,
    pub observed_at: i64,
    pub instance_id: Uuid,
    pub installation_id: Option<Uuid>,
}

pub struct LivePolicyHandle {
    inner: ArcSwap<ActivePolicySnapshot>,
    freshness_window_seconds: u64,
    replica_divergent: AtomicBool,
}

impl LivePolicyHandle {
    pub fn static_from(policy: Policy, raw_bytes: Option<&[u8]>) -> Arc<Self> {
        let now = chrono::Utc::now().timestamp();
        let content_sha256 = match raw_bytes {
            Some(bytes) => canonical_policy_sha256(bytes),
            None => {
                let serialized = serde_json::to_vec(&policy).unwrap_or_default();
                canonical_policy_sha256(&serialized)
            }
        };
        let snapshot = ActivePolicySnapshot {
            policy,
            revision: "1".into(),
            generation: 1,
            content_sha256,
            activated_at: now,
            observed_at: now,
            instance_id: Uuid::new_v4(),
            installation_id: None,
        };
        Arc::new(Self {
            inner: ArcSwap::from_pointee(snapshot),
            freshness_window_seconds: DEFAULT_POLICY_FRESHNESS_WINDOW_SECONDS,
            replica_divergent: AtomicBool::new(false),
        })
    }

    pub fn new_managed(snapshot: ActivePolicySnapshot, freshness_window_seconds: u64) -> Arc<Self> {
        let window = freshness_window_seconds.clamp(1, 300);
        Arc::new(Self {
            inner: ArcSwap::from_pointee(snapshot),
            freshness_window_seconds: window,
            replica_divergent: AtomicBool::new(false),
        })
    }

    pub fn load(&self) -> Guard<Arc<ActivePolicySnapshot>> {
        self.inner.load()
    }

    pub fn load_full(&self) -> Arc<ActivePolicySnapshot> {
        self.inner.load_full()
    }

    /// Defense-in-depth checked policy load: fails closed whenever the live
    /// replica has been marked divergent from durable storage.
    pub fn load_checked(&self) -> Result<Arc<ActivePolicySnapshot>, &'static str> {
        if self.replica_divergent.load(Ordering::Acquire) {
            return Err("live policy replica is divergent");
        }
        Ok(self.inner.load_full())
    }

    pub fn set_replica_divergent(&self, divergent: bool) {
        self.replica_divergent.store(divergent, Ordering::Release);
    }

    pub fn is_replica_divergent(&self) -> bool {
        self.replica_divergent.load(Ordering::Acquire)
    }

    pub fn current_policy(&self) -> Policy {
        self.inner.load().policy.clone()
    }

    pub fn freshness_window_seconds(&self) -> u64 {
        self.freshness_window_seconds
    }

    pub fn is_fresh_at(&self, now_unix: i64) -> bool {
        let snapshot = self.inner.load();
        snapshot.observed_at <= now_unix
            && now_unix.saturating_sub(snapshot.observed_at) as u64 <= self.freshness_window_seconds
    }

    /// Atomically advance the active policy snapshot with strict generation
    /// monotonicity. Older generations (and divergent same-generation swaps)
    /// are ignored; same generation + identical digest is a no-op.
    #[allow(clippy::too_many_arguments)]
    pub fn swap_active(
        &self,
        policy: Policy,
        revision: String,
        generation: u64,
        content_sha256: String,
        activated_at: i64,
        observed_at: i64,
        installation_id: Option<Uuid>,
    ) -> Arc<ActivePolicySnapshot> {
        let current = self.inner.load_full();
        if generation <= current.generation {
            return current;
        }
        let mut stored: Option<Arc<ActivePolicySnapshot>> = None;
        let mut advanced = false;
        self.inner.rcu(|cur| {
            if generation > cur.generation {
                let next = Arc::new(ActivePolicySnapshot {
                    policy: policy.clone(),
                    revision: revision.clone(),
                    generation,
                    content_sha256: content_sha256.clone(),
                    activated_at,
                    observed_at,
                    instance_id: cur.instance_id,
                    installation_id,
                });
                stored = Some(Arc::clone(&next));
                advanced = true;
                next
            } else {
                stored = Some(Arc::clone(cur));
                advanced = false;
                Arc::clone(cur)
            }
        });
        if advanced {
            self.replica_divergent.store(false, Ordering::Release);
        }
        stored.unwrap_or_else(|| self.inner.load_full())
    }

    pub fn observe(&self, now_unix: i64) -> Arc<ActivePolicySnapshot> {
        self.inner.rcu(|current| {
            let mut updated = (**current).clone();
            updated.observed_at = now_unix;
            updated
        });
        self.inner.load_full()
    }
}
impl Default for Policy {
    fn default() -> Self {
        Self {
            allowed_argv: [
                vec!["/usr/bin/id"],
                vec!["id"],
                vec!["/bin/pwd"],
                vec!["pwd"],
                vec!["/bin/echo", "sandbox-ok"],
                vec!["echo", "sandbox-ok"],
                vec!["/usr/bin/printf", "sandbox-ok\\n"],
            ]
            .into_iter()
            .map(|a| a.into_iter().map(str::to_string).collect())
            .collect(),
            denied_executables: [
                "rm", "dd", "mkfs", "mount", "umount", "sudo", "su", "docker", "podman", "nsenter",
                "unshare", "reboot", "shutdown",
            ]
            .into_iter()
            .map(str::to_string)
            .collect(),
        }
    }
}
pub fn request_hash(req: &DecisionRequest) -> String {
    let mut request = req.clone();
    request.human_approved = false;
    request.approval_hash = None;
    hex::encode(Sha256::digest(
        serde_json::to_vec(&request).expect("serializable request"),
    ))
}
pub fn evaluate(policy: &Policy, req: &DecisionRequest) -> Decision {
    let deny = |rule, reason| Decision::new(Outcome::Deny, rule, reason);
    if !valid_provider_context(req) {
        return deny(
            "invalid_provider_context",
            "Choix du client, de l'authentification ou de l'invocation incohérent.",
        );
    }
    if uuid::Uuid::parse_str(&req.request_id).is_err() {
        return deny("invalid_request_id", "Identifiant de demande invalide.");
    }
    if !["strict", "review", "observe"].contains(&req.profile.as_str()) {
        return deny("unknown_profile", "Profil inconnu : refus par défaut.");
    }
    if req.command.cwd != "/workspace" {
        return deny(
            "workspace_boundary",
            "Le répertoire autorisé est /workspace uniquement.",
        );
    }
    let argv = &req.command.argv;
    if argv.is_empty()
        || argv.len() > 256
        || argv.iter().map(|a| a.len()).sum::<usize>() > 32_768
        || argv.iter().any(|a| a.contains('\0'))
    {
        return deny(
            "invalid_argv",
            "Commande vide, trop volumineuse ou contenant NUL.",
        );
    }
    let executable = argv[0].as_str();
    if executable.is_empty()
        || executable.starts_with('-')
        || executable.chars().any(char::is_control)
        || executable.contains("..")
        || (executable.contains('/')
            && !executable.starts_with("/usr/bin/")
            && !executable.starts_with("/bin/")
            && !executable.starts_with("/usr/local/bin/"))
    {
        return deny(
            "invalid_executable",
            "Exécutable hors des chemins système autorisés.",
        );
    }
    let base = Path::new(executable)
        .file_name()
        .and_then(|s| s.to_str())
        .unwrap_or("");
    if policy
        .denied_executables
        .iter()
        .any(|b| b.eq_ignore_ascii_case(base))
    {
        return deny(
            "denied_executable",
            "Exécutable explicitement interdit par la politique locale.",
        );
    }
    if req.human_approved && req.approval_hash.as_deref() != Some(request_hash(req).as_str()) {
        return deny(
            "invalid_approval",
            "L'approbation ne correspond pas au condensat de cette demande.",
        );
    }
    if policy.allowed_argv.iter().any(|allowed| allowed == argv) {
        return Decision::new(
            Outcome::Allow,
            "exact_allowlist",
            "Invocation exacte présente dans la politique locale.",
        );
    }
    match req.profile.as_str() {
        "strict" => deny(
            "strict_default_deny",
            "Invocation absente de l'allowlist exacte ; aucun lancement.",
        ),
        "review" if req.human_approved => Decision::new(
            Outcome::Allow,
            "human_approval",
            "Approbation humaine liée au condensat exact de la demande.",
        ),
        "review" => Decision::new(
            Outcome::Review,
            "human_review_required",
            "Confirmation humaine liée à la commande requise.",
        ),
        "observe" => Decision::new(
            Outcome::Allow,
            "observation_only",
            "Lancement journalisé ; aucune garantie de contrôle des commandes transitives.",
        ),
        _ => unreachable!(),
    }
}

pub(crate) fn is_bootstrap_program(program: &str) -> bool {
    let bootstrap_name = Path::new(crate::provider::BOOTSTRAP_PROGRAM)
        .file_name()
        .and_then(|name| name.to_str());
    program == crate::provider::BOOTSTRAP_PROGRAM
        || Path::new(program)
            .file_name()
            .and_then(|name| name.to_str())
            .is_some_and(|name| Some(name) == bootstrap_name)
}

pub(crate) fn valid_provider_context(req: &DecisionRequest) -> bool {
    match &req.provider_resolution {
        Some(resolution) => {
            resolution.validate().is_ok()
                && resolution.validate_argv(&req.command.argv).is_ok()
                && resolution.transport.is_interactive() == req.execution_mode.is_some()
                && req.profile == "observe"
        }
        None => req
            .command
            .argv
            .first()
            .is_none_or(|program| !is_bootstrap_program(program)),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    pub fn request(argv: &[&str], profile: &str) -> DecisionRequest {
        DecisionRequest {
            request_id: uuid::Uuid::new_v4().to_string(),
            profile: profile.into(),
            command: CommandSpec {
                argv: argv.iter().map(|s| s.to_string()).collect(),
                cwd: "/workspace".into(),
            },
            project_id: None,
            sandbox_id: None,
            agent_id: None,
            session_id: None,
            correlation_id: None,
            trace_id: None,
            human_approved: false,
            approval_hash: None,
            execution_mode: None,
            provider_resolution: None,
        }
    }
    #[test]
    fn strict_denies_unknown_and_shell() {
        for argv in [
            vec!["sh", "-c", "touch marker"],
            vec!["node", "-e", "process.exit(0)"],
            vec!["rm", "-rf", "/workspace"],
        ] {
            assert_eq!(
                evaluate(&Policy::default(), &request(&argv, "strict")).outcome,
                Outcome::Deny
            );
        }
    }
    #[test]
    fn review_requires_exact_bound_hash() {
        let mut r = request(&["cargo", "test"], "review");
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Review);
        r.human_approved = true;
        r.approval_hash = Some("wrong".into());
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Deny);
        r.approval_hash = Some(request_hash(&r));
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Allow);
        r.command.argv.push("--changed".into());
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Deny);
    }
    #[test]
    fn cwd_escape_and_unknown_profile_fail_closed() {
        let mut r = request(&["/usr/bin/id"], "strict");
        r.command.cwd = "/workspace/../../".into();
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Deny);
        r.command.cwd = "/workspace".into();
        r.profile = "loose".into();
        assert_eq!(evaluate(&Policy::default(), &r).outcome, Outcome::Deny);
    }
    #[test]
    fn known_exact_command_allowed_no_added_args() {
        assert_eq!(
            evaluate(&Policy::default(), &request(&["/usr/bin/id"], "strict")).outcome,
            Outcome::Allow
        );
        assert_eq!(
            evaluate(
                &Policy::default(),
                &request(&["/usr/bin/id", ";touch", "/tmp/a"], "strict")
            )
            .outcome,
            Outcome::Deny
        );
    }

    #[test]
    fn bootstrap_program_path_variants_require_provider_resolution() {
        let policy = Policy::default();
        for program in [
            "/usr/local/bin/ai-guard-provider",
            "ai-guard-provider",
            "/usr/local/bin//ai-guard-provider",
            "/usr/local/bin/./ai-guard-provider",
            "/usr/bin/ai-guard-provider",
        ] {
            let req = request(&[program], "observe");
            assert!(
                !valid_provider_context(&req),
                "expected valid_provider_context to reject {program:?}"
            );
            let decision = evaluate(&policy, &req);
            assert_eq!(decision.outcome, Outcome::Deny);
            assert_eq!(decision.rule, "invalid_provider_context");
        }
    }

    #[test]
    fn live_policy_handle_swaps_monotonically_and_tracks_divergence_and_freshness() {
        let initial = Policy::default_aifm();
        let raw = serde_json::to_vec(&initial).unwrap();
        let handle = LivePolicyHandle::static_from(initial.clone(), Some(&raw));
        let snap1 = handle.load_full();
        assert_eq!(snap1.generation, 1);
        assert_eq!(snap1.content_sha256, canonical_policy_sha256(&raw));
        assert!(handle.is_fresh_at(snap1.observed_at + 10));
        assert!(!handle.is_fresh_at(snap1.observed_at + 120));
        assert!(handle.load_checked().is_ok());

        let next = Policy {
            allowed_argv: vec![vec!["/usr/local/bin/aifm-unleash-readiness".into()]],
            denied_executables: Policy::default_aifm().denied_executables,
        };
        let next_raw = serde_json::to_vec(&next).unwrap();
        let next_sha = canonical_policy_sha256(&next_raw);
        let snap2 = handle.swap_active(
            next.clone(),
            "7".into(),
            2,
            next_sha.clone(),
            snap1.observed_at + 100,
            snap1.observed_at + 100,
            Some(Uuid::new_v4()),
        );
        assert_eq!(snap2.instance_id, snap1.instance_id);
        assert_eq!(snap2.generation, 2);
        assert_eq!(handle.current_policy(), next);
        assert!(Policy::parse_strict_aifm(&next_raw).is_ok());

        // 11-001: older generation swap MUST be ignored (strict monotonicity).
        let stale_swap = handle.swap_active(
            initial,
            "1".into(),
            1,
            canonical_policy_sha256(&raw),
            snap1.observed_at,
            snap1.observed_at,
            Some(Uuid::new_v4()),
        );
        assert_eq!(stale_swap.generation, 2);
        assert_eq!(handle.load().generation, 2);
        assert_eq!(handle.load().content_sha256, next_sha);

        // Same generation swap is a no-op.
        let same_gen = handle.swap_active(
            Policy::default_aifm(),
            "9".into(),
            2,
            canonical_policy_sha256(&raw),
            snap1.observed_at + 105,
            snap1.observed_at + 105,
            Some(Uuid::new_v4()),
        );
        assert_eq!(same_gen.generation, 2);
        assert_eq!(same_gen.content_sha256, next_sha);

        // 12B-001: load_checked fails closed when replica_divergent is true.
        handle.set_replica_divergent(true);
        assert!(handle.is_replica_divergent());
        assert!(handle.load_checked().is_err());
        handle.set_replica_divergent(false);
        assert!(handle.load_checked().is_ok());
    }

    #[test]
    fn aifm_privilege_ceiling_blocks_wrappers_interpreters_wildcards_and_missing_denies() {
        let base_denied = Policy::default_aifm().denied_executables;

        // Valid baseline passes.
        assert!(
            Policy::parse_strict_aifm(&serde_json::to_vec(&Policy::default_aifm()).unwrap())
                .is_ok()
        );

        // Shells, wrappers, interpreters, case-variants, versioned interpreters, wildcards,
        // relative paths, path traversal, and shell/interpreter arguments MUST all fail.
        for bad_argv in [
            vec!["/bin/sh", "-c", "id"],
            vec!["/bin/BASH", "-c", "id"],
            vec!["/usr/bin/env", "id"],
            vec!["/bin/busybox", "sh"],
            vec!["/usr/bin/python3.11", "-c", "print(1)"],
            vec!["/usr/bin/PERL5", "-e", "1"],
            vec!["/usr/bin/node", "-e", "1"],
            vec!["/usr/bin/xargs", "/usr/bin/id"],
            vec!["/usr/bin/find", "/workspace"],
            vec!["/usr/bin/kubectl", "get", "pods"],
            vec!["/usr/bin/curl", "https://example.invalid"],
            vec!["/usr/bin/socat", "-", "-"],
            vec!["id"],
            vec!["/usr/bin/*"],
            vec!["/usr/bin/../bin/id"],
            vec!["/usr/local/bin/helper", "/bin/sh", "-c", "id"],
            vec!["/usr/local/bin/helper", "--exec=/usr/bin/python3.11"],
            vec!["/usr/local/bin/helper", "*"],
            vec!["/usr/local/bin/helper", "../escape"],
        ] {
            let pol = Policy {
                allowed_argv: vec![bad_argv.iter().map(|s| (*s).to_owned()).collect()],
                denied_executables: base_denied.clone(),
            };
            let raw = serde_json::to_vec(&pol).unwrap();
            let Err(err) = Policy::parse_strict_aifm(&raw) else {
                panic!("expected ceiling rejection for {bad_argv:?}");
            };
            assert!(
                err.contains("privilege ceiling"),
                "expected privilege ceiling error for {bad_argv:?}, got {err}"
            );
        }

        // Omitting ANY mandatory denied executable MUST fail.
        for mandatory in [
            "sh", "bash", "sudo", "su", "rm", "dd", "mkfs", "curl", "wget",
        ] {
            let reduced: Vec<String> = base_denied
                .iter()
                .filter(|item| !item.eq_ignore_ascii_case(mandatory))
                .cloned()
                .collect();
            let pol = Policy {
                allowed_argv: vec![vec!["/usr/bin/id".into()]],
                denied_executables: reduced,
            };
            let raw = serde_json::to_vec(&pol).unwrap();
            let Err(err) = Policy::parse_strict_aifm(&raw) else {
                panic!("expected failure when omitting {mandatory}");
            };
            assert!(err.contains("privilege ceiling"));
        }
    }
}
