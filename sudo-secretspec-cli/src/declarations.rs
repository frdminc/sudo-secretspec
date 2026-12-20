//! Authenticated declaration changes. No provider is instantiated here.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::io::{self, Read, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use toml::{Table, Value};
use uuid::Uuid;

use crate::audit::{self, AppendEventRequest, ClientFamily, Outcome};
use crate::{config, platform};

const OPERATION: &str = "amend-declarations";
const JOURNAL: &str = ".declaration-amendment.json";
const MAX_DOCUMENT: u64 = 1024 * 1024;
const MAX_JOURNAL: u64 = 24 * MAX_DOCUMENT;

fn denied(message: &'static str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, message)
}

fn digest(bytes: &[u8]) -> String {
    format!("{:x}", Sha256::digest(bytes))
}

pub(crate) fn share_root() -> PathBuf {
    Path::new(platform::PREFIX).join("share")
}

/// Use the private vault directory as the lock inode. Only root and the
/// service account can open it. The inode survives atomic manifest replacement.
pub(crate) fn boundary_guard(
    vault: &Path,
    exclusive: bool,
    recovering: bool,
) -> io::Result<Option<FlockGuard>> {
    if platform::lifecycle_refusal_for(platform::host(), platform::BROKER_PATH, OPERATION).is_some()
    {
        return Ok(None);
    }
    let lock = lock_directory(vault, exclusive)?;
    if !recovering {
        refuse_pending()?;
    }
    Ok(Some(lock))
}

fn refuse_pending() -> io::Result<()> {
    refuse_pending_in(&share_root())
}

pub(crate) fn refuse_pending_in(share: &Path) -> io::Result<()> {
    match fs::symlink_metadata(share.join("sudo-secretspec").join(JOURNAL)) {
        Ok(_) => Err(denied(
            "declaration amendment pending; run authenticated amend-declarations --recover",
        )),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

/// A stable root-only lock serializes lifecycle operations even before a
/// vault or registry exists. Never unlink it during uninstall: a new lock
/// inode could admit another lifecycle command while this inode is held.
pub(crate) fn installation_lock() -> io::Result<FlockGuard> {
    let sudoers = Path::new(platform::SUDOERS_FILE);
    let parent = sudoers
        .ancestors()
        .nth(2)
        .expect("system policy has a parent");
    config::protect_shared_directory(parent).map_err(io::Error::other)?;
    let name = sudoers.file_name().expect("system policy has a name");
    let mut lock_name = std::ffi::OsString::from(".");
    lock_name.push(name);
    lock_name.push(".lifecycle.lock");
    lock_installation_file(&parent.join(lock_name), 0)
}

pub(crate) fn lock_installation_file(path: &Path, root_uid: u32) -> io::Result<FlockGuard> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK | libc::O_CLOEXEC)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file()
        || meta.uid() != root_uid
        || meta.nlink() != 1
        || meta.mode() & 0o7777 != 0o600
        || crate::drift::has_extended_acl(platform::host(), path)
    {
        return Err(denied("unsafe lifecycle lock file"));
    }
    lock_file(file, true)
}

/// Called with the installation lock held before replacing live artifacts.
pub(crate) fn lifecycle_vault_guard() -> io::Result<Option<FlockGuard>> {
    let vault = config::single_pool_vault().map_err(io::Error::other)?;
    refuse_pending()?;
    let lock = match vault.as_deref() {
        Some(vault) => match boundary_guard(vault, true, false) {
            Err(e) if e.kind() == io::ErrorKind::NotFound => None,
            result => result?,
        },
        None => None,
    };
    verify_vault_route(vault.as_deref())?;
    refuse_pending()?;
    Ok(lock)
}

fn verify_vault_route(expected: Option<&Path>) -> io::Result<()> {
    let current = config::single_pool_vault().map_err(io::Error::other)?;
    if current.as_deref() != expected {
        return Err(denied("installed declaration boundary changed"));
    }
    Ok(())
}

/// Hold the incoming vault before an install or rollback publishes its route.
pub(crate) fn incoming_vault_guard(
    vault: &Path,
    outgoing: Option<&FlockGuard>,
) -> io::Result<Option<FlockGuard>> {
    let lock = second_lock(vault, outgoing)?;
    refuse_pending()?;
    Ok(lock)
}

fn second_lock(vault: &Path, outgoing: Option<&FlockGuard>) -> io::Result<Option<FlockGuard>> {
    let incoming = match fs::symlink_metadata(vault) {
        Ok(meta) => meta,
        Err(e) if e.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(e) => return Err(e),
    };
    if let Some(outgoing) = outgoing {
        let outgoing = outgoing.file().metadata()?;
        if (incoming.dev(), incoming.ino()) == (outgoing.dev(), outgoing.ino()) {
            return Ok(None);
        }
    }
    lock_directory(vault, true).map(Some)
}

pub(crate) fn lock_directory(dir: &Path, exclusive: bool) -> io::Result<FlockGuard> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW | libc::O_CLOEXEC)
        .open(dir)?;
    let meta = file.metadata()?;
    if meta.mode() & 0o7777 != 0o700 {
        return Err(denied("vault lock requires a private mode-0700 directory"));
    }
    lock_file(file, exclusive)
}

fn lock_file(file: File, exclusive: bool) -> io::Result<FlockGuard> {
    let mode = if exclusive {
        libc::LOCK_EX
    } else {
        libc::LOCK_SH
    };
    loop {
        // SAFETY: valid descriptor; the returned FlockGuard issues LOCK_UN on drop.
        if unsafe { libc::flock(file.as_raw_fd(), mode | libc::LOCK_NB) } == 0 {
            return Ok(FlockGuard::new(file));
        }
        let e = io::Error::last_os_error();
        match e.kind() {
            io::ErrorKind::Interrupted => continue,
            io::ErrorKind::WouldBlock => {
                return Err(io::Error::new(
                    e.kind(),
                    "managed declaration boundary busy; retry after the current operation",
                ));
            }
            _ => return Err(e),
        }
    }
}

fn unlock_file(file: &File) {
    // Explicit LOCK_UN clears the kernel flock on the shared open file
    // description immediately even if a sibling thread is between fork() and
    // exec() (before O_CLOEXEC closes inherited fds; issue #68).
    loop {
        // SAFETY: `file` owns a valid open descriptor.
        if unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_UN) } == 0 {
            return;
        }
        if io::Error::last_os_error().kind() != io::ErrorKind::Interrupted {
            return;
        }
    }
}

/// Holds an acquired `flock` descriptor and explicitly issues `LOCK_UN` before
/// closing the descriptor on drop.
#[derive(Debug)]
pub(crate) struct FlockGuard(Option<File>);

impl FlockGuard {
    fn new(file: File) -> Self {
        Self(Some(file))
    }

    fn file(&self) -> &File {
        self.0.as_ref().expect("lock file still held")
    }
}

impl Drop for FlockGuard {
    fn drop(&mut self) {
        if let Some(file) = self.0.take() {
            unlock_file(&file);
        }
    }
}

fn table<'a>(root: &'a Table, name: &str) -> io::Result<&'a Table> {
    root.get(name)
        .and_then(Value::as_table)
        .ok_or_else(|| denied("expected declaration table is missing"))
}

/// Compare the entire parsed documents after undoing just the allowed edits.
/// Accept the reviewed bytes verbatim, including formatting and comments.
fn validate_amendment(before: &str, after: &str, profile: &str) -> io::Result<Vec<String>> {
    for source in [before, after] {
        secretspec::Spec::from_toml(source).map_err(|_| denied("invalid declaration manifest"))?;
    }
    let old: Table = toml::from_str(before).map_err(|_| denied("invalid declaration TOML"))?;
    let mut next: Table = toml::from_str(after).map_err(|_| denied("invalid declaration TOML"))?;
    let old_scope_names = old.get("scopes").and_then(Value::as_table);
    let scopes = next
        .get_mut("scopes")
        .and_then(Value::as_table_mut)
        .ok_or_else(|| denied("one new scope is required"))?;
    let new_scopes: Vec<_> = scopes
        .keys()
        .filter(|name| old_scope_names.is_none_or(|old| !old.contains_key(*name)))
        .cloned()
        .collect();
    let [scope] = new_scopes.as_slice() else {
        return Err(denied("exactly one new scope is required"));
    };
    if !config::valid_manifest_selector(scope) {
        return Err(denied("invalid scope name"));
    }
    let scope = scopes.remove(scope).expect("scope key was present");
    let scope = scope.as_table().ok_or_else(|| denied("invalid scope"))?;
    let members = scope
        .get("secrets")
        .and_then(Value::as_array)
        .ok_or_else(|| denied("the scope requires an explicit secret list"))?;
    let mut names = BTreeSet::new();
    for member in members {
        let name = member
            .as_str()
            .ok_or_else(|| denied("invalid scope member"))?;
        if !names.insert(name.to_owned()) {
            return Err(denied("duplicate scope member"));
        }
    }
    if scope.len() != 1 || names.is_empty() {
        return Err(denied(
            "only explicit, nonempty secret membership is permitted",
        ));
    }
    if old_scope_names.is_none() && scopes.is_empty() {
        next.remove("scopes");
    }

    let old_profile = table(table(&old, "profiles")?, profile)?;
    let updated_profile = next
        .get_mut("profiles")
        .and_then(Value::as_table_mut)
        .and_then(|profiles| profiles.get_mut(profile))
        .and_then(Value::as_table_mut)
        .ok_or_else(|| denied("managed profile is missing"))?;
    for name in &names {
        let previous = table(old_profile, name)?;
        if previous.get("required").and_then(Value::as_bool) != Some(false) {
            return Err(denied(
                "scope members must be existing explicitly optional declarations",
            ));
        }
        let old_description = previous
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| denied("existing description is missing"))?;
        let target = updated_profile
            .get_mut(name)
            .and_then(Value::as_table_mut)
            .ok_or_else(|| denied("scope member declaration is missing"))?;
        let description = target
            .get("description")
            .and_then(Value::as_str)
            .ok_or_else(|| denied("updated description is missing"))?;
        if description.trim().is_empty() || description == old_description {
            return Err(denied(
                "every scope member must have a changed nonempty description",
            ));
        }
        target.insert("description".into(), Value::String(old_description.into()));
    }
    if next != old {
        return Err(denied(
            "changes outside the new scope and member descriptions are refused",
        ));
    }
    Ok(names.into_iter().collect())
}

#[derive(Clone, Copy)]
struct Ownership {
    uid: u32,
    gid: u32,
    mode: u32,
}

fn read_checked(path: &Path, max: u64, owner: Option<Ownership>) -> io::Result<String> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.is_file() || meta.nlink() != 1 || meta.len() > max {
        return Err(denied(
            "declaration input is not a bounded, unlinked regular file",
        ));
    }
    if owner.is_some_and(|o| {
        meta.uid() != o.uid || meta.gid() != o.gid || meta.mode() & 0o7777 != o.mode
    }) {
        return Err(denied("unsafe declaration file ownership or mode"));
    }
    let mut content = String::new();
    file.take(max + 1).read_to_string(&mut content)?;
    if content.len() as u64 > max {
        return Err(denied("declaration file is too large"));
    }
    Ok(content)
}

fn staging_path(path: &Path) -> PathBuf {
    let mut name = std::ffi::OsString::from(".amend-staged-");
    name.push(path.file_name().expect("managed file has a name"));
    path.with_file_name(name)
}

/// Called only under the exclusive boundary lock for reserved staging paths.
fn clear_stage(path: &Path, owner: Ownership) -> io::Result<()> {
    let stage = staging_path(path);
    match fs::symlink_metadata(&stage) {
        Ok(meta)
            if meta.is_file()
                && meta.nlink() == 1
                && (meta.uid() == 0 || meta.uid() == owner.uid)
                && matches!(meta.mode() & 0o7777, 0o600 | 0o444) =>
        {
            fs::remove_file(&stage)?;
            File::open(stage.parent().expect("managed staging path has a parent"))?.sync_all()
        }
        Ok(_) => Err(denied("unsafe declaration staging file")),
        Err(e) if e.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(e) => Err(e),
    }
}

fn atomic_write(path: &Path, content: &[u8], owner: Ownership) -> io::Result<()> {
    let parent = path.parent().expect("managed path is absolute");
    let staged = staging_path(path);
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&staged)?;
    let result = (|| {
        file.write_all(content)?;
        let meta = file.metadata()?;
        if meta.uid() != owner.uid || meta.gid() != owner.gid {
            // SAFETY: fchown only the new file descriptor, never an input path.
            if unsafe { libc::fchown(file.as_raw_fd(), owner.uid, owner.gid) } != 0 {
                return Err(io::Error::last_os_error());
            }
        }
        file.set_permissions(fs::Permissions::from_mode(owner.mode))?;
        file.sync_all()?;
        fs::rename(&staged, path)?;
        File::open(parent)?.sync_all()
    })();
    if result.is_err() {
        let _ = fs::remove_file(&staged);
    }
    result
}

fn update_integrity(pins: &str, template: &Path, before: &str, after: &str) -> io::Result<String> {
    let name = template
        .to_str()
        .ok_or_else(|| denied("non-UTF-8 declaration path"))?;
    let old_hash = digest(before.as_bytes());
    let new_hash = digest(after.as_bytes());
    let mut found = false;
    let mut result = String::with_capacity(pins.len());
    for row in pins.split_inclusive('\n') {
        if let Some((hash, path)) = row.trim_end_matches('\n').split_once("  ")
            && path == name
        {
            if found || hash != old_hash {
                return Err(denied("installed template integrity pin does not match"));
            }
            found = true;
            result.push_str(&new_hash);
            result.push_str(&row[hash.len()..]);
        } else {
            result.push_str(row);
        }
    }
    if !found {
        return Err(denied("installed template integrity pin is missing"));
    }
    Ok(result)
}

struct Layout {
    vault: PathBuf,
    template: PathBuf,
    integrity: PathBuf,
    journal: PathBuf,
    service: Ownership,
    installed: Ownership,
    journal_owner: Ownership,
}

impl Layout {
    fn runtime(&self) -> PathBuf {
        self.vault.join("secretspec.toml")
    }

    fn files(&self) -> [(PathBuf, Ownership); 3] {
        // Expose the new scope last, with the comparison and pins already durable.
        [
            (self.template.clone(), self.installed),
            (self.integrity.clone(), self.installed),
            (self.runtime(), self.service),
        ]
    }

    fn remove_journal(&self) -> io::Result<()> {
        fs::remove_file(&self.journal)?;
        File::open(
            self.journal
                .parent()
                .expect("journal is in protected share"),
        )?
        .sync_all()
    }
}

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
struct Journal {
    transaction: String,
    vault: PathBuf,
    profile: String,
    before: String,
    after: String,
    pins_before: String,
    pins_after: String,
}

impl Journal {
    fn file_states(&self) -> [(&str, &str); 3] {
        [
            (&self.before, &self.after),
            (&self.pins_before, &self.pins_after),
            (&self.before, &self.after),
        ]
    }

    fn check_current(&self, layout: &Layout) -> io::Result<bool> {
        let mut changed = false;
        for ((path, owner), (old, new)) in layout.files().into_iter().zip(self.file_states()) {
            let current = read_checked(&path, MAX_DOCUMENT, Some(owner))?;
            if current != old && current != new {
                return Err(denied(
                    "a managed file diverged from both recorded states; recovery refused",
                ));
            }
            changed |= current != old;
        }
        Ok(changed)
    }

    fn write_state(&self, layout: &Layout, committed: bool) -> io::Result<()> {
        for ((path, owner), (old, new)) in layout.files().into_iter().zip(self.file_states()) {
            let selected = if committed { new } else { old };
            if read_checked(&path, MAX_DOCUMENT, Some(owner))? != selected {
                atomic_write(&path, selected.as_bytes(), owner)?;
            }
        }
        Ok(())
    }
}

fn audit_error(error: audit::AuditError) -> io::Error {
    io::Error::other(error)
}

pub enum AmendmentOutcome {
    Applied,
    Kept,
    RolledBack,
    Discarded,
}

fn recover(layout: &Layout, profile: &str) -> io::Result<AmendmentOutcome> {
    let live = read_checked(&layout.journal, MAX_JOURNAL, Some(layout.journal_owner))?;
    let journal: Journal =
        serde_json::from_str(&live).map_err(|_| denied("invalid declaration recovery record"))?;
    let transaction = Uuid::parse_str(&journal.transaction)
        .map_err(|_| denied("invalid declaration transaction"))?;
    if journal.vault != layout.vault || journal.profile != profile {
        return Err(denied(
            "recovery record belongs to a different vault or profile",
        ));
    }
    validate_amendment(&journal.before, &journal.after, profile)?;
    if update_integrity(
        &journal.pins_before,
        &layout.template,
        &journal.before,
        &journal.after,
    )? != journal.pins_after
    {
        return Err(denied("invalid declaration recovery integrity data"));
    }
    let changed = journal.check_current(layout)?;
    for (path, owner) in layout.files() {
        clear_stage(&path, owner)?;
    }
    // A crash in SQLite can leave a hot rollback journal. Open the audit
    // database through its protected read-write verifier to let SQLite replay
    // it before the read-only transaction lookup.
    audit::verify(&layout.vault, Some(layout.service.uid)).map_err(audit_error)?;
    let outcome =
        audit::last_operation_outcome(&layout.vault, layout.service.uid, transaction, OPERATION)
            .map_err(audit_error)?;
    let disposition = match outcome {
        Some(Outcome::Success) => {
            journal.write_state(layout, true)?;
            AmendmentOutcome::Kept
        }
        Some(Outcome::Attempt) => {
            journal.write_state(layout, false)?;
            let mut attempt =
                audit::unterminated_attempt(&layout.vault, Some(layout.service.uid), transaction)
                    .map_err(audit_error)?
                    .ok_or_else(|| denied("declaration attempt changed during recovery"))?;
            attempt.phase = Outcome::Failure;
            attempt.result_code = Some(1);
            audit::append_event(&layout.vault, attempt).map_err(audit_error)?;
            AmendmentOutcome::RolledBack
        }
        Some(Outcome::Failure) if !changed => AmendmentOutcome::RolledBack,
        None if !changed => AmendmentOutcome::Discarded,
        _ => {
            return Err(denied(
                "declaration recovery could not establish the recorded outcome",
            ));
        }
    };
    layout.remove_journal()?;
    Ok(disposition)
}

fn apply(
    layout: &Layout,
    profile: &str,
    expected: &str,
    after: String,
    actor: String,
    reason: String,
) -> io::Result<()> {
    let before = read_checked(&layout.runtime(), MAX_DOCUMENT, Some(layout.service))?;
    if digest(before.as_bytes()) != expected {
        return Err(denied("runtime declaration digest changed"));
    }
    if read_checked(&layout.template, MAX_DOCUMENT, Some(layout.installed))? != before {
        return Err(denied(
            "runtime and installed declaration template have drifted",
        ));
    }
    let names = validate_amendment(&before, &after, profile)?;
    let pins_before = read_checked(&layout.integrity, MAX_DOCUMENT, Some(layout.installed))?;
    let pins_after = update_integrity(&pins_before, &layout.template, &before, &after)?;
    let transaction = Uuid::new_v4();
    let journal = Journal {
        transaction: transaction.to_string(),
        vault: layout.vault.clone(),
        profile: profile.into(),
        before,
        after,
        pins_before,
        pins_after,
    };
    let attempt = AppendEventRequest {
        operation: OPERATION.into(),
        phase: Outcome::Attempt,
        transaction,
        actor,
        client: ClientFamily::Unknown,
        reason_sha256: Some(reason),
        command_basename: None,
        names,
        result_code: None,
        expected_uid: Some(layout.service.uid),
    };

    // A durable recovery record always precedes both the audit attempt and all
    // writes. The terminal event decides commit vs rollback after a crash.
    let bytes =
        serde_json::to_vec(&journal).map_err(|_| denied("cannot encode recovery record"))?;
    if bytes.len() as u64 > MAX_JOURNAL {
        return Err(denied("declaration recovery record is too large"));
    }
    clear_stage(&layout.journal, layout.journal_owner)?;
    atomic_write(&layout.journal, &bytes, layout.journal_owner)?;
    let operation = (|| {
        audit::append_event(&layout.vault, attempt.clone()).map_err(audit_error)?;
        journal.write_state(layout, true)?;
        audit::append_event(
            &layout.vault,
            AppendEventRequest {
                phase: Outcome::Success,
                result_code: Some(0),
                ..attempt
            },
        )
        .map_err(audit_error)?;
        Ok(())
    })();
    if let Err(error) = operation {
        recover(layout, profile)?;
        return Err(error);
    }
    layout.remove_journal()
}

/// The exact reviewed declaration bytes and the installed baseline they amend.
pub struct Amendment<'a> {
    pub path: &'a Path,
    pub reviewed_sha: &'a str,
    pub runtime_sha: &'a str,
}

fn is_sha256(hash: &str) -> bool {
    hash.len() == 64
        && hash
            .bytes()
            .all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f'))
}

/// Entry point for the authenticated public CLI only.
pub fn run(reviewed: Option<Amendment<'_>>, reason: &str) -> io::Result<AmendmentOutcome> {
    if unsafe { libc::geteuid() } != 0 {
        return Err(denied("declaration amendments require authenticated root"));
    }
    let host = platform::host();
    if let Some(message) = platform::lifecycle_refusal_for(host, platform::BROKER_PATH, OPERATION) {
        return Err(io::Error::other(message));
    }
    let _installation_guard = installation_lock()?;
    config::protect_shared_directory(&share_root()).map_err(io::Error::other)?;
    let client = Path::new(platform::client_path(host));
    let broker = Path::new(platform::BROKER_PATH);
    for path in [client, broker, Path::new(platform::CONFIG_PATH)] {
        config::protect_shared_path(path).map_err(io::Error::other)?;
    }
    let initial_vault = config::single_pool_vault()
        .map_err(io::Error::other)?
        .ok_or_else(|| denied("installed declaration boundary is unavailable"))?;
    let _guard = boundary_guard(&initial_vault, true, reviewed.is_none())?
        .ok_or_else(|| denied("installed declaration boundary is unavailable"))?;
    verify_vault_route(Some(&initial_vault))?;
    if std::env::current_exe()?.canonicalize()? != client.canonicalize()?
        || crate::version_pair::installed_version(client).as_deref()
            != Some(crate::version_pair::VERSION)
        || digest(&fs::read(client)?) != digest(&fs::read(broker)?)
    {
        return Err(denied(
            "amendment requires the matched installed client and broker",
        ));
    }
    let (cfg, uid) = config::installed_pool(None).map_err(io::Error::other)?;
    crate::broker::require_boundary(&cfg, uid).map_err(|_| denied("unsafe managed vault"))?;
    let share = share_root().join("sudo-secretspec");
    config::protect_shared_directory(&share).map_err(io::Error::other)?;
    config::protect_shared_directory(cfg.vault_realpath.parent().expect("vault has parent"))
        .map_err(io::Error::other)?;
    let template = share.join("secretspec.toml");
    if cfg.declarations.as_deref() != Some(template.as_path()) {
        return Err(denied(
            "an installer-managed comparison template is required",
        ));
    }
    let integrity = share.join("MANIFEST.sha256");
    let runtime_gid = fs::symlink_metadata(cfg.vault_realpath.join("secretspec.toml"))?.gid();
    let installed_gid = crate::install::ensure_service_group(host, &cfg.service_group, false)
        .map_err(io::Error::other)?;
    let layout = Layout {
        vault: cfg.vault_realpath.clone(),
        template,
        integrity,
        journal: share.join(JOURNAL),
        service: Ownership {
            uid,
            gid: runtime_gid,
            mode: 0o600,
        },
        installed: Ownership {
            uid,
            gid: installed_gid,
            mode: 0o444,
        },
        journal_owner: Ownership {
            uid: 0,
            gid: 0,
            mode: 0o600,
        },
    };
    for (path, _) in layout.files() {
        if crate::drift::has_extended_acl(host, &path) {
            return Err(denied(
                "managed declaration files must be free of extended ACLs",
            ));
        }
    }
    let reason = crate::broker::reason_sha256(reason)
        .ok_or_else(|| denied("a nonempty audit reason is required"))?;
    match reviewed {
        Some(Amendment {
            path,
            reviewed_sha,
            runtime_sha,
        }) => {
            if !is_sha256(runtime_sha) || !is_sha256(reviewed_sha) {
                return Err(denied(
                    "reviewed and runtime digests must be lowercase SHA-256",
                ));
            }
            if !path.is_absolute() || path.canonicalize()? != path {
                return Err(denied(
                    "reviewed input must use an absolute, canonical path",
                ));
            }
            let owner = std::env::var("SUDO_UID")
                .ok()
                .and_then(|s| s.parse::<u32>().ok())
                .unwrap_or(0);
            let meta = fs::symlink_metadata(path)?;
            if meta.uid() != owner
                || meta.mode() & 0o022 != 0
                || crate::drift::has_extended_acl(host, path)
            {
                return Err(denied(
                    "reviewed input must belong to the invoking operator",
                ));
            }
            let after = read_checked(
                path,
                MAX_DOCUMENT,
                Some(Ownership {
                    uid: owner,
                    gid: meta.gid(),
                    mode: meta.mode() & 0o7777,
                }),
            )?;
            if digest(after.as_bytes()) != reviewed_sha {
                return Err(denied("reviewed declaration digest changed"));
            }
            let actor = std::env::var("SUDO_USER").unwrap_or_else(|_| "root".into());
            apply(&layout, &cfg.profile, runtime_sha, after, actor, reason)?;
            Ok(AmendmentOutcome::Applied)
        }
        None => recover(&layout, &cfg.profile),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const OLD: &str = r#"[project]
name = "amendment-test"
revision = "1.0"
[profiles.default]
CERT = { description = "Old certificate", required = false }
PASSWORD = { description = "Old passphrase", required = false }
UNCHANGED = { description = "Unchanged", required = true }
[scopes.existing]
secrets = ["UNCHANGED"]
"#;
    const SCOPE: &str = "\n[scopes.signing]\nsecrets = [\"CERT\", \"PASSWORD\"]\n";

    fn revised() -> String {
        OLD.replace("Old ", "New ") + SCOPE
    }

    fn layout(dir: &Path) -> Layout {
        let vault = dir.join("vault");
        fs::create_dir(&vault).unwrap();
        fs::set_permissions(&vault, fs::Permissions::from_mode(0o700)).unwrap();
        let meta = fs::metadata(&vault).unwrap();
        let service = Ownership {
            uid: meta.uid(),
            gid: meta.gid(),
            mode: 0o600,
        };
        let installed = Ownership {
            mode: 0o444,
            ..service
        };
        let layout = Layout {
            vault,
            template: dir.join("secretspec.toml"),
            integrity: dir.join("MANIFEST.sha256"),
            journal: dir.join(JOURNAL),
            service,
            installed,
            journal_owner: service,
        };
        atomic_write(&layout.runtime(), OLD.as_bytes(), service).unwrap();
        atomic_write(&layout.template, OLD.as_bytes(), installed).unwrap();
        atomic_write(&layout.integrity, pins(&layout).as_bytes(), installed).unwrap();
        // This looks like a value store to the amendment. It must not be opened,
        // parsed, or rewritten, even with undecodable bytes.
        fs::write(layout.vault.join("secrets.db"), [0xff, 0, 0xff]).unwrap();
        layout
    }

    fn pins(layout: &Layout) -> String {
        format!(
            "{}  {}\n",
            digest(OLD.as_bytes()),
            layout.template.display()
        )
    }

    fn audit_attempt(layout: &Layout, transaction: Uuid) -> AppendEventRequest {
        AppendEventRequest {
            operation: OPERATION.into(),
            phase: Outcome::Attempt,
            transaction,
            actor: "operator".into(),
            client: ClientFamily::Unknown,
            reason_sha256: crate::broker::reason_sha256("test recovery"),
            command_basename: None,
            names: vec!["CERT".into(), "PASSWORD".into()],
            result_code: None,
            expected_uid: Some(layout.service.uid),
        }
    }

    #[test]
    fn accepts_exact_pair_and_refuses_broader_edits() {
        let next = revised();
        assert_eq!(
            validate_amendment(OLD, &next, "default").unwrap(),
            ["CERT", "PASSWORD"]
        );
        for changed in [
            next.replace("required = false", "required = true"),
            next.replace("Unchanged", "Modified"),
            next.replace("secrets = [\"UNCHANGED\"]", "secrets = [\"CERT\"]"),
            next.replace("\"CERT\", \"PASSWORD\"", "\"CERT\""),
            next.replace(
                "\"CERT\", \"PASSWORD\"",
                "\"CERT\", \"PASSWORD\", \"PASSWORD\"",
            ),
            next.replace("name = \"amendment-test\"", "name = \"elsewhere\""),
            next + "\n[scopes.other]\nsecrets = [\"UNCHANGED\"]\n",
        ] {
            assert!(validate_amendment(OLD, &changed, "default").is_err());
        }
    }

    #[test]
    fn installs_reviewed_bytes_and_audits_without_opening_the_value_store() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = layout(tmp.path());
        let next = revised();
        apply(
            &layout,
            "default",
            &digest(OLD.as_bytes()),
            next.clone(),
            "operator".into(),
            crate::broker::reason_sha256("test amendment").unwrap(),
        )
        .unwrap();
        assert_eq!(fs::read_to_string(&layout.template).unwrap(), next);
        assert_eq!(fs::read_to_string(layout.runtime()).unwrap(), next);
        assert_eq!(
            fs::read_to_string(&layout.integrity).unwrap(),
            update_integrity(&pins(&layout), &layout.template, OLD, &next).unwrap()
        );
        assert_eq!(
            fs::read(layout.vault.join("secrets.db")).unwrap(),
            [0xff, 0, 0xff]
        );
        assert_eq!(
            audit::verify(&layout.vault, Some(layout.service.uid))
                .unwrap()
                .count,
            2
        );
        assert!(!layout.journal.exists());
        assert!(
            apply(
                &layout,
                "default",
                &digest(OLD.as_bytes()),
                next,
                "operator".into(),
                crate::broker::reason_sha256("stale confirmation").unwrap(),
            )
            .is_err()
        );
    }

    #[test]
    fn rejects_existing_drift_and_unsafe_paths() {
        let tmp = tempfile::tempdir().unwrap();
        let layout = layout(tmp.path());
        let target = tmp.path().join("different");
        fs::write(&target, OLD).unwrap();
        fs::remove_file(&layout.template).unwrap();
        std::os::unix::fs::symlink(&target, &layout.template).unwrap();
        assert!(
            apply(
                &layout,
                "default",
                &digest(OLD.as_bytes()),
                revised(),
                "operator".into(),
                "a".repeat(64)
            )
            .is_err()
        );
        fs::remove_file(&layout.template).unwrap();
        atomic_write(&layout.template, b"operator drift", layout.installed).unwrap();
        assert!(
            apply(
                &layout,
                "default",
                &digest(OLD.as_bytes()),
                revised(),
                "operator".into(),
                "a".repeat(64)
            )
            .is_err()
        );
        assert_eq!(fs::read_to_string(layout.runtime()).unwrap(), OLD);
        assert!(!layout.journal.exists());
    }

    #[test]
    fn recovers_interrupted_writes_using_the_audit_outcome() {
        for committed in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let layout = layout(tmp.path());
            let transaction = Uuid::new_v4();
            let new = revised();
            let before = pins(&layout);
            let after = update_integrity(&before, &layout.template, OLD, &new).unwrap();
            let journal = Journal {
                transaction: transaction.to_string(),
                vault: layout.vault.clone(),
                profile: "default".into(),
                before: OLD.into(),
                after: new.clone(),
                pins_before: before.clone(),
                pins_after: after.clone(),
            };
            atomic_write(
                &layout.journal,
                &serde_json::to_vec(&journal).unwrap(),
                layout.journal_owner,
            )
            .unwrap();
            let attempt = audit_attempt(&layout, transaction);
            audit::append_event(&layout.vault, attempt.clone()).unwrap();
            atomic_write(&layout.template, new.as_bytes(), layout.installed).unwrap();
            fs::write(staging_path(&layout.runtime()), b"interrupted write").unwrap();
            fs::set_permissions(
                staging_path(&layout.runtime()),
                fs::Permissions::from_mode(0o600),
            )
            .unwrap();
            if committed {
                // Recover even if the terminal audit is present but the final
                // state has not survived. Production syncs files before success.
                audit::append_event(
                    &layout.vault,
                    AppendEventRequest {
                        phase: Outcome::Success,
                        result_code: Some(0),
                        ..attempt
                    },
                )
                .unwrap();
            }
            let outcome = recover(&layout, "default").unwrap();
            assert!(matches!(
                (committed, outcome),
                (true, AmendmentOutcome::Kept) | (false, AmendmentOutcome::RolledBack)
            ));
            let (manifest, integrity) = if committed {
                (new.as_str(), after)
            } else {
                (OLD, before)
            };
            assert_eq!(fs::read_to_string(layout.runtime()).unwrap(), manifest);
            assert_eq!(fs::read_to_string(&layout.template).unwrap(), manifest);
            assert_eq!(fs::read_to_string(&layout.integrity).unwrap(), integrity);
            assert!(!layout.journal.exists());
            assert!(!staging_path(&layout.runtime()).exists());
            assert_eq!(
                audit::verify(&layout.vault, Some(layout.service.uid))
                    .unwrap()
                    .count,
                2
            );
        }
    }

    #[test]
    fn discards_a_pre_attempt_journal_but_refuses_unexplained_drift() {
        for drifted in [false, true] {
            let tmp = tempfile::tempdir().unwrap();
            let layout = layout(tmp.path());
            let new = revised();
            let old_pins = pins(&layout);
            let new_pins = update_integrity(&old_pins, &layout.template, OLD, &new).unwrap();
            let journal = Journal {
                transaction: Uuid::new_v4().to_string(),
                vault: layout.vault.clone(),
                profile: "default".into(),
                before: OLD.into(),
                after: new,
                pins_before: old_pins,
                pins_after: new_pins,
            };
            atomic_write(
                &layout.journal,
                &serde_json::to_vec(&journal).unwrap(),
                layout.journal_owner,
            )
            .unwrap();
            if drifted {
                atomic_write(&layout.template, b"unrecorded bytes", layout.installed).unwrap();
                assert!(recover(&layout, "default").is_err());
                assert!(layout.journal.exists());
                assert_eq!(fs::read(&layout.template).unwrap(), b"unrecorded bytes");
            } else {
                assert!(matches!(
                    recover(&layout, "default").unwrap(),
                    AmendmentOutcome::Discarded
                ));
                assert!(!layout.journal.exists());
                assert_eq!(fs::read_to_string(&layout.template).unwrap(), OLD);
            }
            assert_eq!(fs::read_to_string(layout.runtime()).unwrap(), OLD);
            assert_eq!(
                audit::verify(&layout.vault, Some(layout.service.uid))
                    .unwrap()
                    .count,
                0
            );
        }
    }

    fn private_test_directory() -> tempfile::TempDir {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o700)).unwrap();
        dir
    }

    struct InheritedFdChild {
        pid: libc::pid_t,
        release_write_fd: libc::c_int,
    }

    impl InheritedFdChild {
        /// Fork a child that inherits open fds (simulating the window between
        /// `fork()` and `execve()` before `O_CLOEXEC` closes them) and blocks
        /// on a pipe until dropped.
        fn spawn() -> Self {
            let mut fds = [0 as libc::c_int; 2];
            // SAFETY: valid two-element buffer.
            assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
            // SAFETY: child executes only async-signal-safe syscalls.
            let pid = unsafe { libc::fork() };
            if pid < 0 {
                let err = io::Error::last_os_error();
                unsafe {
                    libc::close(fds[0]);
                    libc::close(fds[1]);
                }
                panic!("fork failed: {err}");
            }
            if pid == 0 {
                unsafe {
                    libc::close(fds[1]);
                    let mut byte = 0u8;
                    let _ = libc::read(fds[0], (&raw mut byte).cast(), 1);
                    libc::close(fds[0]);
                    libc::_exit(0);
                }
            }
            unsafe { libc::close(fds[0]) };
            Self {
                pid,
                release_write_fd: fds[1],
            }
        }
    }

    impl Drop for InheritedFdChild {
        fn drop(&mut self) {
            unsafe {
                libc::close(self.release_write_fd);
                let mut status: libc::c_int = 0;
                libc::waitpid(self.pid, &mut status, 0);
            }
        }
    }

    #[test]
    fn installation_lock_excludes_a_second_bootstrap_and_refuses_unsafe_metadata() {
        let dir = private_test_directory();
        let path = dir.path().join("lifecycle.lock");
        let uid = fs::metadata(dir.path()).unwrap().uid();
        let first = lock_installation_file(&path, uid).unwrap();
        assert_eq!(
            lock_installation_file(&path, uid).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(first);
        drop(lock_installation_file(&path, uid).unwrap());
        fs::set_permissions(&path, fs::Permissions::from_mode(0o644)).unwrap();
        assert!(lock_installation_file(&path, uid).is_err());
        fs::remove_file(&path).unwrap();
        std::os::unix::fs::symlink("absent", &path).unwrap();
        assert!(lock_installation_file(&path, uid).is_err());
    }

    #[test]
    fn transition_locks_both_vaults_without_relocking_the_same_inode() {
        let old = private_test_directory();
        let new = private_test_directory();
        let outgoing = lock_directory(old.path(), true).unwrap();
        assert!(second_lock(old.path(), Some(&outgoing)).unwrap().is_none());
        // Both locks remain held across the route change.
        let incoming = second_lock(new.path(), Some(&outgoing)).unwrap().unwrap();
        assert_eq!(
            lock_directory(old.path(), false).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            lock_directory(new.path(), false).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(incoming);
        drop(lock_directory(new.path(), false).unwrap());
        drop(outgoing);
    }

    #[test]
    fn refuses_a_lock_that_unrelated_users_could_open() {
        let dir = tempfile::tempdir().unwrap();
        fs::set_permissions(dir.path(), fs::Permissions::from_mode(0o755)).unwrap();
        assert!(lock_directory(dir.path(), true).is_err());
    }

    #[test]
    fn shared_consumers_and_exclusive_amendments_serialize() {
        let dir = private_test_directory();
        let read = lock_directory(dir.path(), false).unwrap();
        drop(lock_directory(dir.path(), false).unwrap());
        assert_eq!(
            lock_directory(dir.path(), true).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(read);
        let write = lock_directory(dir.path(), true).unwrap();
        assert_eq!(
            lock_directory(dir.path(), false).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        assert_eq!(
            lock_directory(dir.path(), true).unwrap_err().kind(),
            io::ErrorKind::WouldBlock
        );
        drop(write);
        drop(lock_directory(dir.path(), true).unwrap());
    }

    #[test]
    fn lock_unlock_clears_inherited_fd_lock_before_child_exec() {
        let dir = private_test_directory();
        let dir2 = private_test_directory();
        let uid = fs::metadata(dir.path()).unwrap().uid();

        // Plain `drop(FlockGuard)` on `lock_directory` must issue `LOCK_UN`.
        let read = lock_directory(dir.path(), false).unwrap();
        let child = InheritedFdChild::spawn();
        drop(read);
        let write = lock_directory(dir.path(), true).expect("LOCK_UN must clear inherited fd");
        drop(write);
        drop(child);

        // Plain `drop(Option<FlockGuard>)` returned by `boundary_guard` and
        // `second_lock` must also issue `LOCK_UN` (regression test for #68).
        if let Some(guard) = boundary_guard(dir.path(), false, true).unwrap() {
            let incoming = second_lock(dir2.path(), Some(&guard)).unwrap().unwrap();
            let child = InheritedFdChild::spawn();
            drop(incoming);
            drop(guard);
            let write1 =
                lock_directory(dir.path(), true).expect("boundary_guard drop must issue LOCK_UN");
            let write2 =
                lock_directory(dir2.path(), true).expect("second_lock drop must issue LOCK_UN");
            drop(write1);
            drop(write2);
            drop(child);
        }

        // Plain `drop(FlockGuard)` on `lock_installation_file` must issue `LOCK_UN`.
        let inst_path = dir.path().join("lifecycle.lock");
        let first = lock_installation_file(&inst_path, uid).unwrap();
        let child = InheritedFdChild::spawn();
        drop(first);
        let second =
            lock_installation_file(&inst_path, uid).expect("LOCK_UN must clear inherited fd");
        drop(second);
        drop(child);
    }

    #[test]
    fn lock_handoffs_succeed_under_concurrent_subprocess_spawning() {
        use std::process::{Command, Stdio};
        use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
        use std::sync::{Arc, Barrier};

        let old = private_test_directory();
        let new = private_test_directory();
        let inst_path = old.path().join("lifecycle.lock");
        let uid = fs::metadata(old.path()).unwrap().uid();

        let stop = Arc::new(AtomicBool::new(false));
        let spawns = Arc::new(AtomicUsize::new(0));
        let start = Arc::new(Barrier::new(3));
        let mut spawners = Vec::new();
        for _ in 0..2 {
            let stop = Arc::clone(&stop);
            let spawns = Arc::clone(&spawns);
            let start = Arc::clone(&start);
            spawners.push(std::thread::spawn(move || {
                start.wait();
                while !stop.load(Ordering::Relaxed) {
                    let status = Command::new("/bin/sh")
                        .args(["-c", ":"])
                        .env("SUDO_SECRETSPEC_LOCK_STRESS", "1")
                        .stdout(Stdio::null())
                        .stderr(Stdio::null())
                        .status()
                        .expect("spawn /bin/sh");
                    assert!(status.success());
                    spawns.fetch_add(1, Ordering::Relaxed);
                }
            }));
        }

        start.wait();
        for _ in 0..150 {
            let read = lock_directory(old.path(), false).unwrap();
            drop(lock_directory(old.path(), false).unwrap());
            assert_eq!(
                lock_directory(old.path(), true).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            drop(read);

            let outgoing = lock_directory(old.path(), true).unwrap();
            assert_eq!(
                lock_directory(old.path(), false).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            let incoming = second_lock(new.path(), Some(&outgoing)).unwrap().unwrap();
            assert_eq!(
                lock_directory(new.path(), false).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            drop(incoming);
            drop(lock_directory(new.path(), false).unwrap());
            drop(outgoing);
            drop(lock_directory(old.path(), true).unwrap());

            let first = lock_installation_file(&inst_path, uid).unwrap();
            assert_eq!(
                lock_installation_file(&inst_path, uid).unwrap_err().kind(),
                io::ErrorKind::WouldBlock
            );
            drop(first);
            drop(lock_installation_file(&inst_path, uid).unwrap());
        }

        stop.store(true, Ordering::Relaxed);
        for handle in spawners {
            handle.join().unwrap();
        }
        assert!(spawns.load(Ordering::Relaxed) > 0);
    }
}
