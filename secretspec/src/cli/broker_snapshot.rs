use miette::{IntoDiagnostic, Result, miette};
use secrecy::{ExposeSecret, SecretString, zeroize::Zeroizing};
use serde::Deserialize;
use std::collections::BTreeMap;
use std::io::Read;
use std::path::{Path, PathBuf};
use std::process::Stdio;
use std::time::Duration;
use tokio::io::AsyncReadExt;

const LIMIT: u64 = 256 * 1024;

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Policy {
    client: PathBuf,
    target: PathBuf,
    pool: String,
    scope: String,
    #[serde(deserialize_with = "unique_map")]
    names: BTreeMap<String, bool>,
}

#[derive(Deserialize)]
struct Snapshot(#[serde(deserialize_with = "unique_map")] BTreeMap<String, Option<SecretString>>);

fn unique_map<'de, D, V>(deserializer: D) -> std::result::Result<BTreeMap<String, V>, D::Error>
where
    D: serde::Deserializer<'de>,
    V: Deserialize<'de>,
{
    struct Visitor<V>(std::marker::PhantomData<V>);
    impl<'de, V: Deserialize<'de>> serde::de::Visitor<'de> for Visitor<V> {
        type Value = BTreeMap<String, V>;

        fn expecting(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
            formatter.write_str("an object with unique names")
        }

        fn visit_map<A: serde::de::MapAccess<'de>>(
            self,
            mut entries: A,
        ) -> std::result::Result<Self::Value, A::Error> {
            let mut result = BTreeMap::new();
            while let Some((name, value)) = entries.next_entry()? {
                if result.insert(name, value).is_some() {
                    return Err(serde::de::Error::custom("duplicate name"));
                }
            }
            Ok(result)
        }
    }

    deserializer.deserialize_map(Visitor(std::marker::PhantomData))
}

fn decode(
    bytes: &[u8],
    names: &BTreeMap<String, bool>,
) -> Result<BTreeMap<String, Option<SecretString>>> {
    let Snapshot(snapshot) =
        serde_json::from_slice(bytes).map_err(|_| miette!("Invalid broker snapshot"))?;
    if snapshot.keys().ne(names.keys()) {
        return Err(miette!("Broker declarations differ from the approved names"));
    }
    for (name, value) in &snapshot {
        if let Some(value) = value
            && (!names[name] || value.expose_secret().contains('\0'))
        {
            return Err(miette!("Broker value is not permitted by the approved policy"));
        }
    }
    Ok(snapshot)
}

pub(super) fn load(
    policy_path: &Path,
    target: Option<&String>,
    reason: Option<&str>,
) -> Result<BTreeMap<String, Option<SecretString>>> {
    let mut bytes = Vec::new();
    let file = std::fs::File::open(policy_path).into_diagnostic()?;
    if !file.metadata().into_diagnostic()?.is_file() {
        return Err(miette!("Broker fixture policy must be a regular file"));
    }
    file.take(LIMIT + 1).read_to_end(&mut bytes).into_diagnostic()?;
    if bytes.len() as u64 > LIMIT {
        return Err(miette!("Broker fixture policy exceeds the size limit"));
    }
    let policy: Policy =
        serde_json::from_slice(&bytes).map_err(|_| miette!("Invalid broker fixture policy"))?;
    let target = target.map(Path::new).ok_or_else(|| miette!("Missing target"))?;
    if target != policy.target
        || !target.is_absolute()
        || target.canonicalize().ok().as_deref() != Some(target)
        || !policy.client.is_absolute()
    {
        return Err(miette!("Broker fixture requires its approved absolute client and target"));
    }
    let reason = reason.filter(|reason| !reason.trim().is_empty())
        .ok_or_else(|| miette!("Broker fixture requires an audit reason"))?;
    for name in policy.names.keys() {
        if name.is_empty()
            || !name.bytes().all(|byte| byte.is_ascii_alphanumeric() || byte == b'_')
            || name == "PATH"
            || name.starts_with("LD_")
            || name.starts_with("DYLD_")
            || name.starts_with("SECRETSPEC_")
            || std::env::var_os(name).is_some()
        {
            return Err(miette!("Broker fixture policy contains an unsafe or inherited name"));
        }
    }
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .into_diagnostic()?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(30), fetch(&policy, reason))
            .await
            .map_err(|_| miette!("Broker snapshot timed out"))?
    })
}

async fn fetch(policy: &Policy, reason: &str) -> Result<BTreeMap<String, Option<SecretString>>> {
    let mut child = tokio::process::Command::new(&policy.client)
        .arg("--pool")
        .arg(&policy.pool)
        .arg("scoped-snapshot")
        .arg(format!("--scope={}", policy.scope))
        .arg(format!("--reason={reason}"))
        .arg("--target")
        .arg(&policy.target)
        .env_clear()
        .env("PATH", "/usr/bin:/bin")
        .env("LANG", "C")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null())
        .kill_on_drop(true)
        .spawn()
        .map_err(|_| miette!("Cannot start broker snapshot client"))?;
    let mut bytes = Zeroizing::new(Vec::new());
    child.stdout.take().expect("piped stdout").take(LIMIT + 1)
        .read_to_end(&mut bytes).await
        .map_err(|_| miette!("Cannot read broker snapshot"))?;
    if bytes.len() as u64 > LIMIT {
        return Err(miette!("Broker snapshot exceeds the size limit"));
    }
    if !child.wait().await.is_ok_and(|status| status.success()) {
        return Err(miette!("Broker snapshot was denied or failed"));
    }
    decode(&bytes, &policy.names)
}

#[test]
fn snapshot_requires_complete_unique_and_approved_entries() {
    let names = [("ALLOWED".into(), true), ("EXCLUDED".into(), false)].into();
    assert!(decode(br#"{"ALLOWED":"test","EXCLUDED":null}"#, &names).is_ok());
    for bytes in [
        br#"{"ALLOWED":"test"}"#.as_slice(),
        br#"{"ALLOWED":"test","ALLOWED":"test","EXCLUDED":null}"#,
        br#"{"ALLOWED":"test","EXCLUDED":"unexpected"}"#,
        br#"{"ALLOWED":"test","EXCLUDED":null,"EXTRA":null}"#,
        br#"{"ALLOWED":"\u0000","EXCLUDED":null}"#,
        br#"{"ALLOWED":"test","EXCLUDED":"#,
    ] {
        assert!(decode(bytes, &names).is_err());
    }
}
