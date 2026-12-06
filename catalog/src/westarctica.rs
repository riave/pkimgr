use crate::{ca_bundle, Certificate, Collection, DownloadLink, Entry};
use serde::Deserialize;
use std::{borrow::Cow, fs, path::Path};
use x509_cert::der::DateTime;

#[derive(Clone, Copy)]
pub enum WestarcticaCatalog {
    Approved,
    Test,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct Provenance {
    source: String,
    approved_by: String,
    approved_on: String,
}

fn read(path: &Path) -> Result<Vec<u8>, String> {
    fs::read(path).map_err(|err| format!("Could not read {}: {err}", path.display()))
}

fn load_entry(
    directory: &Path,
    stem: &str,
    id: &'static str,
    name: &'static str,
    kind: WestarcticaCatalog,
) -> Result<Entry, String> {
    let record_path = directory.join(format!("{stem}.json"));
    let record: Provenance = serde_json::from_slice(&read(&record_path)?)
        .map_err(|err| format!("Invalid provenance in {}: {err}", record_path.display()))?;
    let source = record.source.trim();
    let approver = record.approved_by.trim();
    let date = record.approved_on;
    if source.is_empty()
        || approver.is_empty()
        || format!("{date}T00:00:00Z").parse::<DateTime>().is_err()
    {
        return Err(format!(
            "{} requires a source, an approver and a valid YYYY-MM-DD approval date",
            record_path.display()
        ));
    }
    let provenance = format!("{source}. Approved by {approver} on {date}.");
    let certificate_path = directory.join(format!("{stem}.cert"));
    let parsed = Certificate::from_source(Cow::Owned(read(&certificate_path)?), provenance)
        .map_err(|err| {
            format!(
                "Invalid certificate in {}: {err}",
                certificate_path.display()
            )
        })?;
    let demo = matches!(kind, WestarcticaCatalog::Test);
    if !demo && parsed.is_test_fixture {
        return Err(format!(
            "{name} is a PKIMGR test fixture and cannot be published"
        ));
    }
    Ok(Entry {
        id,
        name,
        demo,
        parsed,
    })
}

pub(crate) fn load(directory: &Path, kind: WestarcticaCatalog) -> Result<Collection, String> {
    let root = load_entry(
        directory,
        "root",
        "westarctica-root-ca",
        "Westarctica Root CA",
        kind,
    )?;
    let issuing = load_entry(
        directory,
        "issuing",
        "westarctica-issuing-ca",
        "Westarctica Issuing CA",
        kind,
    )?;
    let bytes = ca_bundle(&root.parsed, &issuing.parsed)?;
    let (id, name) = match kind {
        WestarcticaCatalog::Approved => ("westarctica", "Grand Duchy of Westarctica"),
        WestarcticaCatalog::Test => ("westarctica-test", "Westarctica test catalog"),
    };
    Ok(Collection {
        bundle: Some(DownloadLink {
            id: "westarctica-ca",
            filename: "westarctica-ca.p7b",
            bytes,
        }),
        ..Collection::new(id, name, Some("ML-DSA-87"), vec![root, issuing])
    })
}
