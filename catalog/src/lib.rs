mod bundle;
mod certificate;
mod chain;

pub use bundle::ca_bundle;
pub use certificate::Certificate;
use serde::Serialize;
use std::borrow::Cow;
use std::io;
use std::path::Path;

const ROOT: &str = "westarctica-root-ca";
const ISSUING: &str = "westarctica-issuing-ca";
const BUNDLE: &str = "westarctica-ca";
const BUNDLE_FILENAME: &str = "westarctica-ca.p7b";

const DEMO: Source = Source {
    filename: "demo-certificate",
    bytes: include_bytes!("../../fixtures/demo-certificate.pem"),
    provenance: "fixtures/demo-certificate.pem in riave/pkimgr. Self-signed for PKIMGR testing.",
};

// Populate each slot independently once its authentic public input and provenance
// are approved. The bundle is derived from the same records as the downloads.
const WESTARCTICA_ROOT: Option<Source> = None;
const WESTARCTICA_ISSUING: Option<Source> = None;

#[derive(Clone, Copy)]
struct Source {
    filename: &'static str,
    bytes: &'static [u8],
    provenance: &'static str,
}

#[derive(Serialize)]
pub struct Collection {
    pub id: &'static str,
    pub name: &'static str,
    pub chain: Option<&'static str>,
    pub certificates: Vec<Entry>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub bundle: Option<DownloadLink>,
}

#[derive(Serialize)]
pub struct Entry {
    pub id: &'static str,
    pub name: &'static str,
    pub demo: bool,
    #[serde(flatten)]
    parsed: Certificate<'static>,
    #[serde(skip)]
    filename: &'static str,
}

#[derive(Serialize)]
pub struct DownloadLink {
    pub id: &'static str,
    pub filename: &'static str,
}

pub struct Catalog {
    collections: Vec<Collection>,
    westarctica_bundle: Option<Vec<u8>>,
}

pub struct Download<'a> {
    pub filename: Cow<'static, str>,
    bytes: &'a [u8],
}

impl Download<'_> {
    pub fn save_to(&self, destination: &Path) -> io::Result<()> {
        std::fs::write(destination, self.bytes)
    }
}

impl Entry {
    fn load(
        id: &'static str,
        name: &'static str,
        demo: bool,
        source: Source,
    ) -> Result<Self, String> {
        let parsed = Certificate::parse(source.bytes, source.provenance)?;
        if !demo && (!parsed.is_ca || parsed.metadata.algorithm != "ML-DSA-87") {
            return Err(format!("{name} must be an ML-DSA-87 CA certificate"));
        }
        Ok(Self {
            id,
            name,
            demo,
            parsed,
            filename: source.filename,
        })
    }
}

impl Catalog {
    pub fn load() -> Result<Self, String> {
        let root = WESTARCTICA_ROOT
            .map(|source| Entry::load(ROOT, "Westarctica Root CA", false, source))
            .transpose()?;
        let issuing = WESTARCTICA_ISSUING
            .map(|source| Entry::load(ISSUING, "Westarctica Issuing CA", false, source))
            .transpose()?;
        let westarctica_bundle = match (&root, &issuing) {
            (Some(root), Some(issuing)) => Some(ca_bundle(&root.parsed, &issuing.parsed)?),
            (None, None) => None,
            _ => return Err("Westarctica requires both the root and issuing certificates".into()),
        };
        let collections = vec![
            Collection::new(
                "demo",
                "Demo",
                Some("Public test fixtures"),
                vec![Entry::load(
                    "demo-certificate",
                    "PKIMGR DEMO ONLY",
                    true,
                    DEMO,
                )?],
            ),
            Collection::new("dod", "DoD", None, vec![]),
            Collection {
                bundle: westarctica_bundle.as_ref().map(|_| DownloadLink {
                    id: BUNDLE,
                    filename: BUNDLE_FILENAME,
                }),
                ..Collection::new(
                    "westarctica",
                    "Grand Duchy of Westarctica",
                    Some("ML-DSA-87"),
                    root.into_iter().chain(issuing).collect(),
                )
            },
            Collection::new("basu-howard", "House of Basu-Howard", None, vec![]),
        ];
        Ok(Self {
            collections,
            westarctica_bundle,
        })
    }

    pub fn collections(&self) -> &[Collection] {
        &self.collections
    }

    pub fn download(&self, collection_id: &str, id: &str) -> Option<Download<'_>> {
        if collection_id == "westarctica" && id == BUNDLE {
            return self.westarctica_bundle.as_deref().map(|bytes| Download {
                filename: BUNDLE_FILENAME.into(),
                bytes,
            });
        }
        let collection = self
            .collections
            .iter()
            .find(|collection| collection.id == collection_id)?;
        let certificate = collection
            .certificates
            .iter()
            .find(|entry| entry.id == id)?;
        Some(Download {
            filename: format!(
                "{}.{}",
                certificate.filename,
                certificate.parsed.extension()
            )
            .into(),
            bytes: certificate.parsed.source(),
        })
    }
}

impl Collection {
    fn new(
        id: &'static str,
        name: &'static str,
        chain: Option<&'static str>,
        certificates: Vec<Entry>,
    ) -> Self {
        Self {
            id,
            name,
            chain,
            certificates,
            bundle: None,
        }
    }
}
