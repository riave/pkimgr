mod bundle;
mod certificate;
mod chain;
mod westarctica;

pub use bundle::ca_bundle;
pub use certificate::Certificate;
use serde::Serialize;
use std::borrow::Cow;
use std::io;
use std::path::Path;
pub use westarctica::WestarcticaCatalog;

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
}

#[derive(Serialize)]
pub struct DownloadLink {
    pub id: &'static str,
    pub filename: &'static str,
    #[serde(skip)]
    bytes: Vec<u8>,
}

pub struct Catalog {
    collections: Vec<Collection>,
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

impl Catalog {
    pub fn load() -> Result<Self, String> {
        let demo = Certificate::parse(
            include_bytes!("../../fixtures/demo-certificate.pem"),
            "fixtures/demo-certificate.pem in riave/pkimgr. Self-signed for PKIMGR testing.",
        )?;
        Ok(Self {
            collections: vec![
                Collection::new(
                    "demo",
                    "Demo",
                    Some("Public test fixtures"),
                    vec![Entry {
                        id: "demo-certificate",
                        name: "PKIMGR DEMO ONLY",
                        demo: true,
                        parsed: demo,
                    }],
                ),
                Collection::new("dod", "DoD", None, vec![]),
                Collection::new(
                    "westarctica",
                    "Grand Duchy of Westarctica",
                    Some("ML-DSA-87"),
                    vec![],
                ),
                Collection::new("basu-howard", "House of Basu-Howard", None, vec![]),
            ],
        })
    }

    pub fn load_westarctica_directory(
        path: &Path,
        kind: WestarcticaCatalog,
    ) -> Result<Self, String> {
        let collection = westarctica::load(path, kind)?;
        let mut catalog = Self::load()?;
        match kind {
            WestarcticaCatalog::Approved => {
                let current = catalog
                    .collections
                    .iter_mut()
                    .find(|entry| entry.id == collection.id)
                    .expect("Westarctica collection is defined");
                *current = collection;
            }
            WestarcticaCatalog::Test => catalog.collections.push(collection),
        }
        Ok(catalog)
    }

    pub fn collections(&self) -> &[Collection] {
        &self.collections
    }

    pub fn download(&self, collection_id: &str, id: &str) -> Option<Download<'_>> {
        let collection = self
            .collections
            .iter()
            .find(|collection| collection.id == collection_id)?;
        if let Some(bundle) = collection.bundle.as_ref().filter(|bundle| bundle.id == id) {
            return Some(Download {
                filename: bundle.filename.into(),
                bytes: &bundle.bytes,
            });
        }
        let certificate = collection
            .certificates
            .iter()
            .find(|entry| entry.id == id)?;
        Some(Download {
            filename: format!("{}.{}", certificate.id, certificate.parsed.extension()).into(),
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
