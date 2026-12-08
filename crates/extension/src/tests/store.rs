use std::collections::BTreeMap;

use unveil::Options;

use crate::http::{Fetcher, HttpResponse};
use crate::sources::{ExtSpec, chrome_crx_url};
use crate::store::{ExtStore, InstallOutcome};
use crate::{ExtError, Result};

struct MapFetcher(BTreeMap<String, Vec<u8>>);

impl Fetcher for MapFetcher {
    fn get(&self, url: &str) -> Result<HttpResponse> {
        self.0
            .get(url)
            .cloned()
            .map(|body| HttpResponse { status: 200, body })
            .ok_or_else(|| ExtError::Fetch(format!("missing mock url {url}")))
    }
}

fn crc32(bytes: &[u8]) -> u32 {
    let mut crc = 0xFFFF_FFFFu32;
    for &b in bytes {
        crc ^= u32::from(b);
        for _ in 0..8 {
            let mask = (crc & 1).wrapping_neg();
            crc = (crc >> 1) ^ (0xEDB8_8320 & mask);
        }
    }
    !crc
}

fn build_crx3(files: &[(&str, &[u8])]) -> Vec<u8> {
    let mut zip = Vec::new();
    let mut cd = Vec::new();
    for (name, data) in files {
        let local_offset = zip.len() as u32;
        let crc = crc32(data);
        let len = data.len() as u32;
        let nb = name.as_bytes();
        let nl = nb.len() as u16;
        zip.extend_from_slice(b"PK\x03\x04");
        zip.extend_from_slice(&20u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(&crc.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&len.to_le_bytes());
        zip.extend_from_slice(&nl.to_le_bytes());
        zip.extend_from_slice(&0u16.to_le_bytes());
        zip.extend_from_slice(nb);
        zip.extend_from_slice(data);

        cd.extend_from_slice(b"PK\x01\x02");
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&20u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&crc.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&len.to_le_bytes());
        cd.extend_from_slice(&nl.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u16.to_le_bytes());
        cd.extend_from_slice(&0u32.to_le_bytes());
        cd.extend_from_slice(&local_offset.to_le_bytes());
        cd.extend_from_slice(nb);
    }
    let cd_offset = zip.len() as u32;
    let cd_size = cd.len() as u32;
    let count = files.len() as u16;
    zip.extend_from_slice(&cd);
    zip.extend_from_slice(b"PK\x05\x06");
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&count.to_le_bytes());
    zip.extend_from_slice(&cd_size.to_le_bytes());
    zip.extend_from_slice(&cd_offset.to_le_bytes());
    zip.extend_from_slice(&0u16.to_le_bytes());

    let mut crx = Vec::new();
    crx.extend_from_slice(b"Cr24");
    crx.extend_from_slice(&3u32.to_le_bytes());
    crx.extend_from_slice(&4u32.to_le_bytes());
    crx.extend_from_slice(b"hdr!");
    crx.extend_from_slice(&zip);
    crx
}

#[test]
fn store_installs_verifies_audits_diffs_and_removes_chrome_versions() {
    let root = std::env::temp_dir().join("zeitgeist_ext_store_test");
    let _ = std::fs::remove_dir_all(&root);
    let store = ExtStore::new(&root);

    let id = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    let crx_v1 = build_crx3(&[
        (
            "manifest.json",
            br#"{"manifest_version":3,"name":"TestExt","version":"1.0.0","permissions":["storage"],"background":{"service_worker":"bg.js"}}"#,
        ),
        ("bg.js", br#"const a = chrome.storage.local.get(["k"]); console.log(a);"#),
    ]);
    let crx_v2 = build_crx3(&[
        (
            "manifest.json",
            br#"{"manifest_version":3,"name":"TestExt","version":"2.0.0","permissions":["storage","cookies"],"host_permissions":["<all_urls>"],"background":{"service_worker":"bg.js"}}"#,
        ),
        (
            "bg.js",
            br#"const a = chrome.storage.local.get(["k"]); const b = chrome.cookies.getAll({}); console.log(a, b);"#,
        ),
    ]);

    let spec = ExtSpec::parse(&format!("chrome:{id}")).unwrap();
    let url = chrome_crx_url(id);

    let f1 = MapFetcher(BTreeMap::from([(url.clone(), crx_v1)]));
    let InstallOutcome::Installed {
        record: r1,
        audit: a1,
    } = store.install(&spec, &f1, &Options::default()).unwrap()
    else {
        panic!("expected installed v1");
    };
    assert_eq!(r1.version, "1.0.0");
    assert_eq!(a1.risk_score, 0);
    assert!(store.verify(&r1.key).unwrap());

    let f2 = MapFetcher(BTreeMap::from([(url, crx_v2)]));
    let InstallOutcome::Installed {
        record: r2,
        audit: a2,
    } = store.install(&spec, &f2, &Options::default()).unwrap()
    else {
        panic!("expected installed v2");
    };
    assert_eq!(r2.version, "2.0.0");
    assert!(
        a2.risk_score >= 40,
        "expected high risk score for cookies + <all_urls>, got {}",
        a2.risk_score
    );

    assert_eq!(store.list().unwrap().len(), 2);

    let diff = store.diff(&r1.key, &r2.key).unwrap();
    assert_eq!(diff.added_permissions, vec!["cookies"]);
    assert_eq!(diff.added_host_permissions, vec!["<all_urls>"]);
    assert!(
        diff.added_privileged_apis
            .iter()
            .any(|api| api == "webext.cookies.getAll")
    );

    store.remove(&r1.key).unwrap();
    assert_eq!(store.list().unwrap().len(), 1);
    let _ = std::fs::remove_dir_all(&root);
}
