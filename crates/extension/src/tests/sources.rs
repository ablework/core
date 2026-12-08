use std::collections::BTreeMap;

use crate::http::{Fetcher, HttpResponse};
use crate::safari::locate_safari_resources;
use crate::sources::{DownloadPlan, ExtSource, ExtSpec};
use crate::{ExtError, Result};

struct MockFetcher {
    responses: BTreeMap<String, HttpResponse>,
}

impl Fetcher for MockFetcher {
    fn get(&self, url: &str) -> Result<HttpResponse> {
        self.responses
            .get(url)
            .cloned()
            .ok_or_else(|| ExtError::Fetch(format!("unexpected URL: {url}")))
    }
}

#[test]
fn parses_chrome_firefox_edge_safari_and_direct_specs() {
    let c1 = ExtSpec::parse("cjpalhdlnbpafiamejdnhcphjbkeiagm").unwrap();
    assert_eq!(c1.source, ExtSource::Chrome);
    assert_eq!(c1.id, "cjpalhdlnbpafiamejdnhcphjbkeiagm");

    let c2 = ExtSpec::parse(
        "https://chromewebstore.google.com/detail/ublock-origin/cjpalhdlnbpafiamejdnhcphjbkeiagm",
    )
    .unwrap();
    assert_eq!(c2.source, ExtSource::Chrome);
    assert_eq!(c2.id, "cjpalhdlnbpafiamejdnhcphjbkeiagm");

    let ff =
        ExtSpec::parse("https://addons.mozilla.org/en-US/firefox/addon/ublock-origin/").unwrap();
    assert_eq!(ff.source, ExtSource::Firefox);
    assert_eq!(ff.id, "ublock-origin");

    let edge = ExtSpec::parse(
        "https://microsoftedge.microsoft.com/addons/detail/ublock-origin/odfafepnkmbhccpbejgmiehpchacaeak",
    )
    .unwrap();
    assert_eq!(edge.source, ExtSource::Edge);
    assert_eq!(edge.id, "odfafepnkmbhccpbejgmiehpchacaeak");

    let safari = ExtSpec::parse("https://apps.apple.com/us/app/wipr/id1320666476").unwrap();
    assert_eq!(safari.source, ExtSource::Safari);
    assert_eq!(safari.id, "1320666476");
}

#[test]
fn resolves_firefox_amo_and_safari_app_store_via_mock_fetcher() {
    let mut responses = BTreeMap::new();
    responses.insert(
        "https://addons.mozilla.org/api/v5/addons/addon/ublock-origin/".to_owned(),
        HttpResponse {
            status: 200,
            body: br#"{
                "current_version": {
                    "version": "1.61.2",
                    "file": { "url": "https://addons.mozilla.org/firefox/downloads/file/4391/ublock_origin-1.61.2.xpi" }
                }
            }"#
            .to_vec(),
        },
    );
    responses.insert(
        "https://itunes.apple.com/lookup?id=1320666476".to_owned(),
        HttpResponse {
            status: 200,
            body: br#"{
                "results": [{
                    "trackId": 1320666476,
                    "trackName": "Wipr",
                    "bundleId": "com.giorgiocalderolla.Wipr-Mac",
                    "version": "1.60",
                    "sellerName": "Giorgio Calderolla"
                }]
            }"#
            .to_vec(),
        },
    );
    let fetcher = MockFetcher { responses };

    let ff = ExtSpec::parse("firefox:ublock-origin").unwrap();
    let plan = ff.resolve(&fetcher).unwrap();
    assert_eq!(
        plan,
        DownloadPlan::ArchiveUrl {
            url: "https://addons.mozilla.org/firefox/downloads/file/4391/ublock_origin-1.61.2.xpi"
                .to_owned(),
            filename: "ublock-origin.xpi".to_owned(),
            expected_version: Some("1.61.2".to_owned()),
        }
    );

    let sf = ExtSpec::parse("safari:1320666476").unwrap();
    match sf.resolve(&fetcher).unwrap() {
        DownloadPlan::SafariAppStoreMetadata(info) => {
            assert_eq!(info.track_name, "Wipr");
            assert_eq!(info.version.as_deref(), Some("1.60"));
        }
        other => panic!("expected Safari metadata, got {other:?}"),
    }
}

#[test]
fn locates_safari_web_extension_inside_app_bundle() {
    let dir = std::env::temp_dir().join("zeitgeist_safari_test_app");
    let _ = std::fs::remove_dir_all(&dir);
    let res = dir.join("Demo.app/Contents/PlugIns/Ext.appex/Contents/Resources");
    std::fs::create_dir_all(&res).unwrap();
    std::fs::write(
        res.join("manifest.json"),
        br#"{"manifest_version":3,"name":"SafariDemo"}"#,
    )
    .unwrap();

    let found = locate_safari_resources(&dir.join("Demo.app")).unwrap();
    assert_eq!(found, vec![res]);
    let _ = std::fs::remove_dir_all(&dir);
}
