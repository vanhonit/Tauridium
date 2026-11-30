//! Last visited page per service, restored when a service webview is created.
//!
//! Some services move the user to another regional host after sign-in (for example the
//! Zoho recipe starts on `www.zoho.com` but an India account lives on `mail.zoho.in`).
//! Reopening only the recipe start page then looks like a lost session. Tauridium records
//! the last normal page of each service and reopens it instead.
//!
//! Safety: only the scheme, host and path are stored (no query or fragment, so tokens and
//! other secrets never reach disk). Sign-in style pages are never recorded, and a recorded
//! page must belong to the same site as the service's configured start page.

use std::collections::HashMap;
use std::path::{Path, PathBuf};

use serde_json::{Map, Value};
use tauri::Url;

const FILE_NAME: &str = "service_last_pages.json";
const MAX_STORED_URL_LENGTH: usize = 2048;

/// Common multi-part public suffixes. `registrable_host` only needs to keep the obvious
/// regional families together; unknown suffixes fall back to the last two labels.
const MULTI_PART_SUFFIXES: &[&str] = &[
    "co.uk", "org.uk", "ac.uk", "gov.uk", "com.au", "net.au", "org.au", "co.jp", "ne.jp", "or.jp",
    "co.in", "net.in", "org.in", "co.nz", "com.br", "com.mx", "com.ar", "co.za", "com.sg",
    "com.my", "co.id", "com.tr", "com.es", "co.kr",
];

/// The part of a host that identifies the service behind it: `mail.zoho.in` -> `zoho`.
///
/// Regional deployments of one service often differ only in top-level domain
/// (`www.zoho.com` vs `mail.zoho.in`), so the suffix is dropped deliberately. This is a
/// guard against remembering unrelated sites, not a security boundary.
pub(super) fn site_label(host: &str) -> Option<String> {
    let host = host.trim_end_matches('.').to_ascii_lowercase();
    if host.is_empty() {
        return None;
    }
    if host.parse::<std::net::IpAddr>().is_ok() {
        return Some(host);
    }
    let labels: Vec<&str> = host.split('.').filter(|label| !label.is_empty()).collect();
    match labels.len() {
        0 => None,
        1 => Some(labels[0].to_string()),
        // Keep the registrable label: strip the suffix, including two-part suffixes.
        _ => {
            let last_two = labels[labels.len() - 2..].join(".");
            let keep = if MULTI_PART_SUFFIXES.contains(&last_two.as_str()) {
                3
            } else {
                2
            };
            Some(labels[labels.len().saturating_sub(keep)].to_string())
        }
    }
}

/// Reduce a page address to what may be stored: scheme, host, port and path only.
fn storable_page(url: &Url) -> Option<String> {
    if !matches!(url.scheme(), "http" | "https") {
        return None;
    }
    let host = url.host_str()?;
    if is_sign_in_page(host, url.path()) {
        return None;
    }
    let end = url.as_str().find(['?', '#']).unwrap_or(url.as_str().len());
    let page = &url.as_str()[..end];
    (page.len() <= MAX_STORED_URL_LENGTH).then(|| page.to_string())
}

/// True when `page` is exactly what `storable_page` would have written: a normal web page
/// on a non-sign-in path, with no query or fragment left to replay.
fn is_clean_stored_page(page: &Url) -> bool {
    page.query().is_none()
        && page.fragment().is_none()
        && storable_page(page).as_deref() == Some(page.as_str())
}

/// Never remember credentials-collecting or protocol-handler pages.
fn is_sign_in_page(host: &str, path: &str) -> bool {
    let first = host.split('.').next().unwrap_or("");
    if matches!(
        first,
        "accounts" | "login" | "signin" | "sign-in" | "auth" | "sso" | "oauth" | "id"
    ) {
        return true;
    }
    path.split('/')
        .filter(|segment| !segment.is_empty())
        .any(|segment| {
            let segment = segment.to_ascii_lowercase();
            matches!(
                segment.as_str(),
                "login" | "signin" | "sign-in" | "log-in" | "oauth" | "oauth2" | "sso" | "auth"
            ) || segment.starts_with("login")
                || segment.starts_with("signin")
                || segment.starts_with("oauth")
        })
}

/// Whether `page` may be restored for a service whose configured start page is `home`.
pub(super) fn is_restorable(page: &str, home: &Url) -> bool {
    let Ok(page) = Url::parse(page) else {
        return false;
    };
    if !is_clean_stored_page(&page) {
        return false;
    }
    let (Some(page_host), Some(home_host)) = (page.host_str(), home.host_str()) else {
        return false;
    };
    site_label(page_host) == site_label(home_host)
}

/// The page to remember for a finished load, or `None` when it must not be remembered
/// (not a web page, a sign-in page, or a different site than the service's start page).
pub(super) fn remembered_page(current: &Url, home: &Url) -> Option<String> {
    let page = storable_page(current)?;
    is_restorable(&page, home).then_some(page)
}

#[derive(Default)]
pub(crate) struct LastPages {
    pages: HashMap<String, String>,
    path: Option<PathBuf>,
}

impl LastPages {
    pub(crate) fn load(dir: &Path) -> Self {
        let path = dir.join(FILE_NAME);
        Self {
            pages: read_pages(&path).unwrap_or_default(),
            path: Some(path),
        }
    }

    pub(crate) fn get(&self, service_id: &str) -> Option<String> {
        self.pages.get(service_id).cloned()
    }

    /// Record the last page. Returns `true` when the on-disk file changed.
    pub(crate) fn record(&mut self, service_id: &str, page: Option<String>) -> bool {
        match page {
            Some(page) if self.pages.get(service_id) != Some(&page) => {
                self.pages.insert(service_id.to_string(), page);
                self.persist()
            }
            None if self.pages.contains_key(service_id) => {
                self.pages.remove(service_id);
                self.persist()
            }
            _ => false,
        }
    }

    pub(crate) fn clear(&mut self, service_id: &str) -> bool {
        if self.pages.remove(service_id).is_some() {
            return self.persist();
        }
        false
    }

    fn persist(&self) -> bool {
        let Some(path) = &self.path else {
            return false;
        };
        if let Some(parent) = path.parent() {
            let _ = std::fs::create_dir_all(parent);
        }
        let mut object = Map::new();
        for (id, page) in &self.pages {
            object.insert(id.clone(), Value::String(page.clone()));
        }
        let body = serde_json::to_string(&Value::Object(object)).unwrap_or_default();
        crate::write_atomic(path, &body).is_ok()
    }
}

fn read_pages(path: &Path) -> Option<HashMap<String, String>> {
    let text = std::fs::read_to_string(path).ok()?;
    let value: Value = serde_json::from_str(&text).ok()?;
    Some(
        value
            .as_object()?
            .iter()
            .filter_map(|(id, page)| {
                let parsed = Url::parse(page.as_str()?).ok()?;
                is_clean_stored_page(&parsed).then(|| (id.clone(), parsed.to_string()))
            })
            .collect(),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(value: &str) -> Url {
        Url::parse(value).unwrap()
    }

    #[test]
    fn site_label_groups_regional_deployments_of_one_service() {
        assert_eq!(site_label("mail.zoho.in").as_deref(), Some("zoho"));
        assert_eq!(site_label("www.zoho.com").as_deref(), Some("zoho"));
        assert_eq!(site_label("accounts.google.com").as_deref(), Some("google"));
        assert_eq!(site_label("mail.google.com").as_deref(), Some("google"));
        assert_eq!(site_label("a.b.example.co.uk").as_deref(), Some("example"));
        assert_eq!(site_label("example.com").as_deref(), Some("example"));
        assert_eq!(site_label("localhost").as_deref(), Some("localhost"));
        assert_eq!(site_label("127.0.0.1").as_deref(), Some("127.0.0.1"));
        assert_eq!(site_label(""), None);
        assert_ne!(site_label("zoho.com"), site_label("zoho.com.evil.net"));
    }

    #[test]
    fn storable_page_keeps_only_scheme_host_and_path() {
        assert_eq!(
            storable_page(&url(
                "https://mail.zoho.in/zm/#mail/folder/inbox?token=secret"
            ))
            .as_deref(),
            Some("https://mail.zoho.in/zm/")
        );
        assert_eq!(
            storable_page(&url("http://127.0.0.1:8080/app/page?x=1")).as_deref(),
            Some("http://127.0.0.1:8080/app/page")
        );
    }

    #[test]
    fn storable_page_rejects_non_web_and_sign_in_pages() {
        for value in [
            "about:blank",
            "tauri://localhost/",
            "file:///etc/passwd",
            "https://accounts.google.com/ServiceLogin",
            "https://login.microsoftonline.com/",
            "https://github.com/login/oauth/authorize",
            "https://app.example.com/signin",
            "https://app.example.com/oauth2/authorize",
            "https://sso.corp.example/access",
        ] {
            assert!(
                storable_page(&url(value)).is_none(),
                "{value} should not be stored"
            );
        }
    }

    #[test]
    fn remembered_page_accepts_same_site_pages_only() {
        let home = url("https://www.zoho.com/mail/login.html");
        assert_eq!(
            remembered_page(&url("https://mail.zoho.in/zm/?x=1#f"), &home).as_deref(),
            Some("https://mail.zoho.in/zm/")
        );
        assert_eq!(
            remembered_page(&home, &home).as_deref(),
            None, // start page is itself a login page: nothing to remember yet
        );
        assert!(remembered_page(&url("https://other.example.net/"), &home).is_none());
        assert!(remembered_page(&url("about:blank"), &home).is_none());
    }

    #[test]
    fn is_restorable_requires_same_site_and_clean_page() {
        let zoho_home = url("https://www.zoho.com/mail/login.html");
        assert!(is_restorable("https://mail.zoho.in/zm/", &zoho_home));
        assert!(!is_restorable(
            "https://mail.zoho.in/zm/?token=1",
            &zoho_home
        ));
        assert!(!is_restorable("https://evil.example.com/", &zoho_home));
        assert!(!is_restorable("https://accounts.zoho.in/", &zoho_home));

        let gmail = url("https://mail.google.com");
        assert!(is_restorable("https://mail.google.com/mail/u/0/", &gmail));
        assert!(!is_restorable(
            "https://mail.google.com/mail/u/0/#inbox",
            &gmail
        ));
    }

    fn temp_dir(tag: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("tauridium-{tag}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        dir
    }

    #[test]
    fn record_persists_and_clear_removes() {
        let dir = temp_dir("last-pages");
        let mut store = LastPages::load(&dir);
        assert!(store.get("a").is_none());
        assert!(store.record("a", Some("https://mail.zoho.in/zm/".into())));
        assert!(!store.record("a", Some("https://mail.zoho.in/zm/".into())));

        // Reload from disk: the page survived.
        let mut store = LastPages::load(&dir);
        assert_eq!(store.get("a").as_deref(), Some("https://mail.zoho.in/zm/"));

        // Clearing persists too.
        assert!(store.clear("a"));
        assert!(!store.clear("a"));
        assert!(LastPages::load(&dir).get("a").is_none());
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn load_drops_invalid_entries() {
        let dir = temp_dir("last-pages-invalid");
        std::fs::write(
            dir.join(FILE_NAME),
            r#"{"ok":"https://mail.zoho.in/zm/","query":"https://a.example.com/x?token=1","signin":"https://accounts.google.com/x","junk":"not a url","num":5}"#,
        )
        .unwrap();
        let store = LastPages::load(&dir);
        assert_eq!(store.get("ok").as_deref(), Some("https://mail.zoho.in/zm/"));
        for key in ["query", "signin", "junk", "num"] {
            assert!(store.get(key).is_none(), "{key}");
        }
        let _ = std::fs::remove_dir_all(&dir);
    }
}
