//! Tests for `ui` (a child module of it, so private items are reachable via `super::`).
#![allow(unused_imports)]
use super::*;
use crate::testkit::TestApp;
use axum::http::StatusCode;
use http_body_util::BodyExt;
use proptest::prelude::*;
use std::collections::BTreeSet;

const ROOT: &str = env!("CARGO_MANIFEST_DIR");
const LIVE_SRC: &str = include_str!("../live.rs");

/// The names (without .svg) of the files in an assets folder.
fn asset_names(dir: &str) -> BTreeSet<String> {
    std::fs::read_dir(format!("{ROOT}/assets/{dir}")).unwrap()
        .map(|e| e.unwrap().file_name().to_string_lossy().into_owned())
        .filter_map(|n| n.strip_suffix(".svg").map(str::to_string)).collect()
}

fn asset(dir: &str, name: &str) -> String { std::fs::read_to_string(format!("{ROOT}/assets/{dir}/{name}.svg")).unwrap() }

/// A small XML well-formedness check: every tag closes in order, quotes in attributes respected, one root.
fn well_formed(svg: &str) -> Result<(), String> {
    let mut stack: Vec<String> = vec![];
    let mut roots = 0;
    let mut rest = svg;
    while let Some(i) = rest.find('<') {
        rest = &rest[i..];
        if rest.starts_with("<!--") { rest = &rest[rest.find("-->").ok_or("open comment")? + 3..]; continue; }
        if rest.starts_with("<?") || rest.starts_with("<!") { rest = &rest[rest.find('>').ok_or("open declaration")? + 1..]; continue; }
        let mut q: Option<char> = None;
        let mut end = None;
        for (j, ch) in rest.char_indices().skip(1) {
            match (q, ch) {
                (Some(c), x) if x == c => q = None,
                (None, '"' | '\'') => q = Some(ch),
                (None, '>') => { end = Some(j); break; }
                (None, '<') => return Err(format!("'<' inside a tag: {:?}", rest.chars().take(40).collect::<String>())),
                _ => {}
            }
        }
        let end = end.ok_or("unclosed tag")?;
        let tag = &rest[1..end];
        if let Some(name) = tag.strip_prefix('/') {
            let open = stack.pop().ok_or(format!("stray </{name}>"))?;
            if open != name.trim() { return Err(format!("</{name}> closes <{open}>")); }
        } else {
            let name: String = tag.chars().take_while(|c| !c.is_whitespace() && *c != '/').collect();
            if name.is_empty() { return Err("empty tag name".into()); }
            if stack.is_empty() { roots += 1; }
            if !tag.ends_with('/') { stack.push(name); }
        }
        rest = &rest[end + 1..];
    }
    if !stack.is_empty() { return Err(format!("unclosed {stack:?}")); }
    if roots != 1 { return Err(format!("{roots} root elements")); }
    Ok(())
}

// ------------------------------------------------------------------ icons

#[test]
fn every_icon_file_is_on_the_allow_list_and_nothing_else_is() {
    let files = asset_names("icons");
    assert!(files.len() >= 30, "{files:?}");
    for n in &files { assert_eq!(icons::get(n), Some(asset("icons", n).as_str()), "icon {n} is shipped but not served"); }
    for n in ["", "nope", "../brands/github", "lock.svg", "Lock", "x\0"] { assert_eq!(icons::get(n), None, "{n:?}"); }
}

#[test]
fn icon_inlines_the_paths_in_a_clean_svg_of_the_requested_size_and_colour() {
    assert_eq!(icon("x", 16, "currentColor"),
        "<svg aria-hidden=\"true\" width=\"16\" height=\"16\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"currentColor\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" style=\"flex:none;display:block\"><path d=\"M18 6 6 18\" /><path d=\"m6 6 12 12\" /></svg>");
    assert!(icon("lock", 40, "#2563eb").starts_with("<svg aria-hidden=\"true\" width=\"40\" height=\"40\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"#2563eb\" "));
}

#[test]
fn every_icon_renders_as_well_formed_svg_without_the_licence_comment() {
    for n in asset_names("icons") {
        let s = icon(&n, 18, "currentColor");
        well_formed(&s).unwrap_or_else(|e| panic!("{n}: {e}"));
        assert!(s.starts_with("<svg ") && s.ends_with("</svg>"), "{n}");
        assert!(!s.contains("<!--") && !s.contains('\n') && !s.contains("class=\"lucide"), "{n}: {s}");
        assert_eq!(s.matches("<svg").count(), 1, "{n}");
        let inner = &s[s.find('>').unwrap() + 1..s.len() - 6];
        assert!(inner.starts_with('<') && inner.len() > 10, "{n} has drawing content: {inner:?}");
        // the source file is itself well formed
        well_formed(&asset("icons", &n)).unwrap_or_else(|e| panic!("{n}.svg: {e}"));
    }
}

#[test]
fn unknown_icons_render_as_nothing() {
    assert_eq!(icon("does-not-exist", 16, "currentColor"), "");
    assert_eq!(icon("", 16, "currentColor"), "");
}

proptest! {
    #[test]
    fn icon_sizes_are_written_exactly(size in any::<u32>()) {
        let s = icon("globe", size, "currentColor");
        let want = format!(" width=\"{size}\" height=\"{size}\" ");
        prop_assert!(s.contains(&want));
    }

    #[test]
    fn icon_lookup_never_panics_and_only_knows_shipped_files(name in any::<String>()) {
        static NAMES: std::sync::OnceLock<(BTreeSet<String>, BTreeSet<String>)> = std::sync::OnceLock::new();
        let (icon_files, brand_files) = NAMES.get_or_init(|| (asset_names("icons"), asset_names("brands")));
        prop_assert_eq!(icons::get(&name).is_some(), icon_files.contains(&name));
        prop_assert_eq!(brands::get(&name).is_some(), brand_files.contains(&name));
    }
}

/// Every icon name the app asks for, by literal or from the dashboard's own lookup tables.
fn icon_names_used_in_source() -> BTreeSet<String> {
    let mut names = BTreeSet::new();
    for e in std::fs::read_dir(format!("{ROOT}/src")).unwrap() {
        let p = e.unwrap().path();
        if p.extension().is_none_or(|x| x != "rs") || p.ends_with("testkit.rs") { continue; }
        let src = std::fs::read_to_string(&p).unwrap();
        for pat in ["icon(\"", "ic(\""] {
            for (i, _) in src.match_indices(pat) {
                if src[..i].chars().last().is_some_and(|c| c.is_alphanumeric() || c == '_') { continue; }
                names.insert(src[i + pat.len()..].split('"').next().unwrap().to_string());
            }
        }
        // `match` tables whose arms are icon names
        for start in ["rule_icon = |", "let ic = match", "let (cls, icon) = match", "let icon = match", "pub fn place_icon"] {
            for (i, _) in src.match_indices(start) {
                let end = [src[i..].find("};"), src[i..].find("\n}")].into_iter().flatten().min().unwrap();
                let body = &src[i..i + end];
                let mut k = 0;
                while let Some(a) = body[k..].find('"') {
                    let open = k + a;
                    let Some(b) = body[open + 1..].find('"') else { break };
                    let close = open + 1 + b;
                    let lit = &body[open + 1..close];
                    let (before, after) = (body[..open].trim_end(), body[close + 1..].trim_start());
                    // `=> "name"`, or the second half of `=> ("class", "name")`
                    let is_value = before.ends_with("=>") || (before.ends_with(',') && after.starts_with(')'));
                    if is_value && !lit.is_empty() && lit.chars().all(|c| c.is_ascii_lowercase() || c.is_ascii_digit() || c == '-') { names.insert(lit.to_string()); }
                    k = close + 1;
                }
            }
        }
    }
    names
}

#[test]
fn every_icon_the_app_asks_for_is_shipped() {
    let names = icon_names_used_in_source();
    for must in ["layout-dashboard", "lock", "scale", "history", "server", "plus", "rotate-cw", "zap", "globe", "folder-git-2", "chevron-down", "download",
                 "hourglass", "info", "building-2", "arrow-up-right", "key-round", "container", "calendar", "mail", "shield-check", "database", "hard-drive"] {
        assert!(names.contains(must), "the scan should see {must}: {names:?}");
    }
    assert!(!names.contains("now") && !names.contains("safe"), "pill classes are not icons: {names:?}");
    for n in &names { assert!(icons::get(n).is_some(), "icon {n:?} is used but not shipped: it would render as nothing"); }
}

#[test]
fn place_icon_maps_each_place_kind() {
    let cases = [("Outside", "globe"), ("Image", "container"), ("Config", "file-code-2"), ("Repo", "folder-git-2"), ("Database", "database"), ("Code", "code"), ("Key", "code"), ("", "code")];
    for (kind, want) in cases {
        assert_eq!(place_icon(kind), want, "{kind}");
        assert!(icons::get(place_icon(kind)).is_some());
    }
}

// ------------------------------------------------------------------ brands

#[test]
fn every_brand_file_is_served_and_well_formed() {
    let files = asset_names("brands");
    assert!(files.contains("ini8") && files.contains("github") && files.contains("docker"));
    for n in &files {
        assert_eq!(brands::get(n), Some(asset("brands", n).as_str()), "brand {n} is shipped but not served");
        well_formed(brands::get(n).unwrap()).unwrap_or_else(|e| panic!("{n}: {e}"));
        assert!(brands::get(n).unwrap().contains("<svg"), "{n}");
    }
}

#[test]
fn brand_is_an_img_tag_pointing_at_the_brand_route() {
    assert_eq!(brand("github", 18, "GitHub"),
        "<img src=\"/assets/brands/github.svg\" width=\"18\" height=\"18\" alt=\"GitHub\" style=\"flex:none;display:block;width:18px;height:18px;object-fit:contain\">");
}

async fn body(r: axum::response::Response) -> (StatusCode, axum::http::HeaderMap, String) {
    let (parts, b) = r.into_parts();
    (parts.status, parts.headers, String::from_utf8(b.collect().await.unwrap().to_bytes().to_vec()).unwrap())
}

#[tokio::test]
async fn serve_brand_serves_known_marks_as_cacheable_svg() {
    let (status, headers, text) = body(serve_brand(axum::extract::Path("github.svg".to_string())).await).await;
    assert_eq!(status, StatusCode::OK);
    assert_eq!(headers["content-type"], "image/svg+xml");
    assert_eq!(headers["cache-control"], "public, max-age=86400");
    assert_eq!(text, asset("brands", "github"));
}

#[tokio::test]
async fn serve_brand_refuses_unknown_names_and_paths() {
    for f in ["nope.svg", "github", "github.png", "GITHUB.svg", "github.svg.svg", ".svg", "", "../icons/lock.svg", "../../Cargo.toml", "..%2F..%2FCargo.toml.svg",
              "/etc/passwd.svg", "lock.svg", "github.svg\0", "github .svg"] {
        let (status, _, text) = body(serve_brand(axum::extract::Path(f.to_string())).await).await;
        assert_eq!(status, StatusCode::NOT_FOUND, "{f:?}");
        assert!(text.is_empty(), "{f:?}");
    }
}

#[tokio::test]
async fn brand_route_serves_marks_and_refuses_traversal_through_the_router() {
    let t = TestApp::new();
    let r = t.get("/assets/brands/ini8.svg", None).await;
    assert_eq!(r.status, StatusCode::OK);
    assert_eq!(r.headers["content-type"], "image/svg+xml");
    assert_eq!(r.body, asset("brands", "ini8"));
    for path in ["/assets/brands/unknown.svg", "/assets/brands/..%2Ficons%2Flock.svg", "/assets/brands/%2e%2e%2f%2e%2e%2fCargo.toml",
                 "/assets/brands/../icons/lock.svg", "/assets/brands/github.svg/x", "/assets/brands/", "/assets/brands", "/assets/icons/lock.svg",
                 "/assets/brands/..%2F..%2Fsrc%2Fmain.rs.svg", "/assets/brands/..%5C..%5CCargo.toml", "/assets/brands/%2Fetc%2Fpasswd",
                 "/assets/brands/github.svg/..", "/assets/brands/a/b.svg", "/assets/brands/github%00.svg", "/assets/brands/github.svg%20",
                 "/assets/brands/GITHUB.svg", "/assets/brands/rot8-mark.svg"] {
        let r = t.get(path, None).await;
        assert_eq!(r.status, StatusCode::NOT_FOUND, "{path}");
        assert!(!r.body.contains("<svg") && !r.body.contains("[package]") && !r.body.contains("fn main"), "{path} leaked a file");
    }
    // every shipped mark through the router, with its headers
    for n in asset_names("brands") {
        let r = t.get(&format!("/assets/brands/{n}.svg"), None).await;
        assert_eq!((r.status, r.headers["content-type"].to_str().unwrap(), r.headers["cache-control"].to_str().unwrap()),
                   (StatusCode::OK, "image/svg+xml", "public, max-age=86400"), "{n}");
        assert_eq!(r.body, asset("brands", &n));
    }
}

// ------------------------------------------------------------------ logo choices

#[test]
fn image_logo_reads_the_image_name_without_registry_tag_or_digest() {
    let cases = [
        ("nginx:1.25", "nginx", "NGINX"), ("docker.io/library/node:20-alpine", "nodedotjs", "Node.js"), ("ghcr.io/example/python@sha256:0123abcd", "python", "Python"),
        ("registry.example.com:5000/team/redis", "redis", "Redis"), ("postgres:16", "postgresql", "PostgreSQL"), ("mongo", "mongodb", "MongoDB"),
        ("alpine:3.20", "alpinelinux", "Alpine Linux"), ("debian:bookworm-slim", "debian", "Debian"), ("ubuntu:24.04", "ubuntu", "Ubuntu"),
        ("rust:1.80", "rust", "Rust"), ("NGINX:Latest", "nginx", "NGINX"), ("example/nginx-proxy", "nginx", "NGINX"),
        ("busybox", "docker", "Container image"), ("", "docker", "Container image"), ("registry.example.com:5000/", "docker", "Container image"),
        ("example/app:node", "docker", "Container image"),
    ];
    for (img, logo, alt) in cases {
        assert_eq!(image_logo(img), (logo, alt), "{img}");
        assert!(brands::get(logo).is_some(), "{logo}");
    }
}

#[test]
fn os_logo_recognises_the_three_distributions() {
    assert_eq!(os_logo("Alpine Linux v3.20"), Some(("alpinelinux", "Alpine Linux")));
    assert_eq!(os_logo("Debian GNU/Linux 12 (bookworm) · OpenSSL 3.0.15"), Some(("debian", "Debian")));
    assert_eq!(os_logo("Ubuntu 24.04 LTS"), Some(("ubuntu", "Ubuntu")));
    assert_eq!(os_logo("DEBIAN"), Some(("debian", "Debian")));
    assert_eq!(os_logo("Red Hat Enterprise Linux 9"), None);
    assert_eq!(os_logo(""), None);
}

#[test]
fn repo_logo_is_github_only_for_github_remotes() {
    assert_eq!(repo_logo("Hosted at github.com/example/app"), ("github", "GitHub"));
    assert_eq!(repo_logo("Hosted at gitlab.example.com/team/app"), ("git", "Git"));
    assert_eq!(repo_logo(""), ("git", "Git"));
}

proptest! {
    #[test]
    fn logo_choices_never_panic_and_always_name_a_shipped_brand(s in any::<String>()) {
        let (l, alt) = image_logo(&s);
        prop_assert!(brands::get(l).is_some() && !alt.is_empty());
        if let Some((o, _)) = os_logo(&s) { prop_assert!(brands::get(o).is_some()); }
        prop_assert!(brands::get(repo_logo(&s).0).is_some());
    }
}

// ------------------------------------------------------------------ contract with the live page script (src/live.rs)

/// The text of a `const NAME=...;` statement in the live page script.
fn js_const(name: &str) -> &'static str {
    let i = LIVE_SRC.find(&format!("const {name}=")).unwrap_or_else(|| panic!("live.rs has no const {name}"));
    let end = LIVE_SRC[i..].find(";\n").unwrap() + i;
    &LIVE_SRC[i..end]
}

/// Every 'quoted' string in a piece of script, in order.
fn js_strings(s: &str) -> Vec<String> {
    s.split('\'').skip(1).step_by(2).map(str::to_string).collect()
}

/// `{Key:'value',...}` pairs (keys bare or quoted).
fn js_map(name: &str) -> Vec<(String, String)> {
    let c = js_const(name);
    let body = &c[c.find('{').unwrap()..];
    body.trim_matches(|ch| ch == '{' || ch == '}').split(',').filter(|kv| !kv.trim().is_empty())
        .map(|kv| { let (k, v) = kv.rsplit_once(':').unwrap(); (k.trim().trim_matches('\'').to_string(), v.trim().trim_matches('\'').to_string()) }).collect()
}

/// The page's image logo table: [prefix, brand] pairs, tried in order.
fn js_image_prefixes() -> Vec<(String, String)> {
    let c = js_const("imgLogo");
    let table = &c[c.find("[[").unwrap()..c.find("]]").unwrap() + 2];
    js_strings(table).chunks(2).map(|p| (p[0].clone(), p[1].clone())).collect()
}

fn js_image_logo(image: &str) -> String {
    let base = image.split('/').next_back().unwrap().split([':', '@']).next().unwrap().to_lowercase();
    js_image_prefixes().into_iter().find(|(k, _)| base.starts_with(k.as_str())).map(|(_, v)| v).unwrap_or_else(|| "docker".into())
}

/// The page's OS logo table: o.includes('alpine')?'alpinelinux':o.includes('debian')?'debian':...
fn js_os_pairs() -> Vec<(String, String)> {
    let c = js_const("osLogo");
    c.split("includes('").skip(1).map(|part| {
        let (needle, rest) = part.split_once("')?'").unwrap_or_else(|| panic!("unexpected osLogo shape: {c}"));
        (needle.to_string(), rest.split('\'').next().unwrap().to_string())
    }).collect()
}

fn js_os_logo(os: &str) -> Option<String> {
    let o = os.to_lowercase();
    js_os_pairs().into_iter().find(|(k, _)| o.contains(k.as_str())).map(|(_, v)| v)
}

#[test]
fn the_live_page_only_asks_for_brand_logos_that_are_served() {
    let mut wanted: BTreeSet<String> = ["docker", "github", "git"].iter().map(|s| s.to_string()).collect();
    wanted.extend(js_image_prefixes().into_iter().map(|(_, v)| v));
    let os = js_os_pairs();
    assert_eq!(os.len(), 3, "{os:?}");
    wanted.extend(os.into_iter().map(|(_, v)| v));
    wanted.extend(js_map("DBL").into_iter().map(|(_, v)| v));
    wanted.extend(js_map("PROV").into_iter().map(|(_, v)| v));
    assert!(wanted.len() >= 20, "{wanted:?}");
    for n in &wanted { assert!(brands::get(n).is_some(), "the live page shows /assets/brands/{n}.svg, which is not served"); }
    assert!(LIVE_SRC.contains("src=\"/assets/brands/'+n+'.svg\""), "the page builds brand URLs the way serve_brand expects");
    assert!(LIVE_SRC.contains("includes('github.com')?'github':'git'"));
}

#[test]
fn the_live_page_and_the_dashboard_pick_the_same_image_and_os_logos() {
    let js_prefixes: Vec<String> = js_image_prefixes().into_iter().map(|(k, _)| k).collect();
    let mut probes: Vec<String> = js_prefixes.iter().flat_map(|p| [p.clone(), format!("registry.example.com:5000/team/{p}:1.0"), format!("{p}-extra@sha256:00")]).collect();
    probes.extend(["busybox", "", "example/app:node", "NGINX:Latest", "node", "mongo:7", "postgres"].map(String::from));
    for img in &probes { assert_eq!(image_logo(img).0, js_image_logo(img), "{img}"); }
    for os in ["Alpine Linux v3.20", "Debian GNU/Linux 12 (bookworm)", "Ubuntu 22.04.4 LTS", "Fedora 40", "", "distroless"] {
        assert_eq!(os_logo(os).map(|(l, _)| l.to_string()), js_os_logo(os), "{os}");
    }
}

#[test]
fn the_live_page_has_a_logo_for_every_database_kind_the_scanner_reports() {
    let dbl: BTreeSet<String> = js_map("DBL").into_iter().map(|(k, _)| k).collect();
    for url in ["postgres://db.example.internal", "postgresql://db.example.internal:5433/app", "mysql://db.example.internal", "mariadb://db.example.internal",
                "redis://cache.example.internal", "rediss://cache.example.internal:6380", "mongodb://docs.example.internal"] {
        let (_, _, _, kind) = crate::parse_db(url).unwrap_or_else(|| panic!("{url}"));
        assert!(dbl.contains(kind), "no logo for {kind} on the live page");
    }
}
