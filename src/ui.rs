//! Shared look for the website, the dashboard and the report: Lucide icons (ISC licence, inlined so
//! they take the text colour) and official brand marks (Simple Icons, CC0; Python from its own
//! project; served from /assets/brands as images so their colours and gradients stay intact).
use axum::extract::Path;
use axum::http::{header, StatusCode};
use axum::response::{IntoResponse, Response};

macro_rules! files {
    ($dir:literal; $($n:literal),* $(,)?) => {
        fn raw(name: &str) -> Option<&'static str> {
            match name { $($n => Some(include_str!(concat!("../assets/", $dir, "/", $n, ".svg"))),)* _ => None }
        }
    };
}

mod icons {
    files!("icons"; "layout-dashboard", "lock", "route", "scale", "history", "settings", "upload", "rotate-cw", "clock", "hourglass", "building-2",
        "shield-check", "zap", "arrow-up-right", "x", "code", "calendar", "mail", "globe", "container", "folder-git-2", "git-branch", "chevron-right",
        "chevron-down", "arrow-right", "download", "refresh-cw", "file-code-2", "file-text", "circle-check", "triangle-alert", "info", "search", "plus",
        "server", "hard-drive", "key-round", "package", "database");
    pub fn get(name: &str) -> Option<&'static str> { raw(name) }
}

mod brands {
    files!("brands"; "akamai", "alpinelinux", "cloudflare", "debian", "docker", "fastly", "git", "github", "google", "googlecloud", "heroku", "ini8", "kubernetes",
        "mongodb", "mysql", "netlify", "nginx", "nodedotjs", "openssl", "postgresql", "python", "redis", "rust", "ubuntu", "vercel");
    pub fn get(name: &str) -> Option<&'static str> { raw(name) }
}

/// A Lucide icon, inline, stroked in `color` (use "currentColor" to follow the text).
pub fn icon(name: &str, size: u32, color: &str) -> String {
    let Some(svg) = icons::get(name) else { return String::new() };
    // skip the licence comment, then take what is between the <svg ...> tag and </svg>
    let start = svg.find("<svg").unwrap_or(0);
    let body = &svg[start..];
    let inner = body.split_once('>').map(|(_, rest)| rest).unwrap_or("").rsplit_once("</svg>").map(|(a, _)| a).unwrap_or("");
    let inner: String = inner.lines().map(str::trim).collect();
    format!("<svg aria-hidden=\"true\" width=\"{size}\" height=\"{size}\" viewBox=\"0 0 24 24\" fill=\"none\" stroke=\"{color}\" stroke-width=\"2\" stroke-linecap=\"round\" stroke-linejoin=\"round\" style=\"flex:none;display:block\">{inner}</svg>")
}

/// An official brand mark as an image (served by `serve_brand`).
pub fn brand(name: &str, size: u32, alt: &str) -> String {
    format!("<img src=\"/assets/brands/{name}.svg\" width=\"{size}\" height=\"{size}\" alt=\"{alt}\" style=\"flex:none;display:block;width:{size}px;height:{size}px;object-fit:contain\">")
}

pub async fn serve_brand(Path(file): Path<String>) -> Response {
    match file.strip_suffix(".svg").and_then(brands::get) {
        Some(svg) => ([(header::CONTENT_TYPE, "image/svg+xml"), (header::CACHE_CONTROL, "public, max-age=86400")], svg).into_response(),
        None => StatusCode::NOT_FOUND.into_response(),
    }
}

/// The logo for a container image, from its name.
pub fn image_logo(image: &str) -> (&'static str, &'static str) {
    let n = image.rsplit('/').next().unwrap_or(image).split([':', '@']).next().unwrap_or("").to_lowercase();
    match n.as_str() {
        x if x.starts_with("nginx") => ("nginx", "NGINX"),
        x if x.starts_with("node") => ("nodedotjs", "Node.js"),
        x if x.starts_with("python") => ("python", "Python"),
        x if x.starts_with("redis") => ("redis", "Redis"),
        x if x.starts_with("postgres") => ("postgresql", "PostgreSQL"),
        x if x.starts_with("mongo") => ("mongodb", "MongoDB"),
        x if x.starts_with("alpine") => ("alpinelinux", "Alpine Linux"),
        x if x.starts_with("debian") => ("debian", "Debian"),
        x if x.starts_with("ubuntu") => ("ubuntu", "Ubuntu"),
        x if x.starts_with("rust") => ("rust", "Rust"),
        _ => ("docker", "Container image"),
    }
}

pub fn os_logo(os: &str) -> Option<(&'static str, &'static str)> {
    let o = os.to_lowercase();
    if o.contains("alpine") { Some(("alpinelinux", "Alpine Linux")) }
    else if o.contains("debian") { Some(("debian", "Debian")) }
    else if o.contains("ubuntu") { Some(("ubuntu", "Ubuntu")) }
    else { None }
}

/// Where a repository lives, from its git remote text: (logo, label).
pub fn repo_logo(remote: &str) -> (&'static str, &'static str) {
    if remote.contains("github.com") { ("github", "GitHub") } else { ("git", "Git") }
}

pub fn db_logo(kind: &str) -> &'static str {
    match kind { "PostgreSQL" => "postgresql", "MySQL" => "mysql", "Redis" => "redis", "MongoDB" => "mongodb", _ => "" }
}

pub fn provider_logo(p: &str) -> Option<&'static str> {
    match p {
        "Cloudflare" => Some("cloudflare"), "Vercel" => Some("vercel"), "Netlify" => Some("netlify"), "Fastly" => Some("fastly"),
        "Akamai" => Some("akamai"), "Heroku" => Some("heroku"), "GitHub Pages" => Some("github"),
        _ => None,
    }
}

/// Icon for where a lock was found.
pub fn place_icon(kind: &str) -> &'static str {
    match kind { "Outside" => "globe", "Image" => "container", "Config" => "file-code-2", "Repo" => "folder-git-2", "Database" => "database", _ => "code" }
}

#[cfg(test)]
#[path = "tests/ui.rs"]
mod suite;
