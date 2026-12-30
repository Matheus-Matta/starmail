//! `GET /source`: the offer of the corresponding source of the AGPL
//! components users reach over the network (AGPL-3.0 section 13), public
//! and free of charge. `STARMAIL_SOURCE_URL` says where that source is
//! published; the page lists the components and the cell images in use.

use axum::{
    extract::State,
    http::{HeaderMap, header},
    response::{IntoResponse, Response},
};
use serde_json::json;

use super::AppState;

/// The AGPL components of a StarMail deployment.
const COMPONENTS: [(&str, &str, &str); 2] = [
    (
        "Stalwart Mail Server",
        "The mail server of every tenant cell (SMTP, IMAP, POP3, JMAP). A \
         community build: the code under the Stalwart Enterprise licence is \
         removed and the enterprise feature is not built.",
        "AGPL-3.0-only",
    ),
    (
        "Bulwark Webmail",
        "The webmail and the StarMail administration screens, with StarMail's \
         changes.",
        "AGPL-3.0-only",
    ),
];

pub(super) async fn offer(State(state): State<AppState>, headers: HeaderMap) -> Response {
    let source = state.source_url.as_deref();
    let wants_json = headers
        .get(header::ACCEPT)
        .and_then(|value| value.to_str().ok())
        .is_some_and(|accept| accept.contains("application/json"));
    if wants_json {
        return axum::Json(json!({
            "data": {
                "sourceUrl": source,
                "components": COMPONENTS.iter().map(|(name, role, licence)| json!({
                    "name": name, "role": role, "licence": licence,
                })).collect::<Vec<_>>(),
                "cellImages": &*state.cell_images,
            }
        }))
        .into_response();
    }
    let mut page = String::from(
        "<!DOCTYPE html>\n<html lang=\"en\"><head><meta charset=\"utf-8\">\
         <title>Source code</title></head><body>\n<h1>Source code</h1>\n\
         <p>This service runs free software under the GNU Affero General Public \
         License, version 3. As its section 13 provides, everyone who uses it \
         over the network may obtain its corresponding source, free of charge.</p>\n",
    );
    match source {
        Some(url) => {
            let url = escape(url);
            page.push_str(&format!(
                "<p>Corresponding source: <a href=\"{url}\">{url}</a></p>\n"
            ));
        }
        None => page.push_str(
            "<p>The operator has not published the source location yet \
             (<code>STARMAIL_SOURCE_URL</code>).</p>\n",
        ),
    }
    page.push_str("<ul>\n");
    for (name, role, licence) in COMPONENTS {
        page.push_str(&format!(
            "<li><strong>{name}</strong> ({licence}): {role}</li>\n"
        ));
    }
    page.push_str("</ul>\n");
    if !state.cell_images.is_empty() {
        page.push_str("<p>Cell images in use:</p>\n<ul>\n");
        for image in state.cell_images.iter() {
            page.push_str(&format!("<li><code>{}</code></li>\n", escape(image)));
        }
        page.push_str("</ul>\n");
    }
    page.push_str(
        "<p>The licence: <a href=\"https://www.gnu.org/licenses/agpl-3.0.html\">\
         GNU AGPL v3</a>.</p>\n</body></html>\n",
    );
    (
        [
            (header::CONTENT_TYPE, "text/html; charset=utf-8"),
            (header::CACHE_CONTROL, "public, max-age=300"),
        ],
        page,
    )
        .into_response()
}

fn escape(text: &str) -> String {
    text.replace('&', "&amp;")
        .replace('<', "&lt;")
        .replace('>', "&gt;")
        .replace('"', "&quot;")
}
