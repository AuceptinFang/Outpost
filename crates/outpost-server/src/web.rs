//! Embed only the generated frontend assets, never the workspace.
use axum::{
    http::{StatusCode, Uri, header},
    response::IntoResponse,
};
use include_dir::{Dir, include_dir};

static WEB: Dir<'_> = include_dir!("$CARGO_MANIFEST_DIR/../../web/dist");

pub async fn asset(uri: Uri) -> Result<impl IntoResponse, StatusCode> {
    let path = match uri.path() {
        "/" => "index.html",
        other => other.trim_start_matches('/'),
    };
    let file = WEB.get_file(path).ok_or(StatusCode::NOT_FOUND)?;
    let mime = mime_guess::from_path(path).first_or_octet_stream();
    // The bundle is UTF-8. Say so for text, or a browser may guess another
    // encoding for files without a <meta charset>, such as /agent.md.
    let content_type = if matches!(path, "install.sh" | "install.ps1" | "install-server.sh") {
        "text/plain; charset=utf-8".into()
    } else if mime.type_() == mime_guess::mime::TEXT && mime.get_param("charset").is_none() {
        format!("{mime}; charset=utf-8")
    } else {
        mime.to_string()
    };
    Ok(([(header::CONTENT_TYPE, content_type)], file.contents()))
}
