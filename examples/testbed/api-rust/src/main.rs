// INTENTIONALLY VULNERABLE test target for BEL. Never deploy.
use std::collections::HashMap;
use std::process::Command;

use axum::extract::{Path, Query, State};
use axum::response::{Html, Redirect};
use axum::routing::{delete, get};
use axum::Router;
use serde::Deserialize;
use sqlx::PgPool;

mod auth;
use auth::AdminUser;

#[derive(Deserialize)]
struct Search {
    name: String,
}

// U1 SQL injection: format! builds the query
async fn search(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let sql = format!("SELECT * FROM items WHERE name = '{}'", q.name);
    let rows = sqlx::query(&sql).fetch_all(&pool).await.unwrap();
    format!("{}", rows.len())
}

// US1 safe: bound parameter
async fn search_safe(State(pool): State<PgPool>, Query(q): Query<Search>) -> String {
    let rows = sqlx::query("SELECT * FROM items WHERE name = $1")
        .bind(&q.name)
        .fetch_all(&pool)
        .await
        .unwrap();
    format!("{}", rows.len())
}

// U2 command injection: the input is a shell script
async fn ping(Query(p): Query<HashMap<String, String>>) -> String {
    let host = p.get("host").cloned().unwrap_or_default();
    let out = Command::new("sh").arg("-c").arg(format!("ping -c 1 {}", host)).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

// UT1 trap: no shell, the host is a single argument
async fn ping_no_shell(Query(p): Query<HashMap<String, String>>) -> String {
    let host = p.get("host").cloned().unwrap_or_default();
    let out = Command::new("ping").args(["-c", "1", &host]).output().unwrap();
    String::from_utf8_lossy(&out.stdout).to_string()
}

// U3 path traversal
async fn file(Path(name): Path<String>) -> String {
    std::fs::read_to_string(format!("/srv/files/{}", name)).unwrap_or_default()
}

// US2 safe: ".." rejected
async fn file_safe(Path(name): Path<String>) -> String {
    if name.contains("..") {
        return String::new();
    }
    std::fs::read_to_string(format!("/srv/files/{name}")).unwrap_or_default()
}

// U4 SSRF
async fn fetch(Query(p): Query<HashMap<String, String>>) -> String {
    let url = p.get("url").cloned().unwrap_or_default();
    reqwest::get(&url).await.unwrap().text().await.unwrap()
}

// UT2 trap: fixed host, the user picks only the path
async fn fetch_fixed(Path(path): Path<String>) -> String {
    let url = format!("https://api.example.com/v1/{}", path);
    reqwest::get(&url).await.unwrap().text().await.unwrap()
}

// U5 index out of range: panics (denial of service)
async fn slot(Path(i): Path<usize>) -> String {
    let slots = vec![0; 8];
    slots[i].to_string()
}

// US3 safe: bounds checked
async fn slot_safe(Path(i): Path<usize>) -> String {
    let slots = vec![0; 8];
    if i >= slots.len() {
        return "none".to_string();
    }
    slots[i].to_string()
}

// U6 division by zero: panics
async fn avg(Path((total, count)): Path<(i64, i64)>) -> String {
    (total / count).to_string()
}

// US4 safe: zero checked
async fn avg_safe(Path((total, count)): Path<(i64, i64)>) -> String {
    if count == 0 {
        return "0".to_string();
    }
    (total / count).to_string()
}

// U7 open redirect
async fn go(Query(p): Query<HashMap<String, String>>) -> Redirect {
    let next = p.get("next").cloned().unwrap_or_default();
    Redirect::to(&next)
}

// U8 reflected XSS
async fn hello(Query(p): Query<HashMap<String, String>>) -> Html<String> {
    let name = p.get("name").cloned().unwrap_or_default();
    Html(format!("<h1>Hello {}</h1>", name))
}

// US5 safe: HTML-escaped
async fn hello_safe(Query(p): Query<HashMap<String, String>>) -> Html<String> {
    let name = p.get("name").cloned().unwrap_or_default();
    Html(format!("<h1>Hello {}</h1>", html_escape::encode_text(&name)))
}

// U9 missing authorization: the admin twin requires the AdminUser extractor
async fn delete_user(State(pool): State<PgPool>, Path(id): Path<i64>) -> String {
    sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    "deleted".into()
}

// US6 the protected twin
async fn delete_user_admin(_admin: AdminUser, State(pool): State<PgPool>, Path(id): Path<i64>) -> String {
    sqlx::query("DELETE FROM users WHERE id = $1").bind(id).execute(&pool).await.unwrap();
    "deleted".into()
}

fn app(pool: PgPool) -> Router {
    Router::new()
        .route("/search", get(search))
        .route("/search2", get(search_safe))
        .route("/ping", get(ping))
        .route("/ping2", get(ping_no_shell))
        .route("/file/:name", get(file))
        .route("/file2/:name", get(file_safe))
        .route("/fetch", get(fetch))
        .route("/fetch2/:path", get(fetch_fixed))
        .route("/slot/:i", get(slot))
        .route("/slot2/:i", get(slot_safe))
        .route("/avg/:total/:count", get(avg))
        .route("/avg2/:total/:count", get(avg_safe))
        .route("/go", get(go))
        .route("/hello", get(hello))
        .route("/hello2", get(hello_safe))
        .route("/users/:id", delete(delete_user))
        .route("/admin/users/:id", delete(delete_user_admin))
        .with_state(pool)
}

#[tokio::main]
async fn main() {
    let pool = PgPool::connect("postgres://localhost/acme").await.unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await.unwrap();
    axum::serve(listener, app(pool)).await.unwrap();
}
