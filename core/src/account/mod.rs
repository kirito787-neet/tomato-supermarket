//! Optional Fanqie account: QR login plus cloud bookshelf/progress sync.
//!
//! The desktop core itself stays anonymous; this module is an opt-in layer on
//! top of it. It talks to `fanqienovel.com` only, using the same web endpoints
//! the official reader uses for its own login and shelf pages, so none of the
//! app-gateway signing is involved.
//!
//! Boundaries that matter:
//!
//!   * The session cookie is a credential. It lives in `account.json` under
//!     the runtime directory and is never returned to the Web UI; pages only
//!     see the user profile and sync payloads.
//!   * Login is QR-only. A phone number would need the passport SMS channel,
//!     whose captcha and risk-control behaviour make it unsuitable for a
//!     desktop client; scanning with the Fanqie/Douyin app is the stable path.
//!   * Cookies are confined to `fanqienovel.com` and its subdomains. Redirect
//!     hops through other ByteDance hosts are followed, but their cookies are
//!     not stored.
//!
//! The write endpoints are proxied by `endpoints::account`; they exist because
//! a cross-origin page cannot send the session cookie to fanqienovel.com.

use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::Duration;

use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use tokio::sync::{Mutex, RwLock};
use url::Url;

use crate::upstream::http::{build_tls_config, ensure_crypto_provider};

pub const WEB_ORIGIN: &str = "https://fanqienovel.com";

/// `next` is percent-encoded once; the passport SDK expects it that way.
const NEXT_URL: &str = "https%3A%2F%2Ffanqienovel.com%2F";
/// Public passport parameters. `aid=2503` is the web app id; the reader app's
/// 1967 is rejected by the QR endpoint ("该应用无权限").
const PASSPORT_QUERY: &str = "aid=2503&app_name=novelapp&version_code=57700\
&device_platform=web&channel=novel&sdk_version=1.6.1&passport_sdk_version=2.0.0\
&new_user=0";
/// Common parameters the web bookshelf endpoint requires.
const APP_QUERY: &str = "aid=1967&app_name=novelapp&version_code=57700\
&update_version_code=57700&device_platform=web&iid=0";
const BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; Win64; x64) \
AppleWebKit/537.36 (KHTML, like Gecko) Chrome/126.0.0.0 Safari/537.36";
const MAX_BODY: usize = 8 * 1024 * 1024;
const COOKIE_LIMIT: usize = 64;
const LOGIN_TTL_SECS: i64 = 300;

#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct AccountUser {
    #[serde(default)]
    pub id: String,
    #[serde(default)]
    pub name: String,
    #[serde(default)]
    pub avatar: String,
    #[serde(default)]
    pub desc: String,
    #[serde(default)]
    pub is_vip: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct CookieRecord {
    name: String,
    value: String,
    domain: String,
    #[serde(default = "root_path")]
    path: String,
    #[serde(default)]
    secure: bool,
    #[serde(default)]
    expires_at: Option<i64>,
}

fn root_path() -> String {
    "/".to_string()
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct AccountFile {
    #[serde(default = "file_version")]
    version: u32,
    #[serde(default)]
    cookies: Vec<CookieRecord>,
    #[serde(default)]
    user: Option<AccountUser>,
    #[serde(default)]
    saved_at: i64,
}

fn file_version() -> u32 {
    1
}

impl Default for AccountFile {
    fn default() -> Self {
        AccountFile {
            version: file_version(),
            cookies: Vec::new(),
            user: None,
            saved_at: 0,
        }
    }
}

#[derive(Clone, Debug)]
struct PendingLogin {
    token: String,
    expires_at: i64,
    qr: String,
}

struct WebResponse {
    status: u16,
    location: Option<String>,
    body: Value,
}

/// Owns the account session, the QR ticket and the sync calls.
pub struct AccountManager {
    path: PathBuf,
    http: reqwest::Client,
    state: RwLock<AccountFile>,
    pending: Mutex<Option<PendingLogin>>,
    save_lock: Mutex<()>,
}

impl AccountManager {
    /// Loads the persisted session (if any) and builds the cookie-carrying
    /// client. A malformed account file starts a fresh, logged-out session
    /// instead of preventing the app from booting.
    pub fn new(path: impl AsRef<Path>) -> Result<Arc<Self>, String> {
        ensure_crypto_provider();
        let tls = build_tls_config()?;
        let http = reqwest::Client::builder()
            .tls_backend_preconfigured(tls)
            // Redirects are followed by hand so every hop's Set-Cookie is
            // captured; reqwest's automatic follow hides them.
            .redirect(reqwest::redirect::Policy::none())
            .timeout(Duration::from_secs(15))
            .build()
            .map_err(|e| format!("build account http client: {e}"))?;

        let state = std::fs::read(path.as_ref())
            .ok()
            .and_then(|raw| serde_json::from_slice::<AccountFile>(&raw).ok())
            .unwrap_or_default();

        Ok(Arc::new(AccountManager {
            path: path.as_ref().to_path_buf(),
            http,
            state: RwLock::new(state),
            pending: Mutex::new(None),
            save_lock: Mutex::new(()),
        }))
    }

    /// Cached login state. Deliberately does not hit the network: the settings
    /// page asks for it on every visit.
    pub async fn status(&self) -> Value {
        let state = self.state.read().await;
        let logged_in = state.user.is_some() && has_session_cookie(&state.cookies);
        json!({
            "logged_in": logged_in,
            "user": state.user.clone(),
            "saved_at": state.saved_at,
        })
    }

    /// Fetches a fresh QR code and remembers its ticket. The token stays in
    /// this process; the page only receives the image and its lifetime.
    pub async fn start_qr(&self) -> Result<Value, String> {
        let url = format!("{WEB_ORIGIN}/passport/web/get_qrcode/?next={NEXT_URL}&{PASSPORT_QUERY}");
        let resp = self.send("GET", &url, None).await?;
        if resp.status != 200 {
            return Err(format!("获取二维码失败：HTTP {}", resp.status));
        }
        let data = resp.body.get("data").unwrap_or(&resp.body);
        if let Some(code) = data.get("error_code").and_then(Value::as_i64) {
            if code != 0 {
                let message = text_field(data, "description")
                    .or_else(|| text_field(data, "message"))
                    .unwrap_or_else(|| format!("错误码 {code}"));
                return Err(format!("获取二维码失败：{message}"));
            }
        }
        let token = text_field(data, "token")
            .or_else(|| text_field(data, "qr_token"))
            .filter(|t| !t.is_empty())
            .ok_or_else(|| "获取二维码失败：响应缺少 token".to_string())?;
        let raw = text_field(data, "qrcode")
            .filter(|q| !q.is_empty())
            .ok_or_else(|| "获取二维码失败：响应缺少二维码".to_string())?;
        let qr = if raw.starts_with("http://")
            || raw.starts_with("https://")
            || raw.starts_with("data:")
        {
            raw
        } else {
            format!("data:image/png;base64,{raw}")
        };

        let now = now_secs();
        let expires_at = data
            .get("expire_time")
            .and_then(value_i64)
            .filter(|expires| *expires > now)
            .map(|expires| expires.min(now + LOGIN_TTL_SECS))
            .unwrap_or(now + LOGIN_TTL_SECS);
        *self.pending.lock().await = Some(PendingLogin {
            token,
            expires_at,
            qr: qr.clone(),
        });

        Ok(json!({
            "stage": "waiting",
            "message": "请使用番茄小说 App 或抖音扫码，并在手机上确认",
            "qr": qr,
            "expires_at": expires_at,
        }))
    }

    /// Polls the ticket. On confirmation it follows the redirect chain (which
    /// sets `sessionid`) and validates the session against the user endpoint.
    pub async fn poll_qr(&self) -> Result<Value, String> {
        let pending = self.pending.lock().await.clone();
        let Some(pending) = pending else {
            return Ok(json!({
                "stage": "error",
                "message": "没有进行中的扫码登录，请重新获取二维码",
            }));
        };
        if now_secs() >= pending.expires_at {
            *self.pending.lock().await = None;
            return Ok(json!({
                "stage": "expired",
                "message": "二维码已过期，请重新获取",
            }));
        }

        let url = format!(
            "{WEB_ORIGIN}/passport/web/check_qrconnect/?next={NEXT_URL}&token={}&{PASSPORT_QUERY}",
            encode(&pending.token)
        );
        let resp = self.send("GET", &url, None).await?;
        let data = resp.body.get("data").unwrap_or(&resp.body);
        let status = text_field(data, "status")
            .unwrap_or_default()
            .to_ascii_lowercase();
        let redirect = resp
            .location
            .clone()
            .or_else(|| text_field(data, "redirect_url"))
            .or_else(|| text_field(data, "redirectUrl"))
            .or_else(|| text_field(data, "url"))
            .filter(|target| !target.is_empty());

        if let Some(target) = redirect.as_deref() {
            self.follow(&absolute_url(target)).await?;
        }

        // Some passport variants set `sessionid` on the poll response itself.
        if has_session_cookie(&self.state.read().await.cookies) {
            if let Some(user) = self.fetch_user().await? {
                self.store_user(user.clone()).await;
                *self.pending.lock().await = None;
                return Ok(json!({
                    "stage": "success",
                    "message": "登录成功",
                    "user": user,
                }));
            }
        }

        if status.contains("expired") {
            *self.pending.lock().await = None;
            return Ok(json!({
                "stage": "expired",
                "message": "二维码已过期，请重新获取",
            }));
        }
        if status.contains("cancel") {
            *self.pending.lock().await = None;
            return Ok(json!({
                "stage": "error",
                "message": "扫码已取消",
            }));
        }

        let (stage, message) = if status.contains("confirm") || status.contains("success") {
            ("scanned", "已确认，正在完成登录…")
        } else if status.contains("scan") && !status.contains("new") {
            ("scanned", "已扫码，请在手机上点击「确认登录」")
        } else {
            ("waiting", "等待扫码…")
        };
        Ok(json!({
            "stage": stage,
            "message": message,
            "qr": pending.qr,
        }))
    }

    /// Drops the local session. The upstream session is intentionally not
    /// revoked: it may still be the user's active session on another device.
    pub async fn logout(&self) {
        let mut state = self.state.write().await;
        state.cookies.clear();
        state.user = None;
        state.saved_at = 0;
        drop(state);
        *self.pending.lock().await = None;
        self.save().await;
    }

    /// Pulls the cloud bookshelf and reading progress in one response.
    ///
    /// The merge policy lives in the page (`FQPC.shelf.mergeCloud`): cloud
    /// books join the local favourites, and cloud progress only wins when its
    /// timestamp is newer than the local record.
    pub async fn sync(&self) -> Result<Value, String> {
        let user = self.ensure_login().await?;
        let shelf = match self.fetch_shelf().await {
            Ok(value) => value,
            Err(error) => {
                self.drop_expired(&error).await;
                return Err(error);
            }
        };
        let progress = match self.fetch_progress().await {
            Ok(value) => value,
            Err(error) => {
                self.drop_expired(&error).await;
                return Err(error);
            }
        };

        let mut by_book: HashMap<String, Value> = HashMap::new();
        for row in &progress {
            let id = text_field(row, "book_id").unwrap_or_default();
            if !id.is_empty() {
                by_book.insert(id, row.clone());
            }
        }

        let requested: Vec<(String, String)> = shelf
            .iter()
            .map(|row| {
                let id = text_field(row, "book_id").unwrap_or_default();
                let item = by_book
                    .get(&id)
                    .and_then(|p| text_field(p, "item_id"))
                    .unwrap_or_default();
                (id, item)
            })
            .filter(|(id, _)| !id.is_empty())
            .collect();

        let details = self.fetch_details(&requested).await;

        let mut books = Vec::with_capacity(requested.len());
        for (book_id, item_id) in &requested {
            let detail = details.get(book_id);
            let p = by_book.get(book_id);
            let add_shelf_time = shelf
                .iter()
                .find(|row| text_field(row, "book_id").as_deref() == Some(book_id.as_str()))
                .and_then(|row| row.get("add_shelf_time"))
                .and_then(value_i64)
                .unwrap_or(0);
            let progress_item = p
                .and_then(|p| text_field(p, "item_id"))
                .unwrap_or_else(|| item_id.clone());
            let chapter_index = p
                .and_then(|p| p.get("index"))
                .and_then(value_i64)
                .unwrap_or(0);
            let read_progress = p
                .and_then(|p| p.get("read_progress"))
                .and_then(value_i64)
                .unwrap_or(0);
            let read_timestamp = p
                .and_then(|p| p.get("read_timestamp"))
                .and_then(value_i64)
                .unwrap_or(0);
            books.push(json!({
                "book_id": book_id,
                "title": detail.and_then(|d| {
                    text_field(d, "book_name").or_else(|| text_field(d, "bookName"))
                }).unwrap_or_default(),
                "author": detail.and_then(|d| {
                    text_field(d, "author").or_else(|| text_field(d, "author_name"))
                }).unwrap_or_default(),
                "cover": detail.and_then(|d| {
                    text_field(d, "thumb_url").or_else(|| text_field(d, "thumbUrl"))
                }).unwrap_or_default(),
                "chapter_title": detail.and_then(|d| {
                    text_field(d, "title")
                        .or_else(|| text_field(d, "item_show_title"))
                        .or_else(|| text_field(d, "chapter_title"))
                }).unwrap_or_default(),
                "item_id": progress_item,
                "index": chapter_index,
                "read_progress": read_progress,
                "read_timestamp": read_timestamp,
                "add_shelf_time": add_shelf_time,
            }));
        }

        Ok(json!({
            "user": user,
            "synced_at": now_secs(),
            "books": books,
        }))
    }

    /// Adds one book to, or removes it from, the cloud bookshelf.
    pub async fn set_shelf(&self, add: bool, book_id: &str) -> Result<Value, String> {
        let book_id = book_id.trim();
        if book_id.is_empty()
            || book_id.len() > 32
            || !book_id
                .chars()
                .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        {
            return Err("缺少有效的 book_id".to_string());
        }
        self.ensure_login().await?;

        let action = if add { "add" } else { "delete" };
        let url = format!("{WEB_ORIGIN}/reading/bookapi/bookshelf/{action}/v?{APP_QUERY}");
        let identify = json!({
            "asterisked": false,
            "book_id": book_id,
            "book_type": 0,
            "modify_time": now_millis(),
        });
        let body = if add {
            json!({
                "add_book_source": 0,
                "identify_data": [identify],
            })
        } else {
            json!({ "identify_data": [identify] })
        };
        let resp = self.send("POST", &url, Some(body)).await?;
        ensure_ok(&resp)?;
        Ok(json!({ "success": true, "book_id": book_id, "action": action }))
    }

    /// Pushes the current chapter. `index` is the 1-based chapter order used by
    /// the web reader; `read_progress` stays 0 because the desktop reader has
    /// no per-character position to report.
    pub async fn push_progress(
        &self,
        book_id: &str,
        item_id: &str,
        index: i64,
    ) -> Result<Value, String> {
        let book_id = book_id.trim();
        let item_id = item_id.trim();
        if book_id.is_empty() || item_id.is_empty() {
            return Err("缺少 book_id 或 item_id".to_string());
        }
        if !self.logged_in().await {
            return Ok(json!({ "success": false, "skipped": "not-logged-in" }));
        }

        let body = json!({
            "book_id": book_id,
            "item_id": item_id,
            "read_progress": 0,
            "index": index.max(0),
            "read_timestamp": now_secs(),
            "genre_type": 0,
        });
        let url = format!("{WEB_ORIGIN}/api/reader/book/update_progress");
        let resp = self.send("POST", &url, Some(body)).await?;
        ensure_ok(&resp)?;
        Ok(json!({ "success": true, "book_id": book_id, "item_id": item_id }))
    }

    async fn logged_in(&self) -> bool {
        let state = self.state.read().await;
        state.user.is_some() && has_session_cookie(&state.cookies)
    }

    /// A 101119 / "请先登录" response means the session is gone. Drop the
    /// cached profile so the settings page stops claiming a live login.
    async fn drop_expired(&self, message: &str) {
        if !message.contains("登录已失效") && !message.contains("请先登录") {
            return;
        }
        {
            let mut state = self.state.write().await;
            state.user = None;
            state
                .cookies
                .retain(|cookie| cookie.name.as_str() != "sessionid");
            state.saved_at = 0;
        }
        self.save().await;
    }

    async fn ensure_login(&self) -> Result<AccountUser, String> {
        if let Some(user) = self.state.read().await.user.clone() {
            return Ok(user);
        }
        if let Some(user) = self.fetch_user().await? {
            self.store_user(user.clone()).await;
            return Ok(user);
        }
        Err("登录已失效，请重新扫码".to_string())
    }

    async fn fetch_user(&self) -> Result<Option<AccountUser>, String> {
        let url = format!("{WEB_ORIGIN}/api/user/info/v2");
        let resp = self.send("GET", &url, None).await?;
        if resp.status == 401 || resp.status == 403 {
            return Ok(None);
        }
        if resp.status != 200 {
            return Ok(None);
        }
        let data = resp.body.get("data").unwrap_or(&resp.body);
        let id = text_field(data, "id").unwrap_or_default();
        if id.is_empty() || id == "0" {
            return Ok(None);
        }
        let is_vip = data
            .get("isVip")
            .and_then(Value::as_bool)
            .or_else(|| data.get("is_vip").and_then(Value::as_bool))
            .or_else(|| {
                data.get("isVip")
                    .and_then(Value::as_i64)
                    .map(|value| value != 0)
            })
            .unwrap_or(false);
        Ok(Some(AccountUser {
            id,
            name: text_field(data, "name")
                .or_else(|| text_field(data, "user_name"))
                .or_else(|| text_field(data, "nickname"))
                .unwrap_or_default(),
            avatar: text_field(data, "avatar").unwrap_or_default(),
            desc: text_field(data, "desc").unwrap_or_default(),
            is_vip,
        }))
    }

    async fn store_user(&self, user: AccountUser) {
        {
            let mut state = self.state.write().await;
            state.user = Some(user);
            state.saved_at = now_secs();
        }
        self.save().await;
    }

    async fn fetch_shelf(&self) -> Result<Vec<Value>, String> {
        let url = format!("{WEB_ORIGIN}/reading/bookapi/bookshelf/info/v:version/?{APP_QUERY}");
        let resp = self.send("GET", &url, None).await?;
        ensure_ok(&resp)?;
        let data = resp.body.get("data").unwrap_or(&resp.body);
        let rows = data
            .get("book_shelf_info")
            .and_then(Value::as_array)
            .or_else(|| data.get("bookShelfInfo").and_then(Value::as_array))
            .or_else(|| data.as_array())
            .cloned()
            .unwrap_or_default();
        Ok(rows)
    }

    async fn fetch_progress(&self) -> Result<Vec<Value>, String> {
        let url = format!("{WEB_ORIGIN}/api/reader/book/progress");
        let resp = self.send("GET", &url, None).await?;
        ensure_ok(&resp)?;
        let data = resp.body.get("data").unwrap_or(&resp.body);
        Ok(data.as_array().cloned().unwrap_or_default())
    }

    /// `/api/bookshelf/multidetail` accepts at most 20 books per call. A failed
    /// batch is not fatal: the shelf entries still merge, just without covers
    /// and titles (the library page already resolves missing titles lazily).
    async fn fetch_details(&self, books: &[(String, String)]) -> HashMap<String, Value> {
        let mut out = HashMap::new();
        let url = format!("{WEB_ORIGIN}/api/bookshelf/multidetail");
        for chunk in books.chunks(20) {
            let payload = json!({
                "books": chunk
                    .iter()
                    .map(|(book_id, item_id)| json!({
                        "book_id": book_id,
                        "item_id": if item_id.is_empty() { "0" } else { item_id.as_str() },
                    }))
                    .collect::<Vec<_>>(),
            });
            let Ok(resp) = self.send("POST", &url, Some(payload)).await else {
                continue;
            };
            if resp.status != 200 {
                continue;
            }
            let data = resp.body.get("data").unwrap_or(&resp.body);
            let Some(list) = data.get("detail_list").and_then(Value::as_array) else {
                continue;
            };
            for row in list {
                if let Some(id) = text_field(row, "book_id") {
                    if !id.is_empty() {
                        out.insert(id, row.clone());
                    }
                }
            }
        }
        out
    }

    /// Follows up to six redirects, storing cookies at every hop, and returns
    /// the final URL's response.
    async fn follow(&self, start: &str) -> Result<(), String> {
        let mut url = start.to_string();
        for _ in 0..6 {
            // The final hop is usually an HTML landing page; only its cookies
            // matter, so a non-JSON body is not an error here.
            let resp = self.send_inner("GET", &url, None, false).await?;
            if !(300..400).contains(&resp.status) {
                return Ok(());
            }
            let Some(location) = resp.location else {
                return Ok(());
            };
            url = join_url(&url, &location)?;
        }
        Ok(())
    }

    /// Signed-free web request. Returns parsed JSON, the redirect target and
    /// the status; cookies are merged into the jar after every response.
    async fn send(
        &self,
        method: &str,
        url: &str,
        body: Option<Value>,
    ) -> Result<WebResponse, String> {
        self.send_inner(method, url, body, true).await
    }

    async fn send_inner(
        &self,
        method: &str,
        url: &str,
        body: Option<Value>,
        require_json: bool,
    ) -> Result<WebResponse, String> {
        let parsed = Url::parse(url).map_err(|e| format!("bad upstream url: {e}"))?;
        let host = parsed.host_str().unwrap_or("").to_ascii_lowercase();
        let (cookie_value, csrf_token) = {
            let state = self.state.read().await;
            (
                cookie_header(&state.cookies, &parsed),
                state
                    .cookies
                    .iter()
                    .find(|cookie| cookie.name.as_str() == "passport_csrf_token")
                    .map(|cookie| cookie.value.clone()),
            )
        };

        let mut request = self
            .http
            .request(
                reqwest::Method::from_bytes(method.as_bytes())
                    .map_err(|e| format!("bad method {method}: {e}"))?,
                url,
            )
            .header("User-Agent", BROWSER_UA)
            .header("Accept", "application/json, text/plain, */*")
            .header("Referer", format!("{WEB_ORIGIN}/"))
            .header("Origin", WEB_ORIGIN);
        if !cookie_value.is_empty() {
            request = request.header("Cookie", cookie_value);
        }
        if let Some(token) = csrf_token {
            request = request.header("x-tt-passport-csrf-token", token);
        }
        if let Some(value) = &body {
            let bytes = serde_json::to_vec(value).map_err(|e| format!("encode body: {e}"))?;
            request = request
                .header("Content-Type", "application/json; charset=utf-8")
                .body(bytes);
        }

        let resp = request
            .send()
            .await
            .map_err(|e| format!("网络请求失败：{e}"))?;
        let status = resp.status().as_u16();
        if resp
            .content_length()
            .is_some_and(|length| length > MAX_BODY as u64)
        {
            return Err("上游响应过大".to_string());
        }
        let location = resp
            .headers()
            .get(reqwest::header::LOCATION)
            .and_then(|value| value.to_str().ok())
            .map(|value| value.to_string());

        let set_cookies: Vec<String> = resp
            .headers()
            .get_all(reqwest::header::SET_COOKIE)
            .iter()
            .filter_map(|value| value.to_str().ok().map(|value| value.to_string()))
            .collect();

        let mut changed = false;
        {
            let mut state = self.state.write().await;
            for raw in &set_cookies {
                changed |= store_cookie(&mut state.cookies, raw, &host);
            }
        }
        if changed {
            self.save().await;
        }

        let mut bytes = resp
            .bytes()
            .await
            .map_err(|e| format!("读取响应失败：{e}"))?
            .to_vec();
        if bytes.len() > MAX_BODY {
            return Err("上游响应过大".to_string());
        }
        let gzip = bytes.len() >= 2 && bytes[0] == 0x1f && bytes[1] == 0x8b;
        if gzip {
            bytes = crate::crypto::gunzip_capped(&bytes, MAX_BODY)
                .map_err(|_| "上游响应解压失败".to_string())?;
        }
        let body = if bytes.is_empty() {
            Value::Null
        } else {
            match serde_json::from_slice::<Value>(&bytes) {
                Ok(value) => value,
                // Redirect hops and the post-login landing page are HTML.
                Err(_) if !require_json || (300..400).contains(&status) => Value::Null,
                Err(_) => {
                    return Err(if status == 401 || status == 403 {
                        "登录已失效，请重新扫码".to_string()
                    } else {
                        format!("上游返回了非 JSON 数据（HTTP {status}）")
                    });
                }
            }
        };

        Ok(WebResponse {
            status,
            location,
            body,
        })
    }

    async fn save(&self) {
        let _guard = self.save_lock.lock().await;
        let snapshot = self.state.read().await.clone();
        if let Err(error) = write_atomic(&self.path, &snapshot) {
            log::warn!("account save failed: {error}");
        }
    }
}

fn ensure_ok(resp: &WebResponse) -> Result<(), String> {
    if resp.status == 401 || resp.status == 403 || (300..400).contains(&resp.status) {
        return Err("登录已失效，请重新扫码".to_string());
    }
    if resp.status != 200 {
        return Err(format!("上游返回 HTTP {}", resp.status));
    }
    if let Some(code) = resp.body.get("code").and_then(Value::as_i64) {
        if code == 101119 {
            return Err("登录已失效，请重新扫码".to_string());
        }
        if code != 0 && code != 200 {
            let message = text_field(&resp.body, "message")
                .or_else(|| text_field(&resp.body, "msg"))
                .unwrap_or_else(|| format!("上游错误码 {code}"));
            return Err(message);
        }
    }
    Ok(())
}

/// Stores one `Set-Cookie` line. Returns whether the jar changed.
///
/// `Expires` is ignored on purpose: the only cookie this client depends on
/// (`sessionid`) is a session cookie, and parsing RFC 1123 dates would add a
/// dependency for no benefit. `Max-Age=0` still deletes.
fn store_cookie(jar: &mut Vec<CookieRecord>, raw: &str, request_host: &str) -> bool {
    let mut parts = raw.split(';');
    let Some(pair) = parts.next() else {
        return false;
    };
    let Some((name, value)) = pair.split_once('=') else {
        return false;
    };
    let name = name.trim();
    let value = value.trim();
    if name.is_empty()
        || name.len() > 128
        || !name
            .chars()
            .all(|c| c.is_ascii_alphanumeric() || c == '_' || c == '-')
        || value.contains(';')
        || value.contains('\r')
        || value.contains('\n')
    {
        return false;
    }

    let mut domain = request_host.to_ascii_lowercase();
    let mut path = "/".to_string();
    let mut secure = false;
    let mut delete = false;
    let mut expires_at = None;
    for attr in parts {
        let attr = attr.trim();
        let (key, raw_value) = attr.split_once('=').unwrap_or((attr, ""));
        match key.trim().to_ascii_lowercase().as_str() {
            "domain" if !raw_value.trim().is_empty() => {
                domain = raw_value
                    .trim()
                    .trim_start_matches('.')
                    .to_ascii_lowercase();
            }
            "path" if raw_value.trim().starts_with('/') => {
                path = raw_value.trim().to_string();
            }
            "secure" => secure = true,
            "max-age" => {
                if let Ok(seconds) = raw_value.trim().parse::<i64>() {
                    if seconds <= 0 {
                        delete = true;
                    } else {
                        expires_at = Some(now_secs() + seconds);
                    }
                }
            }
            _ => {}
        }
    }

    // Only the reader's own host family is persisted. A redirect through
    // another ByteDance domain may still work with its in-memory cookies, but
    // they must not land in this file.
    if !domain_matches(request_host, &domain)
        || !(domain == "fanqienovel.com" || domain.ends_with(".fanqienovel.com"))
    {
        return false;
    }

    let existing = jar
        .iter()
        .position(|c| c.name.as_str() == name && c.domain == domain && c.path == path);
    if delete || value.is_empty() {
        if let Some(index) = existing {
            jar.remove(index);
            return true;
        }
        return false;
    }

    let record = CookieRecord {
        name: name.to_string(),
        value: value.to_string(),
        domain,
        path,
        secure,
        expires_at,
    };
    match existing {
        Some(index) => {
            if jar[index].value == record.value
                && jar[index].path == record.path
                && jar[index].secure == record.secure
                && jar[index].expires_at == record.expires_at
            {
                false
            } else {
                jar[index] = record;
                true
            }
        }
        None => {
            if jar.len() >= COOKIE_LIMIT {
                jar.remove(0);
            }
            jar.push(record);
            true
        }
    }
}

fn cookie_header(jar: &[CookieRecord], url: &Url) -> String {
    let host = url.host_str().unwrap_or("").to_ascii_lowercase();
    let path = url.path();
    let secure = url.scheme() == "https";
    let mut parts = Vec::new();
    for cookie in jar {
        if !domain_matches(&host, &cookie.domain) {
            continue;
        }
        if !path.starts_with(cookie.path.as_str()) {
            continue;
        }
        if cookie.secure && !secure {
            continue;
        }
        if cookie
            .expires_at
            .is_some_and(|expires| expires <= now_secs())
        {
            continue;
        }
        parts.push(format!("{}={}", cookie.name, cookie.value));
    }
    parts.join("; ")
}

fn has_session_cookie(jar: &[CookieRecord]) -> bool {
    jar.iter().any(|cookie| {
        cookie.name.as_str() == "sessionid"
            && !cookie.value.is_empty()
            && !cookie
                .expires_at
                .is_some_and(|expires| expires <= now_secs())
    })
}

fn domain_matches(host: &str, domain: &str) -> bool {
    let host = host.to_ascii_lowercase();
    let domain = domain.to_ascii_lowercase();
    let suffix = format!(".{domain}");
    host == domain || host.ends_with(suffix.as_str())
}

fn text_field(value: &Value, key: &str) -> Option<String> {
    let value = value.get(key)?;
    match value {
        Value::String(s) if !s.is_empty() => Some(s.clone()),
        Value::Number(_) | Value::Bool(_) => crate::json::value_to_string(value),
        _ => None,
    }
}

fn value_i64(value: &Value) -> Option<i64> {
    value
        .as_i64()
        .or_else(|| value.as_str().and_then(|s| s.parse::<i64>().ok()))
        .or_else(|| value.as_f64().map(|n| n as i64))
}

fn encode(raw: &str) -> String {
    url::form_urlencoded::byte_serialize(raw.as_bytes()).collect()
}

fn absolute_url(raw: &str) -> String {
    let raw = raw.trim();
    if raw.starts_with("http://") || raw.starts_with("https://") {
        raw.to_string()
    } else if let Some(rest) = raw.strip_prefix("//") {
        format!("https://{rest}")
    } else if raw.starts_with('/') {
        format!("{WEB_ORIGIN}{raw}")
    } else {
        format!("{WEB_ORIGIN}/{raw}")
    }
}

fn join_url(base: &str, location: &str) -> Result<String, String> {
    let location = location.trim();
    if location.starts_with("http://") || location.starts_with("https://") {
        return Ok(location.to_string());
    }
    let base = Url::parse(base).map_err(|e| format!("bad redirect base: {e}"))?;
    base.join(location)
        .map(|url| url.to_string())
        .map_err(|e| format!("bad redirect target: {e}"))
}

fn now_secs() -> i64 {
    crate::timeutil::now_secs()
}

fn now_millis() -> i64 {
    crate::timeutil::now_millis()
}

/// Writes beside the target and renames, so an interrupted save cannot leave a
/// truncated session file. On Unix the file is restricted to the owner; on
/// Windows the runtime directory already inherits the user's profile ACL.
fn write_atomic(path: &Path, value: &AccountFile) -> Result<(), String> {
    let data = serde_json::to_vec(value).map_err(|e| format!("serialize account: {e}"))?;
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| format!("create {}: {e}", parent.display()))?;
    }
    let tmp = path.with_extension("json.tmp");
    std::fs::write(&tmp, &data).map_err(|e| format!("write {}: {e}", tmp.display()))?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(&tmp, std::fs::Permissions::from_mode(0o600));
    }
    std::fs::rename(&tmp, path).map_err(|e| format!("rename {}: {e}", path.display()))?;
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn url(raw: &str) -> Url {
        Url::parse(raw).unwrap()
    }

    #[test]
    fn stores_and_sends_only_the_reader_domain() {
        let mut jar = Vec::new();
        assert!(store_cookie(
            &mut jar,
            "sessionid=abc; Path=/; Domain=.fanqienovel.com; HttpOnly",
            "fanqienovel.com"
        ));
        assert_eq!(
            cookie_header(&jar, &url("https://fanqienovel.com/api/x")),
            "sessionid=abc"
        );
        assert_eq!(
            cookie_header(&jar, &url("https://www.fanqienovel.com/api/x")),
            "sessionid=abc"
        );
        assert_eq!(cookie_header(&jar, &url("https://evil.example/api/x")), "");
    }

    #[test]
    fn rejects_foreign_cookie_domains() {
        let mut jar = Vec::new();
        assert!(!store_cookie(
            &mut jar,
            "sessionid=abc; Domain=.example.com",
            "fanqienovel.com"
        ));
        assert!(jar.is_empty());
    }

    #[test]
    fn respects_cookie_paths() {
        let mut jar = Vec::new();
        store_cookie(
            &mut jar,
            "passport_csrf_token=t; Path=/passport",
            "fanqienovel.com",
        );
        assert_eq!(
            cookie_header(
                &jar,
                &url("https://fanqienovel.com/passport/web/get_qrcode/")
            ),
            "passport_csrf_token=t"
        );
        assert_eq!(
            cookie_header(&jar, &url("https://fanqienovel.com/api/user/info/v2")),
            ""
        );
    }

    #[test]
    fn max_age_zero_deletes_the_cookie() {
        let mut jar = Vec::new();
        store_cookie(&mut jar, "sessionid=abc; Path=/", "fanqienovel.com");
        assert!(store_cookie(
            &mut jar,
            "sessionid=; Path=/; Max-Age=0",
            "fanqienovel.com"
        ));
        assert!(jar.is_empty());
    }

    #[test]
    fn missing_ticket_is_reported_as_an_error_not_a_panic() {
        let dir = std::env::temp_dir().join(format!("fqpc-account-{}", std::process::id()));
        let manager = AccountManager::new(dir.join("account.json")).unwrap();
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .unwrap();
        let value = runtime.block_on(manager.poll_qr()).unwrap();
        assert_eq!(value["stage"], "error");
    }
}
