//! `/api/account/*` Web bridge.
//!
//! The page never sees the session cookie; these handlers are the only path to
//! the account. Mutating actions require POST because the loopback adapter
//! rejects foreign `Origin` values and the session cookie is SameSite=Strict.
//! The listener discards request bodies, so arguments arrive in the query
//! string like every other write route in this core.

use serde_json::json;

use crate::dispatch::Response;
use crate::endpoints::{Params, Server};
use crate::json::{web_err, web_ok};

pub async fn handle(server: &Server, rest: &str, method: &str, q: &Params) -> Response {
    let account = &server.ctx.account;
    let post = method.eq_ignore_ascii_case("POST");

    let result = match rest {
        "status" => Ok(account.status().await),
        "qr/start" => {
            if !post {
                return method_not_allowed();
            }
            account.start_qr().await
        }
        "qr/poll" => account.poll_qr().await,
        "logout" => {
            if !post {
                return method_not_allowed();
            }
            account.logout().await;
            Ok(json!({ "logged_in": false }))
        }
        "sync" => {
            if !post {
                return method_not_allowed();
            }
            account.sync().await
        }
        "shelf" => {
            if !post {
                return method_not_allowed();
            }
            let book_id = q.get_str("book_id");
            let action = q.get_str("action");
            match action.as_str() {
                "add" => account.set_shelf(true, &book_id).await,
                "remove" => account.set_shelf(false, &book_id).await,
                _ => return bad_request("action 必须是 add 或 remove"),
            }
        }
        "progress" => {
            if !post {
                return method_not_allowed();
            }
            let book_id = q.get_str("book_id");
            let item_id = q.get_str("item_id");
            if book_id.is_empty() || item_id.is_empty() {
                return bad_request("缺少 book_id 或 item_id");
            }
            let index = q.get_str("index").parse::<i64>().unwrap_or(0);
            account.push_progress(&book_id, &item_id, index).await
        }
        _ => {
            return Response::json(404, &web_err(404, "unknown account api"));
        }
    };

    match result {
        Ok(data) => Response::json(200, &web_ok(data)),
        Err(message) => Response::json(502, &web_err(502, &message)),
    }
}

fn method_not_allowed() -> Response {
    let mut response = Response::json(405, &web_err(405, "method not allowed"));
    response
        .headers
        .push(("allow".to_string(), "POST".to_string()));
    response
}

fn bad_request(message: &str) -> Response {
    Response::json(400, &web_err(400, message))
}
