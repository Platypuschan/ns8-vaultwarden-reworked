//! Least-privilege, server-to-server registered-device bridge.
//! No admin/user credentials and no user-wide logout notifications.
use rocket::{http::Status, request::{FromRequest, Outcome, Request}, serde::json::Json, Route};
use serde::Deserialize;
use serde_json::Value;
use crate::{crypto, db::{DbConn, models::{Device, SsoUser}}, util::format_date, CONFIG};

fn display_name(name: &str) -> String {
    name.chars().take(512).map(|c| if c.is_control() { ' ' } else { c }).collect()
}

fn valid_device_id(id: &str) -> bool {
    id.len() <= 262144
}

#[cfg(test)]
mod metadata_tests {
    use super::{display_name, valid_device_id};

    #[test]
    fn display_names_are_bounded_without_splitting_unicode() {
        assert_eq!(display_name(&"x".repeat(513)), "x".repeat(512));
        assert_eq!(display_name("before\n\u{7f}\u{85}after"), "before   after");
        assert_eq!(display_name(&"😀".repeat(513)), "😀".repeat(512));
    }

    #[test]
    fn identifiers_only_have_a_byte_budget() {
        for id in ["".to_owned(), " exact\n\0😀 ".to_owned(), "x".repeat(129), "x".repeat(257), "😀".repeat(65536)] {
            assert!(valid_device_id(&id));
        }
        assert!(!valid_device_id(&"x".repeat(262145)));
        assert!(!valid_device_id(&"😀".repeat(65537)));
    }
}

pub fn routes() -> Vec<Route> {
    routes![devices]
}

pub struct DeviceBridge;

#[rocket::async_trait]
impl<'r> FromRequest<'r> for DeviceBridge {
    type Error = ();
    async fn from_request(request: &'r Request<'_>) -> Outcome<Self, Self::Error> {
        let secret = std::env::var("NS8_DEVICE_API_SECRET").unwrap_or_default();
        if !CONFIG.sso_enabled()
            || std::env::var("NS8_MANAGED_CONFIG").as_deref() != Ok("true")
            || secret.len() < 32
        {
            return Outcome::Error((Status::NotFound, ()));
        }
        let mut credentials = request.headers().get("X-NS8-Devices");
        let credential = credentials.next().unwrap_or_default();
        if credentials.next().is_some() || !crypto::ct_eq(credential, &secret) {
            warn!("NS8 device bridge: credential rejected");
            return Outcome::Error((Status::Unauthorized, ()));
        }
        Outcome::Success(Self)
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct DeviceRequest {
    issuer: String,
    subject: String,
    operation: String,
    device_id: Option<String>,
}

#[post("/ns8/devices", format = "json", data = "<data>")]
async fn devices(_bridge: DeviceBridge, data: Json<DeviceRequest>, conn: DbConn) -> Result<Json<Value>, Status> {
    if data.issuer.is_empty() || data.issuer.len() > 2048
        || data.subject.is_empty() || data.subject.len() > 512
        || data.subject.chars().any(char::is_control)
        || data.issuer != CONFIG.sso_authority()
        || !matches!(data.operation.as_str(), "list" | "revoke")
        || (data.operation == "list" && data.device_id.is_some())
        || (data.operation == "revoke" && data.device_id.as_deref().is_none_or(|id| !valid_device_id(id)))
    {
        return Err(Status::BadRequest);
    }
    let identifier = format!("{}/{}", data.issuer, data.subject);
    let entries = if let Some((user, _)) = SsoUser::find_by_identifier(&identifier, &conn).await {
        if !user.enabled {
            return Err(Status::Forbidden);
        }
        if let Some(id) = data.device_id.as_deref() {
            // Managed NS8 policy disables push. Refuse an unsupported override
            // rather than deleting the sole local handle of a relay enrollment.
            if CONFIG.push_enabled() {
                return Err(Status::ServiceUnavailable);
            }
            let device_id = id.to_owned().into();
            if !Device::delete_by_uuid_and_user(&device_id, &user.uuid, &conn).await.map_err(|_| Status::InternalServerError)? {
                return Err(Status::NotFound);
            }
            crate::api::notifications::disconnect_device(&user.uuid, &device_id);
            // send_logout excludes its device argument; it is NOT targeted logout.
            // Row deletion is authoritative. Never deauthorize the user's other devices.
            info!("NS8 device bridge: revoke completed");
            return Ok(Json(json!({"revoked": true, "device_id": id})));
        }
        Device::find_by_user(&user.uuid, &conn).await.into_iter().filter(|device| !device.is_new()).map(|device| json!({
            "id": device.uuid,
            "name": display_name(&device.name),
            "type": device.atype,
            "createdAt": format_date(&device.created_at),
            "lastActiveAt": format_date(&device.updated_at),
            "status": "registered"
        })).collect::<Vec<_>>()
    } else {
        if data.operation == "revoke" {
            return Err(Status::NotFound);
        }
        Vec::new()
    };
    info!("NS8 device bridge: list completed");
    Ok(Json(json!({"devices": entries})))
}
