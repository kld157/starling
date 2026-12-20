//! LittleSkin's Yggdrasil API (`https://littleskin.cn/api/yggdrasil`), a Blessing Skin
//! server that implements authlib-injector's Yggdrasil protocol. Passwords are used for
//! one request only; the SecretStore keeps the access token and the launcher client token.
//! <https://manual.littleskin.cn/yggdrasil/>
use super::*;
use base64::Engine as _;

const BASE: &str = "https://littleskin.cn/api/yggdrasil";

fn agent() -> ureq::Agent {
    ureq::AgentBuilder::new()
        .timeout(Duration::from_secs(20))
        .redirects(0)
        .user_agent(&format!("starling/{}", env!("CARGO_PKG_VERSION")))
        .build()
}

fn exchange(endpoint: &str, body: Value) -> Result<Value, String> {
    let (status, value) = send(agent().post(endpoint), Some(Body::Json(body)), "LittleSkin")?;
    match status {
        200 => Ok(value),
        400 | 401 | 403 => Err("starling.account.error.littleskin_refused".into()),
        429 => Err("starling.account.error.littleskin_limit".into()),
        _ => Err("starling.account.error.littleskin_unavailable".into()),
    }
}

/// A UUID (32 hex digits, dashes allowed) and a 1–16 character player name.
fn valid_profile(profile: &Value) -> Option<(String, String)> {
    let uuid = str_field(profile, "id")
        .unwrap_or_default()
        .replace('-', "")
        .to_lowercase();
    let name = str_field(profile, "name").unwrap_or_default();
    let name_ok = (1..=16).contains(&name.chars().count())
        && !name.chars().any(|c| c.is_control() || c.is_whitespace());
    (uuid.len() == 32 && uuid.bytes().all(|b| b.is_ascii_hexdigit()) && name_ok)
        .then_some((uuid, name))
}

fn decode_profile(
    value: &Value,
    client: &str,
    fallback: Option<(&str, &str)>,
) -> Result<(Account, Secrets), String> {
    // authlib's login answer has selectedProfile only when the account has one character;
    // otherwise availableProfiles lists them and the first one is used.
    let chosen = value
        .get("selectedProfile")
        .filter(|p| p.is_object())
        .or_else(|| {
            value
                .get("availableProfiles")
                .and_then(Value::as_array)
                .and_then(|list| list.first())
        });
    let (uuid, name) = if let Some(profile) = chosen {
        valid_profile(profile).ok_or("starling.account.error.littleskin_profile")?
    } else if let Some((uuid, name)) = fallback {
        (uuid.to_owned(), name.to_owned())
    } else {
        return Err("starling.account.error.littleskin_profile".into());
    };
    let token = str_field(value, "accessToken")
        .filter(|t| !t.is_empty())
        .ok_or("starling.account.error.littleskin_session")?;
    if value
        .get("clientToken")
        .and_then(Value::as_str)
        .is_some_and(|t| t != client)
    {
        return Err("starling.account.error.littleskin_client".into());
    }
    Ok((
        Account {
            provider: Provider::LittleSkin,
            uuid,
            name,
            skin: None,
            cape: None,
        },
        Secrets {
            provider: Provider::LittleSkin,
            refresh_token: client.into(),
            minecraft_token: token,
            minecraft_expires_at: now() + 3600,
            xuid: None,
        },
    ))
}

fn decode_textures(encoded: &str) -> Option<Value> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(encoded)
        .ok()?;
    serde_json::from_slice(&bytes).ok()
}

/// Only LittleSkin's own hosts: the Yggdrasil root names `littleskin.cn` in its skinDomains
/// and authlib denies textures elsewhere.
fn allowed_texture_url(url: &str) -> bool {
    let Some(rest) = url
        .strip_prefix("https://")
        .or_else(|| url.strip_prefix("http://"))
    else {
        return false;
    };
    let host = rest.split(['/', '?', '#']).next().unwrap_or_default();
    if host.contains('@') || host.contains(':') {
        return false;
    }
    host == "littleskin.cn" || host.ends_with(".littleskin.cn")
}

fn update_textures(account: &mut Account) {
    let url = format!(
        "{BASE}/sessionserver/session/minecraft/profile/{}?unsigned=false",
        account.uuid
    );
    let Ok((200, value)) = send(agent().get(&url), None, "LittleSkin skins") else {
        return;
    };
    let Some(property) = value
        .get("properties")
        .and_then(Value::as_array)
        .and_then(|props| {
            props
                .iter()
                .find(|p| p.get("name").and_then(Value::as_str) == Some("textures"))
        })
    else {
        return;
    };
    let Some(textures) = str_field(property, "value")
        .as_deref()
        .and_then(decode_textures)
    else {
        return;
    };
    let textures = &textures["textures"];
    let skin = textures["SKIN"]["url"]
        .as_str()
        .filter(|url| allowed_texture_url(url))
        .map(str::to_owned);
    if let Some(skin) = skin {
        let slim = textures["SKIN"]["metadata"]["model"] == "slim";
        account.skin = Some((skin, if slim { "slim" } else { "classic" }.into()));
    }
    account.cape = textures["CAPE"]["url"]
        .as_str()
        .filter(|url| allowed_texture_url(url))
        .map(str::to_owned);
}

/// Direct login with LittleSkin's username (or email) and password. Neither is persisted,
/// included in errors, or passed to the game.
pub fn authenticate(username: &str, password: &str) -> Result<(Account, Secrets), String> {
    authenticate_with(BASE, username, password)
}

fn authenticate_with(
    base: &str,
    username: &str,
    password: &str,
) -> Result<(Account, Secrets), String> {
    if username.trim().is_empty() || password.is_empty() {
        return Err("starling.account.error.littleskin_credentials".into());
    }
    let mut random = [0u8; 16];
    getrandom::fill(&mut random).map_err(|_| "starling.account.error.littleskin_random")?;
    let client: String = random.iter().map(|b| format!("{b:02x}")).collect();
    let value = exchange(
        &format!("{base}/authserver/authenticate"),
        json!({
            "username": username.trim(),
            "password": password,
            "clientToken": client,
            "requestUser": true,
            "agent": {"name": "Minecraft", "version": 1},
        }),
    )?;
    let (mut account, secrets) = decode_profile(&value, &client, None)?;
    update_textures(&mut account);
    Ok((account, secrets))
}

pub(super) fn refresh(account: &Account, secrets: &Secrets) -> Result<(Account, Secrets), String> {
    refresh_with(BASE, account, secrets)
}

fn refresh_with(
    base: &str,
    account: &Account,
    secrets: &Secrets,
) -> Result<(Account, Secrets), String> {
    let value = exchange(
        &format!("{base}/authserver/refresh"),
        json!({
            "accessToken": secrets.minecraft_token,
            "clientToken": secrets.refresh_token,
            "requestUser": true,
        }),
    )?;
    let (mut renewed, secrets) = decode_profile(
        &value,
        &secrets.refresh_token,
        Some((&account.uuid, &account.name)),
    )?;
    if renewed.uuid != account.uuid {
        return Err("starling.account.error.littleskin_changed".into());
    }
    update_textures(&mut renewed);
    Ok((renewed, secrets))
}

pub(super) fn fresh(account: &Account, secrets: Secrets) -> Result<(Account, Secrets), String> {
    if secrets.minecraft_expires_at > now() + 1200 {
        return Ok((account.clone(), secrets));
    }
    refresh(account, &secrets)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_login_answer_without_a_selected_profile_uses_the_first_character() {
        let value = json!({
            "accessToken": "private-access",
            "clientToken": "private-client",
            "availableProfiles": [
                {"id": "0123456789abcdef0123456789abcdef", "name": "Player"},
                {"id": "fedcba9876543210fedcba9876543210", "name": "Other"}
            ]
        });
        let (account, secrets) = decode_profile(&value, "private-client", None).unwrap();
        assert_eq!(account.provider, Provider::LittleSkin);
        assert_eq!(account.name, "Player");
        assert_eq!(secrets.access_token(), "private-access");
        assert!(!format!("{secrets:?}").contains("private"));
        assert!(!serde_json::to_string(&account).unwrap().contains("private"));
        assert!(decode_profile(&value, "another-client", None).is_err());
    }

    #[test]
    fn refresh_without_a_profile_keeps_the_account_profile() {
        let account = Account {
            provider: Provider::LittleSkin,
            uuid: "0123456789abcdef0123456789abcdef".into(),
            name: "Player".into(),
            skin: None,
            cape: None,
        };
        let value = json!({
            "accessToken": "renewed-access",
            "clientToken": "client",
        });
        let (renewed, secrets) =
            decode_profile(&value, "client", Some((&account.uuid, &account.name))).unwrap();
        assert_eq!(renewed, account);
        assert_eq!(secrets.access_token(), "renewed-access");
    }

    #[test]
    fn textures_only_come_from_littleskin_hosts() {
        assert!(allowed_texture_url(
            "https://littleskin.cn/api/textures/abc"
        ));
        assert!(allowed_texture_url("https://textures.littleskin.cn/a.png"));
        assert!(!allowed_texture_url(
            "http://littleskin.cn.evil.example/a.png"
        ));
        assert!(!allowed_texture_url("https://token@littleskin.cn/a.png"));
        assert!(!allowed_texture_url("https://evil.example/littleskin.cn"));
        let payload = json!({"textures": {
            "SKIN": {"url": "https://littleskin.cn/api/textures/abc", "metadata": {"model": "slim"}},
            "CAPE": {"url": "https://littleskin.cn/api/textures/cape"}
        }});
        let encoded = base64::engine::general_purpose::STANDARD.encode(payload.to_string());
        assert_eq!(
            decode_textures(&encoded).unwrap()["textures"]["SKIN"]["metadata"]["model"],
            "slim"
        );
    }
}
