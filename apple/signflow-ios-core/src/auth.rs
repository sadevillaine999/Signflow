use crate::pairing::reject_symlinks_along_path;
use isideload::{
    SideloadError,
    anisette::remote_v3::{DEFAULT_ANISETTE_V3_URL, RemoteV3AnisetteProvider},
    auth::apple_account::{
        AppleAccount, TwoFactorCallbackParams, TwoFactorCallbackResponse,
    },
    dev::{developer_session::DeveloperSession, teams::TeamsApi},
    util::fs_storage::FsStorage,
};
use rootcause::prelude::*;
use serde::{Deserialize, Serialize};
use std::{
    collections::HashMap,
    path::Path,
    sync::{
        Mutex, Once, OnceLock,
        atomic::{AtomicBool, AtomicU64, Ordering},
    },
    time::{Duration, Instant},
};
use tokio::sync::mpsc;
use zeroize::{Zeroize, ZeroizeOnDrop};

static INIT_ISIDELOAD: Once = Once::new();
static INIT_RUSTLS: Once = Once::new();
static AUTH_RUNTIME: OnceLock<tokio::runtime::Runtime> = OnceLock::new();
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);
static AUTH_SESSIONS: OnceLock<Mutex<HashMap<u64, PendingAuthSession>>> = OnceLock::new();

const MAX_PENDING_SESSIONS: usize = 4;
const SESSION_TTL: Duration = Duration::from_secs(600);
const AUTH_STEP_TIMEOUT: Duration = Duration::from_secs(45);

struct PendingAuthSession {
    cmd_tx: mpsc::Sender<TwoFactorCallbackResponse>,
    step_rx: mpsc::Receiver<Result<AuthStepResponse, String>>,
    created_at: Instant,
}

#[derive(Deserialize, Zeroize, ZeroizeOnDrop)]
pub struct AuthStartRequest {
    pub email: String,
    pub password: String,
    pub storage_dir: String,
    #[serde(default)]
    pub anisette_url: Option<String>,
}

impl std::fmt::Debug for AuthStartRequest {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthStartRequest")
            .field("email", &self.email)
            .field("storage_dir", &self.storage_dir)
            .finish_non_exhaustive()
    }
}

#[derive(Debug, Deserialize)]
pub struct AuthRespondRequest {
    pub handle: u64,
    pub action: String,
    #[serde(default)]
    pub code: Option<String>,
    #[serde(default)]
    pub number_id: Option<u32>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTrustedNumber {
    pub id: u32,
    pub number: String,
    pub last_two_digits: String,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AuthTeamInfo {
    pub id: String,
    pub name: String,
}

#[derive(Clone, Serialize, Deserialize)]
pub struct AuthStepResponse {
    pub state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub handle: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub sms: Option<bool>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub retry: Option<bool>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub numbers: Vec<AuthTrustedNumber>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub email: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub token: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub duration: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub expiry: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub adsid: Option<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub teams: Vec<AuthTeamInfo>,
}

impl std::fmt::Debug for AuthStepResponse {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("AuthStepResponse")
            .field("state", &self.state)
            .field("handle", &self.handle)
            .field("team_count", &self.teams.len())
            .finish_non_exhaustive()
    }
}

pub(crate) fn ensure_global_providers() {
    INIT_RUSTLS.call_once(|| {
        #[allow(deprecated)]
        let _ = rustls::crypto::ring::default_provider().install_default();
    });
    INIT_ISIDELOAD.call_once(|| {
        let _ = isideload::init();
    });
}

pub(crate) fn validate_anisette_url(raw: Option<&str>) -> Result<&str, Report> {
    let url = raw
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .unwrap_or(DEFAULT_ANISETTE_V3_URL);
    if !url.starts_with("https://")
        || url.len() > 256
        || url.bytes().any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
    {
        bail!("invalid anisette HTTPS URL");
    }
    Ok(url)
}

pub(crate) fn runtime() -> Result<&'static tokio::runtime::Runtime, Report> {
    if let Some(rt) = AUTH_RUNTIME.get() {
        return Ok(rt);
    }
    let built = tokio::runtime::Builder::new_multi_thread()
        .worker_threads(2)
        .enable_all()
        .build()
        .context("failed to initialize auth async runtime")?;
    let _ = AUTH_RUNTIME.set(built);
    AUTH_RUNTIME
        .get()
        .ok_or_else(|| report!("auth async runtime unavailable"))
}

fn sessions() -> &'static Mutex<HashMap<u64, PendingAuthSession>> {
    AUTH_SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn sanitize_auth_error(err: &Report) -> String {
    if let Some((code, msg)) = err.iter_reports().find_map(|node| {
        match node.downcast_current_context::<SideloadError>()? {
            SideloadError::AuthWithMessage(c, m) | SideloadError::DeveloperError(c, m) => {
                Some((*c, m.as_str()))
            }
            _ => None,
        }
    }) {
        let cleaned: String = msg
            .chars()
            .filter(|c| !c.is_control())
            .take(180)
            .collect();
        return format!("Apple error {code}: {cleaned}");
    }
    let raw = format!("{err:#}");
    let first_line = raw.lines().next().unwrap_or("Apple ID sign-in failed");
    first_line
        .chars()
        .filter(|c| !c.is_control())
        .take(180)
        .collect()
}

pub fn auth_start(req: AuthStartRequest) -> Result<AuthStepResponse, Report> {
    ensure_global_providers();
    let email = req.email.trim().to_owned();
    if email.is_empty() || !email.contains('@') {
        bail!("Введите корректный Apple ID Email.");
    }
    if req.password.is_empty() {
        bail!("Введите пароль Apple ID.");
    }
    let storage_root = Path::new(req.storage_dir.trim());
    reject_symlinks_along_path(storage_root)?;
    let anisette_dir = storage_root.join("anisette");
    std::fs::create_dir_all(&anisette_dir).context("failed to create anisette storage dir")?;

    let anisette_url = validate_anisette_url(req.anisette_url.as_deref())?.to_owned();
    let password = req.password.clone();

    let (cmd_tx, cmd_rx) = mpsc::channel::<TwoFactorCallbackResponse>(4);
    let (step_tx, mut step_rx) = mpsc::channel::<Result<AuthStepResponse, String>>(4);
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);

    let rt = runtime()?;
    let email_c = email.clone();
    rt.spawn(async move {
        let res = run_login_flow(handle, email_c, password, anisette_dir, anisette_url, step_tx.clone(), cmd_rx).await;
        let payload = match res {
            Ok(ready) => Ok(ready),
            Err(err) => Err(sanitize_auth_error(&err)),
        };
        let _ = step_tx.send(payload).await;
    });

    let first_step = rt.block_on(async {
        tokio::time::timeout(AUTH_STEP_TIMEOUT, step_rx.recv())
            .await
            .map_err(|_| report!("Превышено время ожидания ответа Apple."))?
            .ok_or_else(|| report!("Процесс входа завершился без ответа."))
    })?;

    match first_step {
        Ok(step) if step.state == "needs_2fa" => {
            let mut guard = sessions()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let now = Instant::now();
            guard.retain(|_, s| now.duration_since(s.created_at) < SESSION_TTL);
            let oldest_to_evict = (guard.len() >= MAX_PENDING_SESSIONS)
                .then(|| {
                    guard
                        .iter()
                        .min_by_key(|(_, s)| s.created_at)
                        .map(|(&k, _)| k)
                })
                .flatten();
            if let Some(oldest_key) = oldest_to_evict {
                guard.remove(&oldest_key);
            }
            guard.insert(
                handle,
                PendingAuthSession {
                    cmd_tx,
                    step_rx,
                    created_at: now,
                },
            );
            Ok(step)
        }
        Ok(ready) => Ok(ready),
        Err(msg) => bail!("{msg}"),
    }
}

async fn run_login_flow(
    handle: u64,
    email: String,
    mut password: String,
    anisette_dir: std::path::PathBuf,
    anisette_url: String,
    step_tx: mpsc::Sender<Result<AuthStepResponse, String>>,
    cmd_rx: mpsc::Receiver<TwoFactorCallbackResponse>,
) -> Result<AuthStepResponse, Report> {
    let provider = RemoteV3AnisetteProvider::new(
        &anisette_url,
        Box::new(FsStorage::new(anisette_dir)),
        "0".into(),
    )?;
    let mut account = AppleAccount::builder(&email)
        .anisette_provider(provider)
        .build()
        .await?;

    let cmd_rx = std::sync::Arc::new(tokio::sync::Mutex::new(cmd_rx));
    let tried_unknown = std::sync::Arc::new(AtomicBool::new(false));
    let login_res = account
        .login(&password, move |params: TwoFactorCallbackParams| {
            let tried_unknown = std::sync::Arc::clone(&tried_unknown);
            let step_tx = step_tx.clone();
            let cmd_rx = std::sync::Arc::clone(&cmd_rx);
            async move {
                if params.unknown {
                    if !tried_unknown.swap(true, Ordering::SeqCst) {
                        if let Some(first) = params.numbers.first() {
                            return Ok(TwoFactorCallbackResponse::SendSms(first.id));
                        }
                        return Ok(TwoFactorCallbackResponse::SendToDevices);
                    }
                    bail!("Не удалось определить способ 2FA Apple ID.");
                }
                let numbers = params
                    .numbers
                    .iter()
                    .map(|n| AuthTrustedNumber {
                        id: n.id,
                        number: n.number_with_dial_code.clone(),
                        last_two_digits: n.last_two_digits.clone(),
                    })
                    .collect();
                let step = AuthStepResponse {
                    state: "needs_2fa".into(),
                    handle: Some(handle),
                    sms: Some(params.sms),
                    retry: Some(params.last_error.is_some()),
                    numbers,
                    email: None,
                    token: None,
                    duration: None,
                    expiry: None,
                    adsid: None,
                    teams: Vec::new(),
                };
                step_tx
                    .send(Ok(step))
                    .await
                    .map_err(|_| report!("auth session UI closed"))?;
                let mut rx = cmd_rx.lock().await;
                let cmd = rx.recv().await.unwrap_or(TwoFactorCallbackResponse::Abort);
                Ok(cmd)
            }
        })
        .await;
    password.zeroize();
    login_res?;

    let token = account.get_app_token("xcode.auth").await?;
    let adsid = account
        .spd
        .as_ref()
        .and_then(|d| d.get("adsid"))
        .and_then(|v| v.as_string())
        .ok_or_else(|| report!("Apple SPD response omitted ADSID"))?
        .to_owned();

    let mut dev = DeveloperSession::new(
        token.clone(),
        adsid.clone(),
        account.grandslam_client.clone(),
        account.anisette_generator.clone(),
    );
    let teams = dev
        .list_teams()
        .await?
        .into_iter()
        .map(|t| AuthTeamInfo {
            name: t.name.unwrap_or_else(|| t.team_id.clone()),
            id: t.team_id,
        })
        .collect::<Vec<_>>();

    Ok(AuthStepResponse {
        state: "ready".into(),
        handle: None,
        sms: None,
        retry: None,
        numbers: Vec::new(),
        email: Some(email),
        token: Some(token.token),
        duration: Some(token.duration),
        expiry: Some(token.expiry),
        adsid: Some(adsid),
        teams,
    })
}

pub fn auth_respond(req: AuthRespondRequest) -> Result<AuthStepResponse, Report> {
    let command = match req.action.as_str() {
        "submit_code" => {
            let code = req
                .code
                .as_deref()
                .map(str::trim)
                .filter(|c| c.len() == 6 && c.bytes().all(|b| b.is_ascii_digit()))
                .ok_or_else(|| report!("Введите 6-значный код подтверждения Apple."))?;
            TwoFactorCallbackResponse::SubmitCode(code.to_owned())
        }
        "send_sms" => {
            let id = req
                .number_id
                .ok_or_else(|| report!("Не выбран номер телефона для SMS."))?;
            TwoFactorCallbackResponse::SendSms(id)
        }
        "send_to_devices" => TwoFactorCallbackResponse::SendToDevices,
        "resend_code" => TwoFactorCallbackResponse::ResendCode,
        "abort" => TwoFactorCallbackResponse::Abort,
        _ => bail!("Неизвестное действие подтверждения 2FA."),
    };

    let mut session = {
        let mut guard = sessions()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard
            .remove(&req.handle)
            .ok_or_else(|| report!("Сеанс подтверждения 2FA не найден или истёк."))?
    };

    if matches!(command, TwoFactorCallbackResponse::Abort) {
        let _ = session.cmd_tx.try_send(TwoFactorCallbackResponse::Abort);
        bail!("Вход отменён.");
    }

    let rt = runtime()?;
    let next_step = rt.block_on(async {
        session
            .cmd_tx
            .send(command)
            .await
            .map_err(|_| report!("Сеанс входа уже завершился."))?;
        tokio::time::timeout(AUTH_STEP_TIMEOUT, session.step_rx.recv())
            .await
            .map_err(|_| report!("Превышено время ожидания ответа Apple."))?
            .ok_or_else(|| report!("Процесс входа завершился без ответа."))
    })?;

    match next_step {
        Ok(step) if step.state == "needs_2fa" => {
            let mut guard = sessions()
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            guard.insert(req.handle, session);
            Ok(step)
        }
        Ok(ready) => Ok(ready),
        Err(msg) => bail!("{msg}"),
    }
}

pub fn auth_cancel(handle: u64) -> bool {
    let removed = {
        let mut guard = sessions()
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        guard.remove(&handle)
    };
    if let Some(session) = removed {
        let _ = session.cmd_tx.try_send(TwoFactorCallbackResponse::Abort);
        true
    } else {
        false
    }
}
