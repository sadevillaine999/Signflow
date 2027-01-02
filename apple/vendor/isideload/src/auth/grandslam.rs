use super::middleware::WasmProxyMiddleware;
use plist::Dictionary;
use plist_macro::plist_to_xml_string;
#[cfg(not(feature = "wasm"))]
use reqwest::Certificate;
#[cfg(not(feature = "wasm"))]
use std::time::Duration;
use reqwest::{
    ClientBuilder,
    header::{HeaderMap, HeaderValue},
};
use reqwest_middleware::ClientBuilder as MwClientBuilder;
use rootcause::prelude::*;
use tracing::debug;
use tracing::warn;

#[cfg(not(feature = "wasm"))]
use crate::sideload::cert_identity::APPLE_ROOT;
use crate::{
    SideloadError,
    anisette::AnisetteClientInfo,
    util::plist::{PlistDataExtract, SensitivePlistAttachment},
};

const URL_BAG: &str = "https://gsa.apple.com/grandslam/GsService2/lookup";

pub struct GrandSlam {
    pub client: reqwest_middleware::ClientWithMiddleware,
    pub client_info: AnisetteClientInfo,
    url_bag: Dictionary,
}

impl GrandSlam {
    /// Create a new GrandSlam instance
    ///
    /// # Arguments
    /// - `client`: The reqwest client to use for requests
    pub async fn new(
        client_info: AnisetteClientInfo,
        debug: bool,
        proxy_url: Option<String>,
    ) -> Result<Self, Report> {
        let client =
            Self::build_reqwest_client(debug, proxy_url).context("Failed to build HTTP client")?;
        let base_headers = Self::base_headers(&client_info, false)?;
        let url_bag = Self::fetch_url_bag(&client, base_headers).await?;
        Ok(Self {
            client,
            client_info,
            url_bag,
        })
    }

    /// Fetch the URL bag from GrandSlam and cache it
    pub async fn fetch_url_bag(
        client: &reqwest_middleware::ClientWithMiddleware,
        base_headers: HeaderMap,
    ) -> Result<Dictionary, Report> {
        debug!("Fetching URL bag from GrandSlam");
        let resp = client
            .get(URL_BAG)
            .headers(base_headers)
            .send()
            .await
            .context("Failed to fetch URL Bag")?
            .text()
            .await
            .context("Failed to read URL Bag response text")?;

        let dict: Dictionary =
            plist::from_bytes(resp.as_bytes()).context("Failed to parse URL Bag plist")?;
        let urls = dict
            .get("urls")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| report!("URL Bag plist missing 'urls' dictionary"))?;

        Ok(urls)
    }

    pub fn get_url(&self, key: &str) -> Result<String, Report> {
        let url = self
            .url_bag
            .get_string(key)
            .context("Unable to find key in URL bag")?;
        Ok(url)
    }

    pub fn get(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn get_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .get(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn put_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .put(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn post(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub fn post_sms(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .post(url)
            .headers(Self::base_headers(&self.client_info, true)?);

        Ok(builder)
    }

    pub fn patch(&self, url: &str) -> Result<reqwest_middleware::RequestBuilder, Report> {
        let builder = self
            .client
            .patch(url)
            .headers(Self::base_headers(&self.client_info, false)?);

        Ok(builder)
    }

    pub async fn plist_request(
        &self,
        url: &str,
        body: &Dictionary,
        additional_headers: Option<HeaderMap>,
        retry_limit: Option<u32>,
    ) -> Result<Dictionary, Report> {
        let max_retries = retry_limit.unwrap_or(0).min(10);
        let body_xml = plist_to_xml_string(body);
        let mut attempt = 0u32;

        let resp = loop {
            let result = self
                .post(url)?
                .headers(
                    additional_headers
                        .clone()
                        .unwrap_or_else(reqwest::header::HeaderMap::new),
                )
                .body(body_xml.clone())
                .send()
                .await
                .context("Failed to send grandslam request")?;

            if retry_limit.is_some() && result.status() == reqwest::StatusCode::TOO_MANY_REQUESTS {
                if attempt < max_retries {
                    let retry_after_secs = result
                        .headers()
                        .get(reqwest::header::RETRY_AFTER)
                        .and_then(|v| v.to_str().ok())
                        .and_then(|s| s.trim().parse::<u64>().ok())
                        .map(|s| s.clamp(1, 60));
                    let backoff_secs = retry_after_secs.unwrap_or_else(|| 1u64 << attempt.min(5));
                    let remaining = max_retries - attempt;
                    warn!(
                        "Received 429 Too Many Requests, waiting {}s before retry ({} retries left)",
                        backoff_secs, remaining
                    );
                    #[cfg(not(feature = "wasm"))]
                    tokio::time::sleep(Duration::from_secs(backoff_secs)).await;
                    attempt += 1;
                    continue;
                }
                bail!("Received 429 Too Many Requests, no retries left");
            }

            break result
                .error_for_status()
                .context("Received error response from grandslam")?
                .text()
                .await
                .context("Failed to read grandslam response as text")?;
        };

        let dict: Dictionary = plist::from_bytes(resp.as_bytes())
            .context("Failed to parse grandslam response plist")
            .attach_with(|| {
                if std::env::var("DEBUG_SENSITIVE").is_ok() {
                    resp.clone()
                } else {
                    "<Potentially sensitive data - set DEBUG_SENSITIVE env variable to see contents>".to_string()
                }
            })?;

        let response_plist = dict
            .get("Response")
            .and_then(|v| v.as_dictionary())
            .cloned()
            .ok_or_else(|| {
                report!("grandslam response missing 'Response'")
                    .attach(SensitivePlistAttachment::new(dict))
            })?;

        Ok(response_plist)
    }

    fn base_headers(
        client_info: &AnisetteClientInfo,
        sms: bool,
    ) -> Result<reqwest::header::HeaderMap, Report> {
        let mut headers = reqwest::header::HeaderMap::new();
        if !sms {
            headers.insert("Content-Type", HeaderValue::from_static("text/x-xml-plist"));
            headers.insert("Accept", HeaderValue::from_static("text/x-xml-plist"));
        } else {
            headers.insert("Content-Type", HeaderValue::from_static("application/json"));
            headers.insert("Accept", HeaderValue::from_static("application/json"));
        }
        headers.insert(
            "X-Mme-Client-Info",
            HeaderValue::from_str(&client_info.client_info)?,
        );
        headers.insert(
            "User-Agent",
            HeaderValue::from_str(&client_info.user_agent)?,
        );
        headers.insert(
            "X-Apple-Client-App-Name",
            HeaderValue::from_static("isideload"),
        );
        headers.insert(
            "X-Apple-I-Client-Bundle-Id",
            HeaderValue::from_static("me.nabdev.isideload"),
        );
        headers.insert(
            "X-Xcode-Version",
            HeaderValue::from_static("27.0 (27A5218g)"),
        );
        headers.insert(
            "X-Apple-App-Info",
            HeaderValue::from_static("com.apple.gs.xcode.auth"),
        );
        headers.insert(
            "X-Apple-I-SRL-NO",
            HeaderValue::from_static("C02000010000"),
        );

        Ok(headers)
    }

    /// Build a reqwest client with the Apple root certificate
    ///
    /// # Arguments
    /// - `debug`: DANGER, If true, accept invalid certificates and enable verbose connection logging
    /// # Errors
    /// Returns an error if the reqwest client cannot be built
    pub fn build_reqwest_client(
        #[cfg(not(feature = "wasm"))] debug: bool,
        #[cfg(feature = "wasm")] _debug: bool,
        proxy_url: Option<String>,
    ) -> Result<reqwest_middleware::ClientWithMiddleware, Report> {
        #[cfg(not(feature = "wasm"))]
        let cert = Certificate::from_der(APPLE_ROOT)?;
        #[cfg(not(feature = "wasm"))]
        let client = ClientBuilder::new()
            .add_root_certificate(cert)
            .connect_timeout(Duration::from_secs(15))
            .timeout(Duration::from_secs(30))
            .http1_title_case_headers()
            .danger_accept_invalid_certs(debug)
            .connection_verbose(debug)
            .build()?;
        #[cfg(feature = "wasm")]
        let client = ClientBuilder::new().build()?;

        let builder = MwClientBuilder::new(client);
        let builder = if let Some(proxy_url) = proxy_url {
            builder.with(WasmProxyMiddleware::new(proxy_url))
        } else {
            builder
        };
        Ok(builder.build())
    }
}

pub trait GrandSlamErrorChecker {
    fn check_grandslam_error(self) -> Result<Dictionary, Report<SideloadError>>;
}

impl GrandSlamErrorChecker for Dictionary {
    fn check_grandslam_error(self) -> Result<Self, Report<SideloadError>> {
        let result = match self.get("Status") {
            Some(plist::Value::Dictionary(d)) => d,
            _ => &self,
        };

        if result.get_signed_integer("ec").unwrap_or(0) != 0 {
            bail!(SideloadError::AuthWithMessage(
                result.get_signed_integer("ec").unwrap_or(-1),
                result.get_str("em").unwrap_or("Unknown error").to_string(),
            ))
        }

        Ok(self)
    }
}

#[cfg(test)]
mod audit_tests {
    use super::GrandSlam;
    use crate::anisette::AnisetteClientInfo;

    #[test]
    fn base_headers_does_not_inject_connection_close() {
        let info = AnisetteClientInfo {
            client_info: "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into(),
            user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".into(),
        };
        for sms in [false, true] {
            let headers = GrandSlam::base_headers(&info, sms).unwrap();
            assert!(
                !headers.contains_key(reqwest::header::CONNECTION),
                "base_headers(sms={sms}) must not inject Connection: close (breaks HTTP/2 & keep-alive pooling)"
            );
        }
    }

    #[test]
    fn base_headers_include_updated_identity_and_nonzero_serial_for_20970_fix() {
        let info = AnisetteClientInfo {
            client_info: "<MacBookPro17,1> <Mac OS X;27.2.1;26B131> <com.apple.AuthKit/1 (com.apple.akd/1.0)>".into(),
            user_agent: "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0".into(),
        };
        for sms in [false, true] {
            let headers = GrandSlam::base_headers(&info, sms).unwrap();
            assert_eq!(headers["X-Apple-Client-App-Name"], "isideload");
            assert_eq!(headers["X-Apple-I-Client-Bundle-Id"], "me.nabdev.isideload");
            assert_eq!(headers["X-Apple-I-SRL-NO"], "C02000010000");
            assert_ne!(headers["X-Apple-I-SRL-NO"], "C02000000000");
            assert_eq!(headers["X-Xcode-Version"], "27.0 (27A5218g)");
            assert_eq!(headers["X-Apple-App-Info"], "com.apple.gs.xcode.auth");
        }
        assert_eq!(crate::anisette::remote_v3::ANISETTE_STATE_KEY, "ani_state_3");
    }
}
