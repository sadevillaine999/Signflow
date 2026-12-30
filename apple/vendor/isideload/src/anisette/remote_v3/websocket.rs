use futures::{SinkExt, StreamExt};
use rootcause::prelude::*;

pub enum WsMessage {
    Text(String),
    Close,
}

pub struct AppWebSocket {
    #[cfg(not(feature = "wasm"))]
    inner: tokio_tungstenite::WebSocketStream<
        tokio_tungstenite::MaybeTlsStream<tokio::net::TcpStream>,
    >,
    #[cfg(feature = "wasm")]
    inner: ws_stream_wasm::WsStream,
    #[cfg(feature = "wasm")]
    meta: ws_stream_wasm::WsMeta,
}

impl AppWebSocket {
    pub async fn connect(url: &str, proxy_url: Option<&str>) -> Result<Self, Report> {
        let target_url = if let Some(proxy_url) = proxy_url {
            format!("{}{}", proxy_url, urlencoding::encode(url)).replace("https://", "wss://")
        } else {
            url.to_string()
        };

        #[cfg(not(feature = "wasm"))]
        {
            use tokio::time::{Duration, timeout};

            let (stream, _) = timeout(
                Duration::from_secs(30),
                tokio_tungstenite::connect_async(&target_url),
            )
            .await
            .map_err(|_| {
                report!(
                    "Timed out connecting to provisioning socket. Try a different anisette server."
                )
            })?
            .context("Failed to connect to provisioning socket")?;
            Ok(Self { inner: stream })
        }
        #[cfg(feature = "wasm")]
        {
            let (meta, stream) = ws_stream_wasm::WsMeta::connect(&target_url, None)
                .await
                .map_err(|e| report!("WS connect failed: {e:?}"))?;
            Ok(Self {
                meta,
                inner: stream,
            })
        }
    }

    pub async fn send_text(&mut self, text: String) -> Result<(), Report> {
        #[cfg(not(feature = "wasm"))]
        {
            use tokio::time::{Duration, timeout};
            timeout(
                Duration::from_secs(30),
                self.inner
                    .send(tokio_tungstenite::tungstenite::Message::Text(text.into())),
            )
            .await
            .map_err(|_| report!("Timed out sending provisioning socket message"))??;
        }
        #[cfg(feature = "wasm")]
        self.inner
            .send(ws_stream_wasm::WsMessage::Text(text))
            .await
            .map_err(|e| report!("WS send failed: {e:?}"))?;
        Ok(())
    }

    pub async fn next(&mut self) -> Option<Result<WsMessage, Report>> {
        #[cfg(not(feature = "wasm"))]
        {
            use tokio::time::{Duration, Instant, timeout_at};
            use tokio_tungstenite::tungstenite::Message;

            const MAX_CONTROL_FRAMES: usize = 32;
            let deadline = Instant::now() + Duration::from_secs(30);
            let mut control_frames = 0usize;

            loop {
                let next_res = match timeout_at(deadline, self.inner.next()).await {
                    Ok(Some(res)) => res,
                    Ok(None) => return None,
                    Err(_) => {
                        return Some(Err(report!(
                            "Timed out waiting for provisioning socket message"
                        )));
                    }
                };
                match next_res {
                    Ok(Message::Text(t)) => return Some(Ok(WsMessage::Text(t.to_string()))),
                    Ok(Message::Close(_)) => return Some(Ok(WsMessage::Close)),
                    Ok(Message::Ping(_) | Message::Pong(_) | Message::Frame(_)) => {
                        control_frames += 1;
                        if control_frames > MAX_CONTROL_FRAMES {
                            return Some(Err(report!(
                                "Provisioning socket exceeded maximum control frames"
                            )));
                        }
                        continue;
                    }
                    Ok(Message::Binary(_)) => return Some(Ok(WsMessage::Close)),
                    Err(e) => return Some(Err(e.into())),
                }
            }
        }
        #[cfg(feature = "wasm")]
        {
            let msg = self.inner.next().await?;
            Some(Ok(match msg {
                ws_stream_wasm::WsMessage::Text(t) => WsMessage::Text(t),
                ws_stream_wasm::WsMessage::Binary(_) => WsMessage::Close,
            }))
        }
    }

    pub async fn close(&mut self) -> Result<(), Report> {
        #[cfg(not(feature = "wasm"))]
        {
            use tokio::time::{Duration, timeout};
            let _ = timeout(Duration::from_secs(5), self.inner.close(None)).await;
        }
        #[cfg(feature = "wasm")]
        self.meta
            .close()
            .await
            .map_err(|e| report!("WS close failed: {e:?}"))?;
        Ok(())
    }
}

#[cfg(all(test, not(feature = "wasm")))]
mod audit_tests {
    use super::*;
    use tokio::net::TcpListener;
    use tokio::time::{Duration, timeout};
    use tokio_tungstenite::tungstenite::Message;

    #[tokio::test]
    async fn c5_p9_websocket_next_rejects_ping_flood_without_hanging() {
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();

        let srv = tokio::spawn(async move {
            if let Ok((stream, _)) = listener.accept().await
                && let Ok(mut ws) = tokio_tungstenite::accept_async(stream).await
            {
                // Flood control Pings repeatedly so any ping-reset timeout would hang forever.
                for _ in 0..200 {
                    if ws.send(Message::Ping(vec![1].into())).await.is_err() {
                        break;
                    }
                }
                tokio::time::sleep(Duration::from_secs(2)).await;
            }
        });

        let mut ws = AppWebSocket::connect(&format!("ws://{addr}/v3"), None)
            .await
            .unwrap();
        let res = timeout(Duration::from_millis(400), ws.next()).await;
        srv.abort();
        assert!(
            matches!(res, Ok(Some(Err(_)))),
            "AppWebSocket::next must fail fast on Ping flood rather than hanging on reset timer"
        );
    }
}
