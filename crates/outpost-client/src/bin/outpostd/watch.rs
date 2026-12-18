//! The policy stream carries one version per SSE event and comment heartbeats.
//! Keep the response and partial frames across IPC calls and snapshot refreshes.
use super::Device;
use anyhow::{Context, Result, ensure};
use outpost_protocol::device::{KEEPALIVE_SECONDS, POLICY_STREAM};
use reqwest::{
    Client, Response, StatusCode,
    header::{CONTENT_TYPE, HeaderValue},
};
use std::{pin::Pin, time::Duration};
use tokio::time::{Instant, sleep, sleep_until, timeout};

pub(super) enum NextSync {
    At(Instant),
    Watch(Pin<Box<dyn Future<Output = WatchResult> + Send>>),
}

pub(super) enum WatchResult {
    Sync(Option<Box<Events>>),
    Unchanged(HeaderValue, Box<Events>),
    Disconnected,
}

pub(super) struct Events {
    response: Response,
    buffer: Vec<u8>,
}

// Axum sends exactly one data or comment line followed by a blank line.
// HTTP chunks can split a line or contain several complete events.
fn frame(buffer: &mut Vec<u8>) -> Result<Option<Vec<u8>>> {
    let Some(end) = buffer.windows(2).position(|pair| pair == b"\n\n") else {
        ensure!(buffer.len() <= 128, "策略通知过长");
        return Ok(None);
    };
    ensure!(end <= 128, "策略通知过长");
    let line = buffer[..end].to_vec();
    buffer.drain(..end + 2);
    Ok(Some(line))
}

impl Events {
    async fn changed(&mut self, version: &HeaderValue) -> Result<bool> {
        loop {
            if let Some(line) = frame(&mut self.buffer)? {
                if line.starts_with(b":") {
                    return Ok(false);
                }
                let data = line.strip_prefix(b"data:").context("无效的策略通知")?;
                return Ok(data.trim_ascii() != version.as_bytes());
            }
            let chunk = self.response.chunk().await?.context("策略监听已断开")?;
            ensure!(self.buffer.len() + chunk.len() <= 8192, "策略通知过长");
            self.buffer
                .extend(chunk.iter().copied().filter(|b| *b != b'\r'));
        }
    }
}

impl NextSync {
    pub(super) fn after(seconds: u64) -> Self {
        Self::At(Instant::now() + Duration::from_secs(seconds))
    }

    pub(super) fn watch(
        device: &Device,
        http: &Client,
        version: HeaderValue,
        mut events: Option<Box<Events>>,
    ) -> Self {
        let request = http
            .get(format!("{}/api/v1/client/watch", device.server))
            .bearer_auth(&device.token);
        Self::Watch(Box::pin(async move {
            for delay in [1, 2, 4, 8] {
                let read = async {
                    if events.is_none() {
                        let response = request.try_clone().expect("bodyless GET").send().await?;
                        if matches!(
                            response.status(),
                            StatusCode::UNAUTHORIZED | StatusCode::FORBIDDEN
                        ) {
                            return Ok(true);
                        }
                        ensure!(
                            response.status() == StatusCode::OK
                                && response
                                    .headers()
                                    .get(CONTENT_TYPE)
                                    .is_some_and(|v| v == POLICY_STREAM),
                            "无法建立策略监听"
                        );
                        events = Some(Box::new(Events {
                            response,
                            buffer: Vec::new(),
                        }));
                    }
                    events.as_mut().unwrap().changed(&version).await
                };
                // Bound silence between complete frames, not the stream lifetime.
                match timeout(Duration::from_secs(KEEPALIVE_SECONDS + 8), read).await {
                    Ok(Ok(true)) => return WatchResult::Sync(events),
                    Ok(Ok(false)) => return WatchResult::Unchanged(version, events.unwrap()),
                    _ => {
                        events = None;
                        sleep(Duration::from_secs(delay)).await;
                    }
                }
            }
            WatchResult::Disconnected
        }))
    }

    pub(super) async fn wait(&mut self) -> WatchResult {
        match self {
            Self::At(due) => {
                sleep_until(*due).await;
                WatchResult::Sync(None)
            }
            Self::Watch(wait) => wait.as_mut().await,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn frame_handles_split_and_coalesced_events() -> Result<()> {
        let mut buf = b"data: 2-1\n".to_vec();
        assert_eq!(frame(&mut buf)?, None);
        buf.extend_from_slice(b"\n: keepalive\n\ndata: 2-2\n\n");
        for expected in ["data: 2-1", ": keepalive", "data: 2-2"] {
            assert_eq!(frame(&mut buf)?.unwrap(), expected.as_bytes());
        }
        assert!(buf.is_empty());
        assert!(frame(&mut vec![b'a'; 129]).is_err());
        Ok(())
    }
}
