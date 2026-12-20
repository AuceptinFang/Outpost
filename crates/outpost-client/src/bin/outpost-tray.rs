//! Menu bar (macOS) and notification area (Windows) companion for the
//! outpostd system service. It only talks to the service over the local IPC.
#![cfg_attr(windows, windows_subsystem = "windows")]

#[cfg(not(any(target_os = "macos", target_os = "windows")))]
fn main() {
    eprintln!("outpost-tray 只支持 macOS 和 Windows，Linux 请用 outpost-client status。");
    std::process::exit(1);
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
fn main() -> anyhow::Result<()> {
    tray::run()
}

#[cfg(any(target_os = "macos", target_os = "windows"))]
mod tray {
    use anyhow::{Context, Result, ensure};
    use outpost_client::{Command, Status, ipc};
    use std::{
        fs,
        process::{Command as Process, Stdio},
        time::Duration,
    };
    use tao::{
        event::{Event, StartCause},
        event_loop::{ControlFlow, EventLoopBuilder, EventLoopProxy},
    };
    use tokio::sync::mpsc;
    use tray_icon::{
        Icon, TrayIcon, TrayIconBuilder,
        menu::{Menu, MenuEvent, MenuItem, PredefinedMenuItem},
    };

    const POLL: Duration = Duration::from_secs(3);

    enum Action {
        Run(Command),
        Refresh,
        /// Quit the tray, disconnecting first when the tunnel is in use.
        Quit {
            disconnect: bool,
        },
    }

    enum UserEvent {
        Status(Box<Result<Status, String>>),
        Failed(String),
        Menu(MenuEvent),
        Exit,
    }

    /// Never hang on quit: leave even if the service does not answer.
    const QUIT_GRACE: Duration = Duration::from_secs(8);

    pub fn run() -> Result<()> {
        // Installers call these; the menu's checkbox uses the same login item.
        match std::env::args().nth(1).as_deref() {
            Some("--version") => {
                println!("outpost-tray {}", env!("CARGO_PKG_VERSION"));
                return Ok(());
            }
            Some("--enable-login-item") => return enable_login_item(),
            Some(other) => anyhow::bail!("未知参数 {other}"),
            None => (),
        }
        let _instance = match single_instance()? {
            Some(lock) => lock,
            None => return Ok(()),
        };
        #[allow(unused_mut)]
        let mut event_loop = EventLoopBuilder::<UserEvent>::with_user_event().build();
        #[cfg(target_os = "macos")]
        {
            use tao::platform::macos::{ActivationPolicy, EventLoopExtMacOS};
            event_loop.set_activation_policy(ActivationPolicy::Accessory);
        }
        let proxy = event_loop.create_proxy();
        let menu_proxy = std::sync::Mutex::new(proxy.clone());
        MenuEvent::set_event_handler(Some(std::sync::Arc::new(move |event| {
            if let Ok(proxy) = menu_proxy.lock() {
                let _ = proxy.send_event(UserEvent::Menu(event));
            }
        })));
        let (actions, queue) = mpsc::unbounded_channel();
        std::thread::spawn(move || worker(queue, proxy));

        let mut ui: Option<Ui> = None;
        let mut quit_by: Option<std::time::Instant> = None;
        event_loop.run(move |event, _, control_flow| {
            *control_flow = match quit_by {
                Some(deadline) if std::time::Instant::now() >= deadline => ControlFlow::Exit,
                Some(deadline) => ControlFlow::WaitUntil(deadline),
                None => ControlFlow::Wait,
            };
            match event {
                Event::NewEvents(StartCause::Init) => match Ui::new() {
                    Ok(built) => {
                        ui = Some(built);
                        let _ = actions.send(Action::Refresh);
                    }
                    Err(err) => {
                        eprintln!("无法创建托盘图标：{err:#}");
                        *control_flow = ControlFlow::Exit;
                    }
                },
                Event::UserEvent(UserEvent::Status(status)) => {
                    if let Some(ui) = &mut ui {
                        ui.show(*status);
                    }
                }
                Event::UserEvent(UserEvent::Failed(err)) => {
                    if let Some(ui) = &mut ui {
                        ui.notice(&format!("操作失败：{err}"));
                    }
                }
                Event::UserEvent(UserEvent::Menu(event)) => {
                    let Some(ui) = &mut ui else { return };
                    match ui.handle(&event) {
                        Some(Handled::Send(command)) => {
                            ui.busy();
                            let _ = actions.send(Action::Run(command));
                        }
                        Some(Handled::Quit) if quit_by.is_none() => {
                            let disconnect = ui.quitting();
                            if actions.send(Action::Quit { disconnect }).is_err() {
                                *control_flow = ControlFlow::Exit;
                            } else {
                                let deadline = std::time::Instant::now() + QUIT_GRACE;
                                quit_by = Some(deadline);
                                *control_flow = ControlFlow::WaitUntil(deadline);
                            }
                        }
                        _ => (),
                    }
                }
                Event::UserEvent(UserEvent::Exit) => *control_flow = ControlFlow::Exit,
                _ => (),
            }
        })
    }

    /// Poll the service, and run one menu command at a time between polls.
    fn worker(mut queue: mpsc::UnboundedReceiver<Action>, proxy: EventLoopProxy<UserEvent>) {
        let Ok(runtime) = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
        else {
            return;
        };
        runtime.block_on(async move {
            // Quitting from the menu disconnected the tunnel: starting the tray
            // again, at login or by hand, connects it again.
            if take_paused_mark()
                && request(Command::Status)
                    .await
                    .is_ok_and(|status| status.state == "paused")
            {
                let _ = request(Command::Up {
                    server: None,
                    name: None,
                    grant: None,
                    verifier: None,
                })
                .await;
            }
            loop {
                match tokio::time::timeout(POLL, queue.recv()).await {
                    Ok(None) => return,
                    Ok(Some(Action::Quit { disconnect })) => {
                        if disconnect
                            && tokio::time::timeout(Duration::from_secs(5), request(Command::Down))
                                .await
                                .is_ok_and(|result| result.is_ok())
                        {
                            let _ = set_paused_mark();
                        }
                        let _ = proxy.send_event(UserEvent::Exit);
                        return;
                    }
                    Ok(Some(Action::Run(command))) => {
                        if let Err(err) = request(command).await {
                            let _ = proxy.send_event(UserEvent::Failed(format!("{err:#}")));
                        }
                    }
                    Ok(Some(Action::Refresh)) | Err(_) => (),
                }
                let status = request(Command::Status)
                    .await
                    .map_err(|err| format!("{err:#}"));
                if proxy
                    .send_event(UserEvent::Status(Box::new(status)))
                    .is_err()
                {
                    return;
                }
            }
        });
    }

    async fn request(command: Command) -> Result<Status> {
        let mut stream = ipc::connect(None).await.context("系统服务未运行")?;
        ipc::send(&mut stream, &command).await?;
        let result: Result<Status, String> =
            ipc::receive(&mut stream, 4 * 1024 * 1024, Duration::from_secs(22)).await?;
        result.map_err(anyhow::Error::msg)
    }

    enum Handled {
        Send(Command),
        Quit,
    }

    /// What the single action item does in the current state.
    enum Next {
        Up(Option<String>),
        Down,
    }

    /// AbyssApp's layout: status, one action, the console, quit.
    struct Ui {
        tray: TrayIcon,
        connected: Option<bool>,
        status: MenuItem,
        action: MenuItem,
        console: MenuItem,
        quit: MenuItem,
        next: Option<Next>,
        link: Option<String>,
    }

    impl Ui {
        fn new() -> Result<Self> {
            let menu = Menu::new();
            let status = MenuItem::new("Outpost：正在读取状态…", false, None);
            let action = MenuItem::new("连接", false, None);
            let console = MenuItem::new("打开控制台…", false, None);
            let quit = MenuItem::new("退出 Outpost", true, None);
            menu.append_items(&[
                &status,
                &action,
                &console,
                &PredefinedMenuItem::separator(),
                &quit,
            ])?;
            let builder = TrayIconBuilder::new()
                .with_menu(Box::new(menu))
                .with_menu_on_left_click(true);
            #[cfg(target_os = "macos")]
            let builder = builder.with_icon_templated(icon(false)?);
            #[cfg(target_os = "windows")]
            let builder = builder
                .with_icon(icon(false)?)
                .with_tooltip("Outpost 未连接");
            Ok(Self {
                tray: builder.build()?,
                connected: Some(false),
                status,
                action,
                console,
                quit,
                next: None,
                link: None,
            })
        }

        /// Returns whether quitting should disconnect the tunnel first.
        fn quitting(&mut self) -> bool {
            let disconnect = matches!(self.next, Some(Next::Down));
            self.action.set_enabled(false);
            self.console.set_enabled(false);
            self.quit.set_enabled(false);
            self.notice(if disconnect {
                "正在断开…"
            } else {
                "正在退出…"
            });
            disconnect
        }

        fn busy(&mut self) {
            self.action.set_enabled(false);
            self.notice("正在处理…");
        }

        /// One short line in the status item: menus are not a log.
        fn notice(&mut self, text: &str) {
            let line = text.lines().next().unwrap_or_default();
            let mut text: String = format!("Outpost：{line}").chars().take(48).collect();
            if text.chars().count() == 48 {
                text.push('…');
            }
            self.status.set_text(text);
        }

        fn show(&mut self, status: Result<Status, String>) {
            let Ok(status) = status else {
                self.notice("系统服务未运行");
                self.next = None;
                self.action.set_text("连接");
                self.action.set_enabled(false);
                self.link = None;
                self.console.set_text("打开控制台…");
                self.console.set_enabled(false);
                self.set_connected(false);
                return;
            };
            let tunnel = status.tunnel.clone().unwrap_or_default();
            let state = status.state.as_str();
            // The tunnel keeps running while the console is unavailable.
            let connected = state != "paused" && tunnel.state == "connected";
            let ip = tunnel
                .tunnel_ip
                .clone()
                .or_else(|| status.config.as_ref().and_then(|c| c.tunnel_ip.clone()));
            let label = label(state, &tunnel.state, !tunnel.routes.is_empty());
            let error = status.error.as_deref().or(tunnel.error.as_deref());
            match (state, connected, &ip, error) {
                ("retrying", ..) => self.notice(label),
                (_, true, Some(ip), _) => self.notice(&format!("{label} · {ip}")),
                (_, false, _, Some(error)) => self.notice(&format!("{label}（{error}）")),
                _ => self.notice(label),
            }

            let server = status.server.clone().filter(|s| trusted_origin(s));
            self.next = match state {
                "paused" => Some(Next::Up(None)),
                "synced" | "retrying" | "pending" => Some(Next::Down),
                "signed_out" | "revoked" if server.is_some() => Some(Next::Up(server.clone())),
                _ => None,
            };
            self.action.set_text(match &self.next {
                Some(Next::Down) => "断开",
                Some(Next::Up(Some(_))) => "登录…",
                _ => "连接",
            });
            self.action.set_enabled(self.next.is_some());

            let pairing = match (&server, &status.pairing_code) {
                (Some(server), Some(code))
                    if code.len() == 12 && code.bytes().all(|b| b.is_ascii_hexdigit()) =>
                {
                    Some(format!(
                        "{server}/#/devices?code={}-{}-{}",
                        &code[..4],
                        &code[4..8],
                        &code[8..]
                    ))
                }
                _ => None,
            };
            self.console.set_text(if pairing.is_some() {
                "在网页确认绑定…"
            } else {
                "打开控制台…"
            });
            self.link = pairing.or(server);
            self.console.set_enabled(self.link.is_some());
            self.set_connected(connected);
        }

        fn set_connected(&mut self, connected: bool) {
            if self.connected == Some(connected) {
                return;
            }
            self.connected = Some(connected);
            if let Ok(icon) = icon(connected) {
                #[cfg(target_os = "macos")]
                let _ = self.tray.set_icon_templated(Some(icon));
                #[cfg(target_os = "windows")]
                let _ = self.tray.set_icon(Some(icon));
            }
            // macOS menu bar items carry no tooltip: the status sits on
            // the menu's first line, and an AppKit tooltip on a status item
            // can stay stuck on screen.
            #[cfg(target_os = "windows")]
            let _ = self.tray.set_tooltip(Some(if connected {
                "Outpost 已连接"
            } else {
                "Outpost 未连接"
            }));
        }

        fn handle(&mut self, event: &MenuEvent) -> Option<Handled> {
            let id = event.id();
            if id == self.quit.id() {
                return Some(Handled::Quit);
            }
            if id == self.action.id() {
                return match self.next.take()? {
                    Next::Down => Some(Handled::Send(Command::Down)),
                    Next::Up(server) => Some(Handled::Send(Command::Up {
                        server,
                        name: None,
                        grant: None,
                        verifier: None,
                    })),
                };
            }
            if id == self.console.id()
                && let Some(Err(err)) = self.link.as_deref().map(open)
            {
                self.notice(&format!("操作失败：{err:#}"));
            }
            None
        }
    }

    fn label(state: &str, tunnel: &str, routes: bool) -> &'static str {
        match (state, tunnel) {
            ("synced", "connected") => "已连接",
            ("synced", "connecting") => "正在连接出口…",
            ("synced", _) if !routes => "已同步，暂无有效报备",
            ("synced", _) => "已同步",
            ("paused", _) => "已断开",
            ("pending", _) => "等待网页确认绑定",
            ("retrying", _) => "控制台暂时不可用",
            ("revoked", _) => "授权已失效，请重新登录",
            ("signed_out", _) => "未登录",
            ("stopped", _) => "系统服务已退出",
            _ => "状态未知",
        }
    }

    /// The service only stores validated origins; check again before handing a
    /// URL to the system's URL handler.
    fn trusted_origin(server: &str) -> bool {
        server.starts_with("https://")
            || server.starts_with("http://127.0.0.1:")
            || server.starts_with("http://localhost:")
    }

    /// The console's flag mark, drawn at 36 px so it stays sharp at 18 pt.
    fn icon(connected: bool) -> Result<Icon> {
        const SIZE: u32 = 36;
        const SAMPLES: u32 = 4;
        let scale = SIZE as f32 / 24.0;
        let flag = [
            (7.0, 3.5),
            (19.0, 3.5),
            (15.8, 7.75),
            (19.0, 12.0),
            (7.0, 12.0),
        ];
        let inside = |x: f32, y: f32| {
            let pole = (4.9..=7.1).contains(&x) && (2.5..=21.5).contains(&y);
            let mut hit = false;
            for i in 0..flag.len() {
                let (x1, y1) = flag[i];
                let (x2, y2) = flag[(i + 1) % flag.len()];
                if (y1 > y) != (y2 > y) && x < x1 + (y - y1) * (x2 - x1) / (y2 - y1) {
                    hit = !hit;
                }
            }
            pole || hit
        };
        #[cfg(target_os = "macos")]
        let (rgb, alpha) = ([0u8, 0, 0], if connected { 1.0 } else { 0.4 });
        #[cfg(target_os = "windows")]
        let (rgb, alpha) = if connected {
            ([0x25u8, 0x63, 0xeb], 1.0)
        } else {
            ([0x8a, 0x8a, 0x8a], 1.0)
        };
        let mut rgba = Vec::with_capacity((SIZE * SIZE * 4) as usize);
        for py in 0..SIZE {
            for px in 0..SIZE {
                let mut covered = 0;
                for sy in 0..SAMPLES {
                    for sx in 0..SAMPLES {
                        let x = (px as f32 + (sx as f32 + 0.5) / SAMPLES as f32) / scale;
                        let y = (py as f32 + (sy as f32 + 0.5) / SAMPLES as f32) / scale;
                        covered += u32::from(inside(x, y));
                    }
                }
                let coverage = covered as f32 / (SAMPLES * SAMPLES) as f32;
                rgba.extend_from_slice(&rgb);
                rgba.push((coverage * alpha * 255.0).round() as u8);
            }
        }
        Ok(Icon::from_rgba(rgba, SIZE, SIZE)?)
    }

    fn open(url: &str) -> Result<()> {
        ensure!(
            url.starts_with("https://") || url.starts_with("http://"),
            "只能打开网页地址"
        );
        #[cfg(target_os = "macos")]
        {
            let status = Process::new("/usr/bin/open")
                .arg(url)
                .stdin(Stdio::null())
                .stdout(Stdio::null())
                .stderr(Stdio::null())
                .status()?;
            ensure!(status.success(), "无法打开系统浏览器");
        }
        #[cfg(target_os = "windows")]
        {
            use winsafe::{CoInitializeEx, HWND, co, prelude::*};
            let _com = CoInitializeEx(co::COINIT::APARTMENTTHREADED | co::COINIT::DISABLE_OLE1DDE)?;
            HWND::NULL
                .ShellExecute("open", url, None, None, co::SW::SHOWNORMAL)
                .context("无法打开系统浏览器")?;
        }
        Ok(())
    }

    /// Installers enable it; System Settings' login items (macOS) and the
    /// startup apps list (Windows) turn it off.
    #[cfg(target_os = "macos")]
    fn enable_login_item() -> Result<()> {
        let home = std::env::var_os("HOME").context("找不到用户目录")?;
        let path =
            std::path::PathBuf::from(home).join("Library/LaunchAgents/org.outpost.tray.plist");
        let exe = std::env::current_exe()?;
        let exe = exe.to_str().context("程序路径不是 UTF-8")?;
        ensure!(!exe.contains(['<', '>', '&']), "程序路径含有特殊字符");
        fs::create_dir_all(path.parent().context("找不到用户目录")?)?;
        fs::write(
            &path,
            format!(
                r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
  <key>Label</key><string>org.outpost.tray</string>
  <key>ProgramArguments</key><array><string>{exe}</string></array>
  <key>RunAtLoad</key><true/>
  <key>LimitLoadToSessionType</key><string>Aqua</string>
  <key>ProcessType</key><string>Interactive</string>
</dict>
</plist>
"#
            ),
        )?;
        Ok(())
    }

    #[cfg(target_os = "windows")]
    fn enable_login_item() -> Result<()> {
        use std::os::windows::process::CommandExt;
        let exe = std::env::current_exe()?;
        let exe = exe.to_str().context("程序路径不是 UTF-8")?;
        let ok = Process::new("reg.exe")
            .args([
                "add",
                r"HKCU\Software\Microsoft\Windows\CurrentVersion\Run",
                "/v",
                "Outpost",
                "/t",
                "REG_SZ",
                "/d",
                &format!("\"{exe}\""),
                "/f",
            ])
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .creation_flags(0x0800_0000) // CREATE_NO_WINDOW
            .status()?
            .success();
        ensure!(ok, "无法添加登录启动项");
        Ok(())
    }

    fn data_dir() -> Result<std::path::PathBuf> {
        let dir = directories::ProjectDirs::from("", "Outpost", "OutpostTray")
            .context("找不到用户目录")?
            .data_local_dir()
            .to_owned();
        fs::create_dir_all(&dir)?;
        Ok(dir)
    }

    /// Set when quitting from the menu disconnected the tunnel, so that only
    /// that pause, not one the user chose with Disconnect, is undone later.
    fn set_paused_mark() -> Result<()> {
        fs::write(data_dir()?.join("paused-by-tray"), b"")?;
        Ok(())
    }

    fn take_paused_mark() -> bool {
        data_dir().is_ok_and(|dir| fs::remove_file(dir.join("paused-by-tray")).is_ok())
    }

    /// One icon per user session. A second launch exits quietly.
    fn single_instance() -> Result<Option<fs::File>> {
        let path = data_dir()?.join("tray.lock");
        #[cfg(unix)]
        {
            use rustix::fs::{FlockOperation, flock};
            let file = fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .open(&path)?;
            Ok(flock(&file, FlockOperation::NonBlockingLockExclusive)
                .is_ok()
                .then_some(file))
        }
        #[cfg(windows)]
        {
            use std::os::windows::fs::OpenOptionsExt;
            Ok(fs::OpenOptions::new()
                .create(true)
                .truncate(false)
                .write(true)
                .share_mode(0)
                .open(&path)
                .ok())
        }
    }
}
