use std::fs::{self, OpenOptions};
use std::io::{Read, Seek, SeekFrom, Write};
use std::os::fd::AsRawFd;
use std::os::unix::fs::{FileTypeExt, MetadataExt, OpenOptionsExt, PermissionsExt};
use std::os::unix::process::CommandExt;
use std::path::{Path, PathBuf};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

use xmsg_mcp_gateway::xmsg_config::XmsgConfig;

pub struct Node {
    pub config: XmsgConfig,
    child: Child,
    _temp: tempfile::TempDir,
    listener: Option<std::net::TcpListener>,
    notify: Option<tokio::net::UnixDatagram>,
    reply_ttl_secs: u64,
    max_body_bytes: usize,
    service_executable: PathBuf,
    extra_service_executables: Vec<(String, PathBuf)>,
}

impl Drop for Node {
    fn drop(&mut self) {
        if std::thread::panicking() {
            self.dump_failure();
        }
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

fn daemon_log(directory: &Path, name: &str) -> Stdio {
    Stdio::from(
        OpenOptions::new()
            .create(true)
            .append(true)
            .mode(0o600)
            .open(directory.join(name))
            .unwrap(),
    )
}

fn log_tail(file: &Path) -> std::io::Result<String> {
    const MAX_BYTES: u64 = 8192;
    let mut input = fs::File::open(file)?;
    let size = input.metadata()?.len();
    input.seek(SeekFrom::Start(size.saturating_sub(MAX_BYTES)))?;
    let mut bytes = Vec::new();
    input.take(MAX_BYTES).read_to_end(&mut bytes)?;
    Ok(String::from_utf8_lossy(&bytes).into_owned())
}

fn private_file(file: &Path, body: &[u8]) {
    OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(file)
        .unwrap()
        .write_all(body)
        .unwrap();
}

pub fn pinned_binary() -> PathBuf {
    let pin = include_str!("../../ci/xmsg-pin.toml");
    let revisions: Vec<_> = pin
        .lines()
        .filter_map(|line| {
            line.strip_prefix("revision = ")
                .or_else(|| line.strip_prefix("baseline_revision = "))
        })
        .map(|line| line.trim_matches('"'))
        .collect();
    let revision =
        std::env::var("XMSG_GATEWAY_REVISION").unwrap_or_else(|_| revisions[0].to_owned());
    assert!(
        revisions.contains(&revision.as_str()),
        "unapproved xmsg fixture revision"
    );
    let binary = PathBuf::from(
        std::env::var_os("XMSG_GATEWAY_BIN").expect("required pinned xmsg binary missing"),
    );
    assert!(binary.is_file(), "required pinned xmsg executable missing");
    let version = Command::new(&binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        format!("xmsg 0.1.0+{revision}"),
        "wrong xmsg fixture revision"
    );
    binary
}

#[allow(dead_code)]
pub fn binary_for_env_or_pin(env_var: &str, expected_rev: &str) -> PathBuf {
    let binary = PathBuf::from(
        std::env::var_os(env_var)
            .or_else(|| std::env::var_os("XMSG_GATEWAY_BIN"))
            .unwrap_or_else(|| {
                panic!("required xmsg binary missing for {env_var} ({expected_rev})")
            }),
    );
    assert!(
        binary.is_file(),
        "required xmsg executable missing: {binary:?}"
    );
    let version = Command::new(&binary).arg("--version").output().unwrap();
    assert!(version.status.success());
    assert_eq!(
        String::from_utf8(version.stdout).unwrap().trim(),
        format!("xmsg 0.1.0+{expected_rev}"),
        "wrong xmsg fixture revision for {env_var}"
    );
    binary
}

pub struct Authority {
    params: rcgen::CertificateParams,
    key: rcgen::KeyPair,
    pem: String,
}
impl Authority {
    pub fn generate() -> Self {
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let mut params = rcgen::CertificateParams::default();
        params.is_ca = rcgen::IsCa::Ca(rcgen::BasicConstraints::Unconstrained);
        params.key_usages = vec![
            rcgen::KeyUsagePurpose::KeyCertSign,
            rcgen::KeyUsagePurpose::CrlSign,
            rcgen::KeyUsagePurpose::DigitalSignature,
        ];
        let pem = params.self_signed(&key).unwrap().pem();
        Self { params, key, pem }
    }
}

pub struct Prepared {
    pub extra_service_executables: Vec<(String, PathBuf)>,
    pub config: XmsgConfig,
    pub port: u16,
    pub uri: String,
    temp: tempfile::TempDir,
    listener: Option<std::net::TcpListener>,
    reply_ttl_secs: u64,
    max_body_bytes: usize,
}
impl Prepared {
    #[allow(dead_code)]
    pub fn rv_dir(&self) -> PathBuf {
        self.temp.path().to_path_buf()
    }
    #[allow(dead_code)]
    pub fn rv_release(mut self) -> tempfile::TempDir {
        self.listener.take();
        self.temp
    }
    pub fn create(service: &str, user: &str, authority: Option<&Authority>) -> Self {
        let temp = tempfile::tempdir().unwrap();
        fs::set_permissions(temp.path(), fs::Permissions::from_mode(0o700)).unwrap();
        let run = temp.path().join("run");
        let sessions = temp.path().join("sessions");
        for directory in [&run, &sessions] {
            fs::create_dir(directory).unwrap();
            fs::set_permissions(directory, fs::Permissions::from_mode(0o700)).unwrap();
        }
        let key = rcgen::KeyPair::generate_for(&rcgen::PKCS_ED25519).unwrap();
        let uri = format!("spiffe://example.test/host/fixture/user/{user}");
        let mut params = rcgen::CertificateParams::default();
        params.subject_alt_names = vec![rcgen::SanType::URI(uri.clone().try_into().unwrap())];
        params.key_usages = vec![rcgen::KeyUsagePurpose::DigitalSignature];
        params.extended_key_usages = vec![
            rcgen::ExtendedKeyUsagePurpose::ClientAuth,
            rcgen::ExtendedKeyUsagePurpose::ServerAuth,
        ];
        let certificate = match authority {
            Some(ca) => params
                .signed_by(&key, &rcgen::Issuer::from_params(&ca.params, &ca.key))
                .unwrap(),
            None => params.self_signed(&key).unwrap(),
        };
        private_file(&temp.path().join("node.pem"), certificate.pem().as_bytes());
        private_file(
            &temp.path().join("node-key.pem"),
            key.serialize_pem().as_bytes(),
        );
        if let Some(ca) = authority {
            private_file(&temp.path().join("ca.pem"), ca.pem.as_bytes());
        }
        let config = XmsgConfig {
            service: service.into(),
            expected_node: format!("{user}.fixture"),
            daemon_uid: xmsg::client::current_uid(),
            register_socket: run.join("register.sock"),
            agent_socket: run.join("agent.sock"),
            max_frame_bytes: 1_048_576,
            operation_timeout_ms: 5000,
        };
        let listener = authority.map(|_| std::net::TcpListener::bind("127.0.0.1:0").unwrap());
        let port = listener
            .as_ref()
            .map_or(0, |socket| socket.local_addr().unwrap().port());
        Self {
            extra_service_executables: Vec::new(),
            config,
            port,
            uri,
            temp,
            listener,
            reply_ttl_secs: 604800,
            max_body_bytes: 65536,
        }
    }
    pub fn peer(&self, other: &Self, grants: serde_json::Value) {
        self.peers(&[(other, grants)]);
    }
    #[allow(dead_code)]
    pub fn peers(&self, entries: &[(&Self, serde_json::Value)]) {
        let mut peers_obj = serde_json::Map::new();
        for (other, grants) in entries {
            let mut peer = serde_json::json!({"address":format!("127.0.0.1:{}",other.port),
                "ca":self.temp.path().join("ca.pem"), "identities":[other.uri],
                "allow":["list","send","reply"], "principals":[other.config.service],
                "targets":[self.config.service], "from":["127.0.0.1/32"]});
            for (key, value) in grants.as_object().unwrap() {
                if value.is_null() {
                    peer.as_object_mut().unwrap().remove(key);
                } else {
                    peer[key] = value.clone();
                }
            }
            peers_obj.insert(other.config.expected_node.clone(), peer);
        }
        let peers = serde_json::json!({"peers": peers_obj});
        private_file(
            &self.temp.path().join("peers.json"),
            peers.to_string().as_bytes(),
        );
    }
    #[allow(dead_code)]
    pub async fn launch_leaf(self, binary: &Path) -> Node {
        let principal = self.config.service.clone();
        self.launch_multi_service_leaf(binary, &[&principal]).await
    }
    #[allow(dead_code)]
    pub async fn launch_multi_service_leaf(self, binary: &Path, principals: &[&str]) -> Node {
        let notify =
            tokio::net::UnixDatagram::bind(self.temp.path().join("run/notify.sock")).unwrap();
        let mut launch = command(
            binary,
            self.temp.path(),
            None,
            true,
            self.reply_ttl_secs,
            self.max_body_bytes,
        );
        launch.args(["--leaf", "--listen", "127.0.0.1:0"]);
        for principal in principals {
            launch
                .arg("--leaf-principal")
                .arg(format!("svc:{principal}"));
        }
        launch
            .arg("--leaf-register-sock")
            .arg(&self.config.register_socket)
            .arg("--peers-file")
            .arg(self.temp.path().join("peers.json"));
        let mut node = Node {
            config: self.config,
            child: launch.spawn().unwrap(),
            _temp: self.temp,
            listener: None,
            notify: Some(notify),
            reply_ttl_secs: self.reply_ttl_secs,
            max_body_bytes: self.max_body_bytes,
            service_executable: std::env::current_exe().unwrap(),
            extra_service_executables: Vec::new(),
        };
        node.ready().await;
        assert!(
            node.config.agent_socket.exists(),
            "leaf must bind agent.sock"
        );
        assert!(fs::read_dir(node._temp.path().join("sessions"))
            .unwrap()
            .next()
            .is_none());
        node
    }
    pub async fn launch(self, binary: &Path) -> Node {
        self.launch_as(binary, &std::env::current_exe().unwrap())
            .await
    }
    pub async fn launch_as(self, binary: &Path, service_executable: &Path) -> Node {
        let baseline = include_str!("../../ci/xmsg-pin.toml")
            .lines()
            .find_map(|line| line.strip_prefix("baseline_revision = "))
            .unwrap()
            .trim_matches('"');
        let version = Command::new(binary).arg("--version").output().unwrap();
        assert!(version.status.success());
        let legacy =
            String::from_utf8(version.stdout).unwrap().trim() == format!("xmsg 0.1.0+{baseline}");
        assert!(
            !legacy || self.listener.is_none(),
            "baseline has only Unix-socket compatibility cells"
        );
        let notify = (!legacy).then(|| {
            tokio::net::UnixDatagram::bind(self.temp.path().join("run/notify.sock")).unwrap()
        });
        let mut launch = command(
            binary,
            self.temp.path(),
            self.listener.as_ref(),
            notify.is_some(),
            self.reply_ttl_secs,
            self.max_body_bytes,
        );
        launch.arg("--svc-exe").arg(format!(
            "{}={}",
            self.config.service,
            service_executable.display()
        ));
        for (name, executable) in &self.extra_service_executables {
            launch
                .arg("--svc-exe")
                .arg(format!("{name}={}", executable.display()));
        }
        let mut node = Node {
            config: self.config,
            child: launch.spawn().unwrap(),
            _temp: self.temp,
            listener: self.listener,
            notify,
            reply_ttl_secs: self.reply_ttl_secs,
            max_body_bytes: self.max_body_bytes,
            service_executable: service_executable.to_owned(),
            extra_service_executables: self.extra_service_executables,
        };
        node.ready().await;
        node
    }
}

fn command(
    binary: &Path,
    directory: &Path,
    listener: Option<&std::net::TcpListener>,
    notify: bool,
    reply_ttl_secs: u64,
    max_body_bytes: usize,
) -> Command {
    let run = directory.join("run");
    let mut command = if listener.is_some() {
        let mut shell = Command::new("/bin/sh");
        shell
            .args([
                "-c",
                "LISTEN_PID=$$; export LISTEN_PID; exec \"$@\"",
                "gateway-test-node",
            ])
            .arg(binary);
        shell
    } else {
        Command::new(binary)
    };
    command
        .env_clear()
        .env("HOME", directory)
        .env("XDG_RUNTIME_DIR", &run)
        .env("XDG_CONFIG_HOME", directory.join("xdg-config"))
        .env("XDG_STATE_HOME", directory.join("xdg-state"))
        .env("XDG_DATA_HOME", directory.join("xdg-data"))
        .env("RUST_LOG", "warn")
        .arg("serve")
        .arg("--reply-ttl")
        .arg(reply_ttl_secs.to_string())
        .arg("--max-body")
        .arg(max_body_bytes.to_string())
        .arg("--db-path")
        .arg(directory.join("node.db"))
        .arg("--sessions-dir")
        .arg(directory.join("sessions"))
        .arg("--http-sock")
        .arg(run.join("http.sock"))
        .arg("--register-sock")
        .arg(run.join("register.sock"))
        .arg("--agent-sock")
        .arg(run.join("agent.sock"))
        .arg("--fed-cert")
        .arg(directory.join("node.pem"))
        .arg("--fed-key")
        .arg(directory.join("node-key.pem"))
        .stdout(daemon_log(directory, "daemon.stdout.log"))
        .stderr(daemon_log(directory, "daemon.log"));
    if notify {
        command.env("NOTIFY_SOCKET", run.join("notify.sock"));
    }
    if let Some(listener) = listener {
        let descriptor = listener.as_raw_fd();
        unsafe {
            command.pre_exec(move || {
                if libc::dup2(descriptor, 3) < 0 || libc::fcntl(3, libc::F_SETFD, 0) < 0 {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        command
            .env("LISTEN_FDS", "1")
            .env("LISTEN_FDNAMES", "fed")
            .arg("--peers-file")
            .arg(directory.join("peers.json"))
            .arg("--fed-listen")
            .arg(listener.local_addr().unwrap().to_string());
    }
    command
}

impl Node {
    fn dump_failure(&mut self) {
        let mut output = std::io::stderr().lock();
        let state = self.child.try_wait();
        let endpoint = self
            .listener
            .as_ref()
            .map(std::net::TcpListener::local_addr);
        let _ = writeln!(
            output,
            "fixture daemon failure: pid={} child={state:?} expected_node={} service={} activation_listener={endpoint:?}",
            self.child.id(),
            self.config.expected_node,
            self.config.service,
        );
        let http = self._temp.path().join("run/http.sock");
        let notify = self._temp.path().join("run/notify.sock");
        for (label, socket) in [
            ("agent", self.config.agent_socket.as_path()),
            ("register", self.config.register_socket.as_path()),
            ("http", http.as_path()),
            ("notify", notify.as_path()),
        ] {
            match fs::symlink_metadata(socket) {
                Ok(metadata) => {
                    let _ = writeln!(
                        output,
                        "  {label} {}: socket={} mode={:o} uid={} inode={}",
                        socket.display(),
                        metadata.file_type().is_socket(),
                        metadata.permissions().mode() & 0o7777,
                        metadata.uid(),
                        metadata.ino(),
                    );
                }
                Err(error) => {
                    let _ = writeln!(output, "  {label} {}: {error}", socket.display());
                }
            }
        }
        for (label, name) in [("stdout", "daemon.stdout.log"), ("stderr", "daemon.log")] {
            match log_tail(&self._temp.path().join(name)) {
                Ok(tail) => {
                    let _ = writeln!(output, "  {label} tail (up to 8192 bytes):\n{tail}");
                }
                Err(error) => {
                    let _ = writeln!(output, "  {label} tail unavailable: {error}");
                }
            }
        }
    }

    #[allow(dead_code)]
    pub fn diagnostics(&self) -> String {
        std::fs::read_to_string(self._temp.path().join("daemon.log")).unwrap_or_default()
    }

    pub async fn start(binary: &Path) -> Self {
        Self::start_with_service(binary, "gateway").await
    }

    pub async fn start_with_service(binary: &Path, service: &str) -> Self {
        Prepared::create(service, "gateway", None)
            .launch(binary)
            .await
    }
    #[allow(dead_code)]
    pub async fn start_with_reply_ttl(binary: &Path, reply_ttl_secs: u64) -> Self {
        let mut prepared = Prepared::create("gateway", "gateway", None);
        prepared.reply_ttl_secs = reply_ttl_secs;
        prepared.launch(binary).await
    }
    #[allow(dead_code)]
    pub async fn start_with_max_body(binary: &Path, bytes: usize) -> Self {
        let mut prepared = Prepared::create("gateway", "gateway", None);
        prepared.max_body_bytes = bytes;
        prepared.launch(binary).await
    }
    #[allow(dead_code)]
    pub async fn restart_with_reply_ttl(&mut self, binary: &Path, seconds: u64) {
        self.reply_ttl_secs = seconds;
        self.restart(binary).await;
    }
    #[allow(dead_code)]
    pub fn sessions_dir(&self) -> PathBuf {
        self._temp.path().join("sessions")
    }
    #[allow(dead_code)]
    pub fn stop(&mut self) {
        let _ = self.child.kill();
        self.child.wait().unwrap();
    }
    #[allow(dead_code)]
    pub async fn restart_multi_service_leaf(&mut self, binary: &Path, principals: &[&str]) {
        self.stop();
        for name in ["register.sock", "agent.sock", "http.sock"] {
            let socket = self._temp.path().join("run").join(name);
            if socket.exists() {
                fs::remove_file(socket).unwrap();
            }
        }
        let mut launch = command(
            binary,
            self._temp.path(),
            None,
            true,
            self.reply_ttl_secs,
            self.max_body_bytes,
        );
        launch.args(["--leaf", "--listen", "127.0.0.1:0"]);
        for principal in principals {
            launch
                .arg("--leaf-principal")
                .arg(format!("svc:{principal}"));
        }
        launch
            .arg("--leaf-register-sock")
            .arg(&self.config.register_socket)
            .arg("--peers-file")
            .arg(self._temp.path().join("peers.json"));
        self.child = launch.spawn().unwrap();
        self.ready().await;
    }
    #[allow(dead_code)]
    pub fn temp_path(&self) -> &Path {
        self._temp.path()
    }
    pub async fn restart(&mut self, binary: &Path) {
        self.stop();
        for name in ["register.sock", "agent.sock", "http.sock"] {
            let socket = self._temp.path().join("run").join(name);
            if socket.exists() {
                fs::remove_file(socket).unwrap();
            }
        }
        let mut launch = command(
            binary,
            self._temp.path(),
            self.listener.as_ref(),
            self.notify.is_some(),
            self.reply_ttl_secs,
            self.max_body_bytes,
        );
        launch.arg("--svc-exe").arg(format!(
            "{}={}",
            self.config.service,
            self.service_executable.display()
        ));
        for (name, executable) in &self.extra_service_executables {
            launch
                .arg("--svc-exe")
                .arg(format!("{name}={}", executable.display()));
        }
        self.child = launch.spawn().unwrap();
        self.ready().await;
    }
    async fn ready(&mut self) {
        if let Some(notify) = &self.notify {
            let mut message = [0; 4096];
            tokio::time::timeout(Duration::from_secs(15), async {
                loop {
                    let count = notify.recv(&mut message).await.unwrap();
                    if message[..count]
                        .split(|byte| *byte == b'\n')
                        .any(|field| field == b"READY=1")
                    {
                        break;
                    }
                }
            })
            .await
            .expect("fixture daemon sd_notify readiness deadline");
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "fixture daemon exited after readiness"
            );
            return;
        }
        let deadline = Instant::now() + Duration::from_secs(15);
        while !self.config.register_socket.exists() || !self.config.agent_socket.exists() {
            assert!(
                self.child.try_wait().unwrap().is_none(),
                "fixture daemon exited: {}",
                fs::read_to_string(self._temp.path().join("daemon.log")).unwrap()
            );
            assert!(
                Instant::now() < deadline,
                "fixture daemon readiness deadline"
            );
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }
}
