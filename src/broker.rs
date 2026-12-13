use super::*;
use nix::{
    poll::{PollFd, PollFlags, PollTimeout, poll},
    sys::{time::TimeSpec, timerfd::*},
};
use std::{
    collections::BTreeMap,
    fs::OpenOptions,
    io::Write,
    os::{
        fd::AsFd,
        unix::{
            fs::OpenOptionsExt,
            net::{UnixDatagram, UnixListener},
            process::CommandExt,
        },
    },
    process::{Child, Command, Stdio},
    time::Duration,
};
use zeroize::Zeroizing;
const SECOND: Duration = Duration::from_secs(1);

#[derive(Clone, Copy, PartialEq)]
struct Grant {
    id: i32,
    end: Duration,
}
impl Grant {
    fn valid(self) -> bool {
        now().is_ok_and(|t| t < self.end) && verify(self.id).is_ok()
    }
}
struct Process {
    child: Child,
    fd: OwnedFd,
}
impl Process {
    fn start(mut cmd: Command) -> Result<Self> {
        let parent = nix::unistd::getpid();
        cmd.env_clear();
        // SAFETY: only async-signal-safe Linux syscalls between fork and exec.
        unsafe {
            cmd.pre_exec(move || {
                if libc::prctl(libc::PR_SET_PDEATHSIG, libc::SIGKILL, 0, 0, 0) < 0
                    || libc::getppid() != parent.as_raw()
                    || libc::syscall(
                        libc::SYS_close_range,
                        3u32,
                        u32::MAX,
                        libc::CLOSE_RANGE_CLOEXEC,
                    ) < 0
                {
                    return Err(std::io::Error::last_os_error());
                }
                Ok(())
            });
        }
        let mut child = cmd.spawn()?;
        match pidfd(child.id()) {
            Ok(fd) => Ok(Self { child, fd }),
            Err(e) => {
                let _ = child.kill();
                let _ = child.wait();
                Err(e)
            }
        }
    }
}
// A blocking config write or audit sink must not delay worker termination.
// The broker additionally checks the deadline itself before releasing a DEK.
fn guarded(cmd: Command, end: Duration) -> Result<Process> {
    let timer = TimerFd::new(ClockId::CLOCK_BOOTTIME, TimerFlags::TFD_CLOEXEC)?;
    timer.set(
        Expiration::OneShot(TimeSpec::from_duration(end)),
        TimerSetTimeFlags::TFD_TIMER_ABSTIME,
    )?;
    check(now()? < end)?;
    let proc = Process::start(cmd)?;
    let worker = proc.fd.try_clone()?;
    std::thread::Builder::new()
        .name("watchdog".into())
        .spawn(move || {
            let mut fds = [watch(&worker), watch(&timer)];
            if poll(&mut fds, PollTimeout::NONE).is_err() || !fds[0].any().unwrap_or(false) {
                let _ = kill_child(&worker);
            }
        })?;
    Ok(proc)
}

impl Drop for Process {
    fn drop(&mut self) {
        let _ = kill_child(&self.fd);
        let _ = self.child.wait();
    }
}

enum JobKind {
    Load(UnixStream, String),
    Open(u64, Grant),
}
struct Job {
    proc: Process,
    alias: String,
    end: Duration,
    kind: JobKind,
}
struct Broker {
    path: PathBuf,
    keys: BTreeMap<String, String>,
    grants: BTreeMap<String, Grant>,
    jobs: Vec<Job>,
    ipc: UnixDatagram,
    count: u32,
    reset: Duration,
    serial: u64,
}
fn register(keys: &mut BTreeMap<String, String>, alias: &str, recipient: &str) -> Result<()> {
    check(
        keys.len() < 64
            && (1..=48).contains(&alias.len())
            && !alias.starts_with('-')
            && alias
                .bytes()
                .all(|b| b.is_ascii_alphanumeric() || b"_-.".contains(&b))
            && !keys.contains_key(alias)
            && !keys.values().any(|v| v == recipient)
            && recipient
                .parse::<crate::Recipient>()
                .is_ok_and(|r| r.to_string() == recipient),
    )?;
    keys.insert(alias.into(), recipient.into());
    Ok(())
}
fn load() -> Result<(PathBuf, BTreeMap<String, String>)> {
    let base = env::var_os("XDG_CONFIG_HOME")
        .map(PathBuf::from)
        .or_else(|| env::var_os("HOME").map(|h| PathBuf::from(h).join(".config")))
        .ok_or(std::io::ErrorKind::NotFound)?;
    fs::create_dir_all(&base)?;
    let path = directory(&base)?.join("recipients");
    let mut keys = BTreeMap::new();
    let mut data = String::new();
    OpenOptions::new()
        .create(true)
        .read(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(&path)?
        .take(8193)
        .read_to_string(&mut data)?;
    check(data.len() <= 8192)?;
    for line in data.lines() {
        let (a, r) = line
            .split_once(' ')
            .ok_or(std::io::ErrorKind::InvalidData)?;
        register(&mut keys, a, r)?;
    }
    Ok((path, keys))
}
fn worker() -> Result<Command> {
    let mut cmd = Command::new(env::current_exe()?.with_file_name("sops-age-worker"));
    cmd.stdout(Stdio::piped()).stderr(Stdio::null());
    Ok(cmd)
}
// One datagram is an eight-byte request id followed by either nothing
// (cancel) or one canonical X25519 recipient and a bounded age envelope.
pub(super) fn parse_open(data: &[u8]) -> Result<(&str, &[u8])> {
    let (recipient, ciphertext) = data
        .split_at_checked(62)
        .ok_or(std::io::ErrorKind::InvalidData)?;
    let recipient = std::str::from_utf8(recipient).map_err(|_| std::io::ErrorKind::InvalidData)?;
    check(armor(ciphertext))?;
    Ok((recipient, ciphertext))
}

impl Broker {
    fn save(&mut self, keys: BTreeMap<String, String>) -> Result<()> {
        let tmp = self.path.with_extension("new");
        let mut f = OpenOptions::new()
            .create(true)
            .write(true)
            .truncate(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        for (a, r) in &keys {
            writeln!(f, "{a} {r}")?
        }
        f.sync_all()?;
        fs::rename(tmp, &self.path)?;
        self.keys = keys;
        Ok(())
    }
    fn control(&mut self, mut s: UnixStream) -> Result<()> {
        let (line, fd) = receive(&s)?;
        let words: Vec<_> = line.split_ascii_whitespace().collect();
        let mut reply = "OK\n".to_string();
        match words.as_slice() {
            ["register", alias, r] => {
                let mut keys = self.keys.clone();
                register(&mut keys, alias, r)?;
                self.save(keys)?
            }
            ["unregister", alias] => {
                let mut keys = self.keys.clone();
                check(keys.remove(*alias).is_some())?;
                self.revoke(alias);
                self.save(keys)?
            }
            ["list"] | ["status"] => {
                for (a, r) in &self.keys {
                    let status = if let Some(g) = self.grants.get(a).filter(|g| g.valid()) {
                        format!(
                            "unlocked {}s",
                            g.end.saturating_sub(now()?).as_millis().div_ceil(1000)
                        )
                    } else {
                        "locked".to_owned()
                    };
                    reply.push_str(&format!("{a} {r} {status}\n"));
                }
            }
            ["lock", "--all"] => {
                for a in self.keys.clone().keys() {
                    self.revoke(a)
                }
                audit("lock_all")
            }
            ["lock", a] => {
                check(self.keys.contains_key(*a))?;
                self.revoke(a);
                audit("lock")
            }
            ["unlock", a] | ["unlock", a, "--ttl", _] => {
                let ttl =
                    ttl(words.get(3).unwrap_or(&"15m")).ok_or(std::io::ErrorKind::InvalidInput)?;
                let input = fd.ok_or(std::io::ErrorKind::InvalidInput)?;
                check(nix::sys::stat::fstat(&input)?.st_mode & libc::S_IFMT == libc::S_IFIFO)?;
                let recipient = self.keys.get(*a).ok_or(std::io::ErrorKind::NotFound)?;
                check(
                    self.jobs.len() < 4
                        && !self
                            .jobs
                            .iter()
                            .any(|j| j.alias == *a && matches!(j.kind, JobKind::Load(..))),
                )?;
                self.serial += 1;
                let name = format!("sops-{}", self.serial);
                let mut cmd = worker()?;
                cmd.args(["import", recipient, &name, &ttl.to_string()])
                    .stdin(input);
                let end = now()? + 120 * SECOND;
                let proc = guarded(cmd, end)?;
                self.jobs.push(Job {
                    proc,
                    alias: a.to_string(),
                    end,
                    kind: JobKind::Load(s, name),
                });
                audit("import_start");
                return Ok(());
            }
            _ => return check(false),
        }
        s.write_all(reply.as_bytes())
    }
    fn reject(&self, id: u64) {
        audit("decrypt_rejected");
        let _ = self.ipc.send(&id.to_ne_bytes());
    }
    fn cancel(&mut self, i: usize) {
        let job = self.jobs.swap_remove(i);
        drop(job.proc);
        audit("worker_killed");
        match job.kind {
            JobKind::Open(id, _) => self.reject(id),
            JobKind::Load(_, name) => {
                discard_import(&name);
                audit("unlock_failed")
            }
        }
    }
    fn revoke(&mut self, a: &str) {
        if let Some(g) = self.grants.remove(a) {
            let _ = invalidate(g.id);
        }
        for i in (0..self.jobs.len()).rev() {
            if self.jobs[i].alias == a {
                self.cancel(i)
            }
        }
    }
    fn request(&mut self) -> Result<()> {
        let mut buf = [0u8; MAX + 71];
        let n = self.ipc.recv(&mut buf)?;
        check(n >= 8)?;
        let id = u64::from_ne_bytes(buf[..8].try_into().unwrap());
        if n == 8 {
            if let Some(i) = self
                .jobs
                .iter()
                .position(|j| matches!(j.kind, JobKind::Open(x, _) if x == id))
            {
                self.cancel(i)
            }
            return Ok(());
        }
        if self.open(id, &buf[8..n]).is_err() {
            self.reject(id)
        }
        Ok(())
    }
    fn open(&mut self, id: u64, data: &[u8]) -> Result<()> {
        let t = now()?;
        if t >= self.reset {
            self.count = 0;
            self.reset = t + SECOND
        }
        if self.jobs.len() >= 4 || self.count >= 32 {
            audit("limit");
            return check(false);
        }
        self.count += 1;
        let (recipient, ciphertext) = parse_open(data)?;
        check(
            !self
                .jobs
                .iter()
                .any(|j| matches!(j.kind, JobKind::Open(x, _) if x == id)),
        )?;
        let (alias, r) = self
            .keys
            .iter()
            .find(|(_, r)| r.as_str() == recipient)
            .ok_or(std::io::ErrorKind::NotFound)?;
        let g = *self
            .grants
            .get(alias)
            .filter(|g| g.valid())
            .ok_or(std::io::ErrorKind::PermissionDenied)?;
        let (read, mut write) = UnixStream::pair()?;
        write.set_nonblocking(true)?;
        write.write_all(ciphertext)?;
        drop(write);
        let mut cmd = worker()?;
        cmd.args([
            "decrypt",
            r,
            &g.id.to_string(),
            &g.end.as_nanos().to_string(),
        ])
        .stdin(OwnedFd::from(read));
        check(g.valid())?;
        let end = g.end.min(t + 5 * SECOND);
        let proc = guarded(cmd, end)?;
        self.jobs.push(Job {
            proc,
            alias: alias.clone(),
            end,
            kind: JobKind::Open(id, g),
        });
        audit("worker_start");
        Ok(())
    }
    fn finish(&mut self, i: usize) -> Result<()> {
        let Job {
            mut proc,
            alias,
            end,
            kind,
        } = self.jobs.swap_remove(i);
        let status = proc.child.wait()?;
        if status.code() == Some(2) {
            audit("worker_protection_failed");
        }
        let success = status.success();
        audit("worker_exit");
        let mut out = Zeroizing::new([0u8; 64]);
        let n = proc
            .child
            .stdout
            .take()
            .ok_or(std::io::ErrorKind::BrokenPipe)?
            .read(&mut *out)?;
        match kind {
            JobKind::Load(mut s, name) => {
                if success
                    && now()? < end
                    && let Some(g) = parse_grant(&out[..n]).filter(|g| g.valid())
                {
                    self.revoke(&alias);
                    self.grants.insert(alias.clone(), g);
                    if s.write_all(b"OK\n").is_err() {
                        self.revoke(&alias);
                        audit("unlock_failed")
                    } else {
                        audit("unlock")
                    }
                } else {
                    discard_import(&name);
                    audit("unlock_failed")
                }
            }
            JobKind::Open(id, g) => {
                let mut msg = Zeroizing::new([0u8; 40]);
                msg[..8].copy_from_slice(&id.to_ne_bytes());
                msg[8..].copy_from_slice(&out[..32]);
                if success
                    && n == 32
                    && self.grants.get(&alias) == Some(&g)
                    && g.valid()
                    && now()? < end
                    && self.ipc.send(msg.as_slice()).is_ok()
                {
                    audit("decrypt_accepted")
                } else {
                    self.reject(id)
                }
            }
        }
        Ok(())
    }
}
fn parse_grant(data: &[u8]) -> Option<Grant> {
    let (id, end) = std::str::from_utf8(data).ok()?.trim().split_once(' ')?;
    Some(Grant {
        id: id.parse().ok()?,
        end: Duration::from_nanos(end.parse().ok()?),
    })
}
fn bind(path: &Path) -> Result<UnixListener> {
    if let Ok(m) = fs::symlink_metadata(path) {
        use std::os::unix::fs::FileTypeExt;
        check(m.file_type().is_socket() && m.uid() == nix::unistd::geteuid().as_raw())?;
        fs::remove_file(path)?;
    }
    let socket = UnixListener::bind(path)?;
    fs::set_permissions(path, Permissions::from_mode(0o600))?;
    socket.set_nonblocking(true)?;
    Ok(socket)
}
fn watch<'a>(fd: &'a impl AsFd) -> PollFd<'a> {
    PollFd::new(fd.as_fd(), PollFlags::POLLIN)
}
pub fn run() -> Result<()> {
    let dir = runtime()?;
    let lock = OpenOptions::new()
        .create(true)
        .append(true)
        .custom_flags(libc::O_NOFOLLOW)
        .open(dir.join("lock"))?;
    lock.try_lock().map_err(std::io::Error::from)?;
    let (path, keys) = load()?;
    let remote = bind(&dir.join("agent.sock"))?;
    let (ipc, channel) = UnixDatagram::pair()?;
    ipc.set_nonblocking(true)?;
    let mut cmd = Command::new(env::current_exe()?);
    cmd.arg("--frontend")
        .stdin(OwnedFd::from(channel))
        .stdout(OwnedFd::from(remote));
    let front = Process::start(cmd)?;
    join()?;
    let control = bind(&dir.join("control.sock"))?;
    let mut b = Broker {
        path,
        keys,
        ipc,
        grants: BTreeMap::new(),
        jobs: vec![],
        count: 0,
        reset: Duration::ZERO,
        serial: 0,
    };
    let timer = TimerFd::new(ClockId::CLOCK_BOOTTIME, TimerFlags::TFD_CLOEXEC)?;
    let mut clients: Vec<(UnixStream, Duration)> = vec![];
    audit("ready");
    loop {
        let earliest = b
            .grants
            .values()
            .map(|g| g.end)
            .chain(b.jobs.iter().map(|j| j.end))
            .chain(clients.iter().map(|c| c.1))
            .min();
        if let Some(t) = earliest {
            timer.set(
                Expiration::OneShot(TimeSpec::from_duration(t)),
                TimerSetTimeFlags::TFD_TIMER_ABSTIME,
            )?
        } else {
            timer.unset()?
        }
        let mut fds = vec![
            watch(&front.fd),
            watch(&timer),
            watch(&b.ipc),
            watch(&control),
        ];
        fds.extend(clients.iter().map(|c| watch(&c.0)));
        fds.extend(b.jobs.iter().map(|j| watch(&j.proc.fd)));
        poll(&mut fds, PollTimeout::NONE)?;
        let ready: Vec<_> = fds.iter().map(|p| p.any().unwrap_or(true)).collect();
        drop(fds);
        check(!ready[0])?;
        let t = now()?;
        for (a, g) in b.grants.clone() {
            if t >= g.end || verify(g.id).is_err() {
                b.grants.remove(&a);
                let _ = invalidate(g.id);
                audit("expiration");
            }
        }
        for i in (0..b.jobs.len()).rev() {
            if t >= b.jobs[i].end
                || matches!(b.jobs[i].kind, JobKind::Open(_, g) if b.grants.get(&b.jobs[i].alias) != Some(&g))
            {
                b.cancel(i)
            }
        }
        for i in (0..clients.len()).rev() {
            if ready[4 + i] || clients[i].1 <= t {
                let (s, _) = clients.swap_remove(i);
                if b.control(s).is_err() {
                    audit("control_rejected")
                }
            }
        }
        if ready[3]
            && let Ok((s, _)) = control.accept()
            && clients.len() < 16
            && peer(&s).is_ok()
        {
            s.set_nonblocking(true)?;
            clients.push((s, t + SECOND));
        }
        if ready[2] {
            b.request()?
        }
        for i in (0..b.jobs.len()).rev() {
            if i < b.jobs.len() && b.jobs[i].proc.child.try_wait()?.is_some() {
                b.finish(i)?
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn aliases_are_mandatory_unique_and_safe_to_list() {
        let mut keys = BTreeMap::new();
        let first = String::from("age1gz0ve6a4szu3zcsu53sjfc9xjs9wmn6gesha5ltg9xau0xu44c5s9q0yef");
        let second = String::from("age1qp5e6n3v3x6mh8pu8m26hpfxv6m6ayah3cthzezjjt2qzeu6kstsyqm597");
        for alias in [
            "",
            "--all",
            "bad alias",
            "a/b",
            "bad\nline",
            &"a".repeat(49),
        ] {
            assert!(register(&mut keys, alias, &first).is_err());
        }
        register(&mut keys, "low", &first).unwrap();
        assert!(register(&mut keys, "low", &second).is_err());
        assert!(register(&mut keys, "duplicate", &first).is_err());
        assert!(register(&mut keys, "bad", &second.to_uppercase()).is_err());
        register(&mut keys, "high", &second).unwrap();
        assert_eq!(keys.len(), 2);
    }

    #[test]
    fn malformed_worker_frames_fail_closed() {
        for data in [
            b"".as_slice(),
            b"1",
            b"1 2 3",
            b"1 18446744073709551616",
            b"\xff",
        ] {
            assert!(parse_grant(data).is_none());
        }
    }
}
