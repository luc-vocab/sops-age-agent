use age::secrecy::{ExposeSecret, ExposeSecretMut, SecretBox};
use age::{Decryptor, armor::ArmoredReader, x25519::Identity};
use agent_linux::*;
use nix::sys::resource::{Resource, setrlimit};
use std::{
    ffi::CString,
    fs::File,
    io::{Read, Write},
    os::fd::FromRawFd,
    time::Duration,
};
use zeroize::Zeroizing;

fn required<T, E>(result: std::result::Result<T, E>) -> T {
    result.unwrap_or_else(|_| std::process::exit(2))
}
fn identity(bytes: &[u8], recipient: &str) -> Result<Identity> {
    let key: Identity = std::str::from_utf8(bytes)
        .ok()
        .and_then(|s| s.parse().ok())
        .ok_or(std::io::ErrorKind::InvalidData)?;
    check(key.to_public().to_string() == recipient)?;
    Ok(key)
}
fn import(mut input: File, recipient: &str, name: &str, ttl: u32) -> Result<()> {
    let name = CString::new(name)?;
    required(sandbox(Domain::Import));
    let mut pages = required(Scratch::new());
    let buf = pages.bytes();
    let mut n = 0;
    loop {
        let count = input.read(&mut buf[n..])?;
        if count == 0 {
            break;
        }
        n += count;
        check(n < buf.len())?;
    }
    let mut lines = buf[..n]
        .split(|&b| b == b'\n')
        .map(<[u8]>::trim_ascii)
        .filter(|l| !l.is_empty() && !l.starts_with(b"#"));
    let key = lines.next().ok_or(std::io::ErrorKind::InvalidData)?;
    check(key.len() == 74 && lines.next().is_none())?;
    identity(key, recipient)?;
    let end = now()? + Duration::from_secs(ttl.into());
    let id = install(&name, key, ttl)?;
    println!("{} {}", id, end.as_nanos());
    Ok(())
}
fn decrypt(input: File, recipient: &str, id: i32, end: Duration) -> Result<()> {
    required(sandbox(Domain::Read(id)));
    let mut ciphertext = Vec::with_capacity(MAX + 1);
    input.take((MAX + 1) as _).read_to_end(&mut ciphertext)?;
    check(armor(&ciphertext) && now()? < end)?;
    let mut pages = required(Scratch::new());
    let secret = &mut pages.bytes()[..74];
    check(now()? < end)?;
    retrieve(id, secret)?;
    required(sandbox(Domain::Crypto));
    let key = identity(secret, recipient)?;
    drop(pages);
    let invalid = |_| std::io::ErrorKind::InvalidData;
    let decryptor = Decryptor::new(ArmoredReader::new(ciphertext.as_slice())).map_err(invalid)?;
    let mut reader = decryptor
        .decrypt(std::iter::once(&key as &dyn age::Identity))
        .map_err(invalid)?;
    let mut dek = SecretBox::<[u8; 32]>::default();
    reader.read_exact(dek.expose_secret_mut())?;
    let mut extra = Zeroizing::new([0u8; 1]);
    check(reader.read(&mut *extra)? == 0 && now()? < end)?;
    std::io::stdout().write_all(dek.expose_secret())
}
fn run() -> Result<()> {
    required(protect());
    required(verify_ring());
    required(setrlimit(Resource::RLIMIT_AS, 64 << 20, 64 << 20));
    required(setrlimit(Resource::RLIMIT_CPU, 4, 4));
    required(lock_memory());
    let args: Vec<_> = std::env::args().collect();
    let [_, mode, recipient, a, b] = args.as_slice() else {
        return check(false);
    };
    // SAFETY: broker passes a dedicated input descriptor as stdin, used only here.
    let input = unsafe { File::from_raw_fd(0) };
    let invalid = std::io::ErrorKind::InvalidInput;
    match mode.as_str() {
        "import" => import(input, recipient, a, b.parse().map_err(|_| invalid)?),
        "decrypt" => decrypt(
            input,
            recipient,
            a.parse().map_err(|_| invalid)?,
            Duration::from_nanos(b.parse().map_err(|_| invalid)?),
        ),
        _ => check(false),
    }
}
fn main() {
    std::panic::set_hook(Box::new(|_| {}));
    if run().is_err() {
        std::process::exit(1)
    }
}
