#!/bin/bash
# Exercise disruptive clock tests in a diskless guest with no networking.
set -euo pipefail
bin=$(realpath "${BIN:-target/debug}")
kernel=${KERNEL:-/boot/vmlinuz-$(uname -r)}
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
mkdir -p root/{bin,dev,etc,proc,sys,run/user}
cd root
cp "$(command -v busybox)" bin/
for executable in "$bin"/sops-age-{agent,worker} "$(command -v age-keygen)" "$(command -v setpriv)"; do
    cp "$executable" bin/
    for lib in $(ldd "$executable" | awk '/=> \// {print $3} /^[[:space:]]*\// {print $1}' || :); do
        mkdir -p ".$(dirname "$lib")"
        cp -L "$lib" ".$lib"
    done
done
mv bin/setpriv bin/drop
cat > init <<'GUEST'
#!/bin/busybox sh
set -e
export PATH=/bin
/bin/busybox --install -s /bin
mount -t devtmpfs devtmpfs /dev
mount -t proc proc /proc
mount -t sysfs sysfs /sys
export XDG_RUNTIME_DIR=/run/user HOME=/run/user
chmod 700 /run/user
chown 1000:1000 /run/user
user() { /bin/drop --reuid=1000 --regid=1000 --clear-groups "$@"; }
agent() { user sops-age-agent "$@"; }
unlock() {
    user age-keygen | {
        read -r created
        read -r hash public key recipient
        agent register "$1" "$recipient"
        agent unlock "$1" --ttl "$2"
    }
    agent status | grep "$1 .* unlocked"
}
locked() {
    agent status | grep "$1 .* locked"
}
agent serve &
sleep 1
unlock back 3s
date -s @$(($(date +%s)-3600))
sleep 4
locked back
unlock forward 30s
date -s @$(($(date +%s)+3600))
sleep 1
locked forward
unlock suspend 5s
echo deep >/sys/power/mem_sleep
echo "SUSPENDING-GUEST"
echo mem >/sys/power/state
locked suspend
echo "CLOCK-CHECKS-PASSED"
poweroff -f
GUEST
chmod +x init
find . | cpio -o -H newc > ../initrd
cd ..
python3 - "$kernel" <<'PY'
import pathlib, subprocess, sys, time
log = pathlib.Path("console")
p = subprocess.Popen(["qemu-system-x86_64", "-nodefaults", "-no-reboot",
    "-machine", "pc", "-cpu", "max", "-m", "768", "-display", "none",
    "-serial", "file:console", "-monitor", "stdio", "-kernel", sys.argv[1],
    "-append", "console=ttyS0 quiet panic=1 random.trust_cpu=on", "-initrd", "initrd"],
    stdin=subprocess.PIPE, stdout=subprocess.DEVNULL)
try:
    for _ in range(180):
        if log.exists() and b"SUSPENDING-GUEST" in log.read_bytes():
            time.sleep(9)
            p.stdin.write(b"system_wakeup\n")
            p.stdin.flush()
            break
        if p.poll() is not None:
            break
        time.sleep(.5)
    p.wait(timeout=30)
finally:
    if p.poll() is None:
        p.kill()
        p.wait()
    print(log.read_text(errors="replace"))
assert "CLOCK-CHECKS-PASSED" in log.read_text(errors="replace")
PY
