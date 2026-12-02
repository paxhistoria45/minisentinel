# Opt-In CP6 Guide: Enabling `bpf` LSM on a Disposable Ubuntu 24.04 VM

On stock Ubuntu 24.04 (`6.8.x`), `/sys/kernel/security/lsm` is `lockdown,capability,landlock,yama,apparmor`. Because `bpf` is absent, MiniSentinel disables `lsm/file_open` autoload at startup and runs R1–R4 observability mode.

## 1. Enable `bpf` LSM (Disposable VM Only)
```bash
sudo cp /etc/default/grub /etc/default/grub.bak
# Append lsm=lockdown,capability,landlock,yama,apparmor,bpf to GRUB_CMDLINE_LINUX_DEFAULT
sudo update-grub && sudo reboot
```

## 2. Verify Fail-Open Canary Enforcement
`lsm/file_open` uses Linux-6.8-compatible `bpf_d_path()` with a per-CPU scratch map and only denies `/tmp/minisentinel_test/lsm_blocked_file` when `--enforce` is passed:
```bash
mkdir -p /tmp/minisentinel_test
echo "sentinel" > /tmp/minisentinel_test/lsm_blocked_file
echo "normal"   > /tmp/minisentinel_test/normal_file
sudo ./build/minisentinel --json --enforce
```
In another shell:
```bash
cat /tmp/minisentinel_test/normal_file        # Allowed
cat /tmp/minisentinel_test/lsm_blocked_file   # Denied (-EACCES) + LSM_CANARY_DENIED alert
```
