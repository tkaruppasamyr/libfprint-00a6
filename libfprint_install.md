# Synaptics Validity 138a:00a6 (`vfs00a6`) Native libfprint Driver
## Complete Step-by-Step Installation Guide for Fresh OS

This guide covers how to set up the native C `libfprint` driver for the **Synaptics / Validity 138a:00a6** fingerprint sensor from scratch on a fresh Linux installation (Kali Linux, Debian, Ubuntu, Fedora, or Arch Linux).

---

### Table of Contents
1. [System Requirements & Hardware Verification](#1-system-requirements--hardware-verification)
2. [Install Build Dependencies & Tools](#2-install-build-dependencies--tools)
3. [Set Up Device Pairing Credentials](#3-set-up-device-pairing-credentials)
4. [Compile & Install libfprint-00a6](#4-compile--install-libfprint-00a6)
5. [Configure udev Rules & Service](#5-configure-udev-rules--service)
6. [Configure PAM (sudo, Login & Lock Screen)](#6-configure-pam-sudo-login--lock-screen)
7. [Verify & Enroll Fingerprints](#7-verify--enroll-fingerprints)
8. [Troubleshooting & Diagnostics](#8-troubleshooting--diagnostics)

---

### 1. System Requirements & Hardware Verification

Open a terminal and verify that your system detects the Synaptics sensor on the USB bus:

```bash
lsusb -d 138a:00a6
```

Expected output:
```text
Bus 001 Device 006: ID 138a:00a6 Validity Sensors, Inc.
```

If the device is listed, your hardware is present and ready for driver setup.

---

### 2. Install Build Dependencies & Tools

Update your package manager and install the required compilers, build system tools, and development headers:

#### Debian / Kali Linux / Ubuntu:
```bash
sudo apt update
sudo apt install -y \
    git \
    gcc \
    g++ \
    meson \
    ninja-build \
    pkg-config \
    libglib2.0-dev \
    libgusb-dev \
    libusb-1.0-0-dev \
    libssl-dev \
    libpixman-1-dev \
    libgudev-1.0-dev \
    libpolkit-gobject-1-dev \
    fprintd \
    libpam-fprintd
```

#### Fedora:
```bash
sudo dnf install -y \
    git gcc gcc-c++ meson ninja-build pkgconf \
    glib2-devel libgusb-devel libusbx-devel openssl-devel \
    pixman-devel libgudev-devel polkit-devel \
    fprintd fprintd-pam
```

#### Arch Linux:
```bash
sudo pacman -Syu --needed \
    git base-devel meson ninja pkgconf \
    glib2 libgusb libusb openssl \
    pixman libgudev polkit \
    fprintd
```

---

### 3. Set Up Device Pairing Credentials

The Synaptics `138a:00a6` sensor enforces mutual TLS 1.2 authentication with paired host certificates. These are stored locally in the system state directory.

#### Step 3.1: Create the System Directory
Create the dedicated `fprintd` state directory (with root-only access permissions):

```bash
sudo mkdir -p /var/lib/fprint/vfs00a6
```

#### Step 3.2: Copy Your Pairing Keys
Place your extracted pairing credentials (`vfs00a6_priv_key.der` and `vfs00a6_tls_cert.bin`) into this directory:

```bash
# If you have them backed up on USB, local drive, or win_hives:
sudo cp /path/to/vfs00a6_priv_key.der /var/lib/fprint/vfs00a6/
sudo cp /path/to/vfs00a6_tls_cert.bin /var/lib/fprint/vfs00a6/

# Enforce secure root permissions (required by systemd sandbox):
sudo chown -R root:root /var/lib/fprint/vfs00a6
sudo chmod 700 /var/lib/fprint/vfs00a6
sudo chmod 600 /var/lib/fprint/vfs00a6/*
```

*(Optional Backup Path)*: You can also copy them to `/usr/share/python-validity/` as a secondary fallback:
```bash
sudo mkdir -p /usr/share/python-validity
sudo cp /var/lib/fprint/vfs00a6/* /usr/share/python-validity/
```

---

### 4. Compile & Install libfprint-00a6

#### Step 4.1: Clone or Enter the Repository
```bash
cd ~/libfprint-00a6
```

#### Step 4.2: Configure the Meson Build System
Configure the build directory. We recommend installing to `/usr/local` so system package updates do not overwrite your driver:

```bash
meson setup build --prefix=/usr/local -Ddrivers=vfs00a6 -Dudev_rules_dir=/lib/udev/rules.d
```

*(Note: If the `build` directory already exists, run `meson setup --reconfigure build` instead).*

#### Step 4.3: Compile the Driver
```bash
ninja -C build
```

#### Step 4.4: Install to System
Install the compiled library and udev rules:

```bash
sudo ninja -C build install
sudo ldconfig
```

#### Step 4.5: Verify Linker Targets
Confirm that `/usr/libexec/fprintd` links against your new library in `/usr/local/lib`:

```bash
ldd /usr/libexec/fprintd | grep libfprint
```

Expected output:
```text
libfprint-2.so.2 => /usr/local/lib/x86_64-linux-gnu/libfprint-2.so.2 (0x00007f...)
```

---

### 5. Configure udev Rules & Service

#### Step 5.1: Reload udev Rules
Reload udev rules so the system grants user-space daemons access to the USB sensor:

```bash
sudo udevadm control --reload
sudo udevadm trigger
```

#### Step 5.2: Disable Legacy / Competing Daemons (if present)
Ensure old prototypes (like `python3-validity`) are stopped and disabled to prevent USB device contention:

```bash
sudo systemctl stop python3-validity.service 2>/dev/null || true
sudo systemctl disable python3-validity.service 2>/dev/null || true
```

#### Step 5.3: Start fprintd Daemon
Enable and restart the official fingerprint service:

```bash
sudo systemctl enable fprintd
sudo systemctl restart fprintd
```

Verify service status:
```bash
systemctl status fprintd --no-pager
```

---

### 6. Configure PAM (sudo, Login & Lock Screen)

To enable fingerprint authentication for terminal `sudo`, GDM/LightDM login screens, and desktop lock screen unlocking:

#### Debian / Kali Linux / Ubuntu:
Run the interactive PAM configuration utility:
```bash
sudo pam-auth-update
```
* Ensure `[*] Fingerprint authentication` is checked with `[Space]`.
* Select `<Ok>` and press `[Enter]`.

#### Manual PAM Check (`/etc/pam.d/common-auth`):
Verify that `pam_fprintd.so` appears near the top of `/etc/pam.d/common-auth`:
```text
auth    [success=2 default=ignore]      pam_fprintd.so max_tries=1 timeout=10
auth    [success=1 default=ignore]      pam_unix.so nullok try_first_pass
```

---

### 7. Verify & Enroll Fingerprints

#### Step 7.1: Check Device Recognition via CLI
```bash
fprintd-list $USER
```

Expected output:
```text
found 1 devices
Device at /net/reactivated/Fprint/Device/0
Using device /net/reactivated/Fprint/Device/0
User <username> has no fingers enrolled for Synaptics / Validity VFS00A6.
```

#### Step 7.2: Enroll Fingerprint via GNOME Settings (Recommended)
1. Open **GNOME Settings** $\rightarrow$ **Users**.
2. Click **Unlock** and enter your password.
3. Select **Fingerprint Login** $\rightarrow$ **Add Fingerprint**.
4. Choose **Right index finger** (or any preferred finger).
5. When prompted with **"Touch finger on reader"**:
   * Firmly place your finger on the sensor.
   * Hold for half a second until the stage registers.
   * Lift your finger when prompted.
   * Repeat until the 5-stage circle completes with **"Scan Complete"**.

#### Step 7.3: Enroll via Terminal (Alternative)
```bash
fprintd-enroll $USER
```
Touch and lift your finger when prompted by each step (`enroll-stage-passed`).

#### Step 7.4: Test Authentication
* **Terminal `sudo` test:**
  ```bash
  sudo -v
  ```
  Prompt: `Place your right index finger on the fingerprint reader` $\rightarrow$ Touch sensor to authenticate!
* **Lock Screen test:**
  Press `Super + L` to lock the session, press `Space`, and touch the sensor to unlock.

---

### 8. Troubleshooting & Diagnostics

#### View Live Real-Time Logs:
```bash
journalctl -u fprintd -f
```

#### Clear or Reset Enrolled Fingerprints:
```bash
# Delete all enrolled fingerprints for your user:
fprintd-delete $USER
```

#### Error: *"Device already claimed by another process"*
If GNOME Settings is left open on the Fingerprint dialog, it holds a verification lock over D-Bus. Simply close the GNOME Settings window, or restart `fprintd`:
```bash
sudo systemctl restart fprintd
```

#### Error: *"Transfer timed out during activation"*
Ensure the pairing keys in `/var/lib/fprint/vfs00a6/` exist, are non-empty, and have `0600` permissions owned by `root:root`.

---

### Summary of Installed File Locations

| File | Description | Location |
| :--- | :--- | :--- |
| **libfprint Library** | Compiled native C driver | `/usr/local/lib/x86_64-linux-gnu/libfprint-2.so.2.0.0` |
| **udev Rules** | Hardware permission rules | `/lib/udev/rules.d/70-libfprint-2.rules` |
| **Pairing Private Key** | Host TLS pairing key | `/var/lib/fprint/vfs00a6/vfs00a6_priv_key.der` |
| **Pairing Certificate** | Host TLS certificate | `/var/lib/fprint/vfs00a6/vfs00a6_tls_cert.bin` |
| **Enrolled Prints** | Biometric templates | `/var/lib/fprint/<username>/Synaptics-Validity-VFS00A6/` |
| **System Service** | Fingerprint D-Bus daemon | `/usr/lib/systemd/system/fprintd.service` |
