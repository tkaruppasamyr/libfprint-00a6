# Synaptics Validity 138a:00a6 (`vfs00a6`) Native libfprint Driver

[![License: LGPL v2.1+](https://img.shields.io/badge/License-LGPL_v2.1+-blue.svg)](COPYING)
[![Build Status](https://img.shields.io/badge/Build-Passing-brightgreen.svg)]()
[![Hardware: 138a:00a6](https://img.shields.io/badge/USB_Device-138a:00a6-orange.svg)]()
[![Platform: Linux](https://img.shields.io/badge/Platform-Linux-lightgrey.svg)]()

A complete native C driver for the **Synaptics / Validity Sensors 138a:00a6 (Windsor / VFS7552)** fingerprint reader integrated directly into the upstream **[libfprint](https://gitlab.freedesktop.org/libfprint/libfprint)** framework.

This driver eliminates the need for separate Python daemon wrappers, enabling native hardware communication directly through `libfprint` and `fprintd` for out-of-the-box support with **GNOME Settings**, **GDM Login**, **Lock Screen**, and **PAM (`sudo`)**.

---

## Supported Hardware

| Attribute | Value |
| :--- | :--- |
| **Vendor ID (VID)** | `0x138a` (Validity Sensors / Synaptics) |
| **Product ID (PID)** | `0x00a6` |
| **Chip Model** | Synaptics VFS7552 (Windsor / 57L0) |
| **Tested Laptops** | Lenovo ThinkPad T470, T470s, T570, P51s, X270, X1 Carbon Gen 5, and HP EliteBook/Spectre models with 138a:00a6 |

Verify your hardware with:
```bash
lsusb -d 138a:00a6
```
Expected output:
```text
Bus 001 Device 005: ID 138a:00a6 Validity Sensors, Inc.
```

---

## Key Features & Architecture

- **Native C Integration (`FpImageDevice`):** Full GObject-based driver architecture subclassing `libfprint`'s standard image device class.
- **TLS 1.2 PSK Transport Security:** Complete OpenSSL 3.x mutual TLS 1.2 handshake over USB endpoints (`0x01` OUT / `0x81` IN) with EC curve handling.
- **Non-Blocking Asynchronous State Machines:** Fully asynchronous hardware control using `FpiSsm` and `FpiUsbTransfer`, with zero UI thread blocking.
- **Active Ridge Detection:** Evaluates capacitive ridge variance dynamically in software, cleanly separating empty sensor noise from physical touch.
- **NIST NBIS Integration:** Evaluated natively with NIST `mindtct` (minutiae extraction) and `bozorth3` (minutiae comparison), calibrated specifically for narrow sensor profiles.
- **Memory-Safe:** Mathematically bounds-checked frame reconstruction loops to prevent heap overflows and Use-After-Free race conditions during cancellations.

---

## Installation & Configuration Guide

### 1. Install Build Dependencies

#### Debian / Ubuntu / Kali Linux:
```bash
sudo apt update
sudo apt install -y \
    git gcc g++ meson ninja-build pkg-config \
    libglib2.0-dev libgusb-dev libusb-1.0-0-dev libssl-dev \
    libpixman-1-dev libgudev-1.0-dev libpolkit-gobject-1-dev \
    fprintd libpam-fprintd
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

### 2. Set Up Device Pairing Credentials

The `138a:00a6` firmware requires paired TLS credentials (`vfs00a6_priv_key.der` and `vfs00a6_tls_cert.bin`).

Create the secure system directory and install your pairing keys:

```bash
# 1. Create the system directory
sudo mkdir -p /var/lib/fprint/vfs00a6

# 2. Copy your pairing credentials into place
sudo cp /path/to/vfs00a6_priv_key.der /var/lib/fprint/vfs00a6/
sudo cp /path/to/vfs00a6_tls_cert.bin /var/lib/fprint/vfs00a6/

# 3. Enforce strict permissions (root only)
sudo chown -R root:root /var/lib/fprint/vfs00a6
sudo chmod 700 /var/lib/fprint/vfs00a6
sudo chmod 600 /var/lib/fprint/vfs00a6/*
```

---

### 3. Build & Install libfprint-00a6

```bash
# 1. Clone the repository
git clone https://github.com/tkaruppasamyr/libfprint-00a6.git
cd libfprint-00a6

# 2. Configure Meson build directory (installing to /usr/local)
meson setup build --prefix=/usr/local

# 3. Compile the driver
ninja -C build

# 4. (Optional) Run unit tests
ninja -C build test

# 5. Install shared library and udev rules
sudo ninja -C build install

# 6. Update dynamic linker cache and restart the daemon
sudo ldconfig
sudo systemctl restart fprintd
```

---

### 4. Configure PAM Authentication

To enable fingerprint authentication for `sudo`, login managers, and the lock screen:

#### Debian / Ubuntu / Kali Linux:
Run the automatic PAM configuration tool:
```bash
sudo pam-auth-update
```
Select **Fingerprint authentication** using the Space bar, then press Tab to select **<Ok>** and Enter.

*(Alternatively, ensure `auth [success=3 default=ignore] pam_fprintd.so max-tries=1 timeout=10` is present at the top of `/etc/pam.d/common-auth`).*

---

### 5. Enroll and Test Your Fingerprint

#### Method A: Using GNOME Settings (Recommended)
1. Open **Settings** $\rightarrow$ **System** $\rightarrow$ **Users** (or **Users**).
2. Click **Unlock** and enter your password.
3. Click on **Fingerprint Login** $\rightarrow$ **Add Fingerprint**.
4. Select **Right index finger** and follow the guided on-screen prompt to touch and lift your finger 5 times until **"Scan Complete"** appears.
5. Once enrolled, you can immediately test the finger on the settings screen or lock your screen with `Super + L` to test authentication.

#### Method B: Using the Command Line
```bash
# Verify device detection:
fprintd-list $USER

# Enroll your right index finger:
fprintd-enroll -f right-index-finger $USER

# Verify authentication:
fprintd-verify $USER
```

---

### 6. Disable Conflicting Legacy Daemons (If Applicable)

If you previously used `python-validity`, disable its background service to prevent USB claim conflicts:
```bash
sudo systemctl stop python3-validity 2>/dev/null || true
sudo systemctl disable python3-validity 2>/dev/null || true
```

---

## Technical Details

```text
+-----------------------------------------------------------+
|              Desktop Environment / PAM / sudo             |
+-----------------------------------------------------------+
                            | (D-Bus)
+-----------------------------------------------------------+
|                       fprintd                             |
|  * Template storage (/var/lib/fprint/<user>/)             |
|  * Authentication & Enrollment management                 |
+-----------------------------------------------------------+
                            | (C API)
+-----------------------------------------------------------+
|                      libfprint                            |
|  * NIST NBIS Engine: mindtct (minutiae), bozorth3 (match) |
|  * Generic FpImageDevice state machine abstraction        |
+-----------------------------------------------------------+
                            |
+-----------------------------------------------------------+
|           vfs00a6 Driver (libfprint/drivers/vfs00a6.c)    |
|  * TLS 1.2 PSK Handshake over USB (vfs00a6_tls.c)        |
|  * Timeslot chunk configuration & 5-frame burst capture   |
|  * Frame alignment, calibration header stripping          |
|  * Capacitive ridge std-dev touch detection               |
+-----------------------------------------------------------+
                            | (libusb)
+-----------------------------------------------------------+
|           Synaptics Validity 138a:00a6 USB Sensor         |
+-----------------------------------------------------------+
```

---

## Standalone Diagnostic Tool

For debugging or verifying hardware without the daemon:
```bash
# Compile and run the standalone test binary:
ninja -C build examples/test-00a6
sudo ./build/examples/test-00a6
```

---

## Contributing & License

This project is licensed under the **GNU Lesser General Public License v2.1 or later** ([LGPL-2.1+](COPYING)). Contributions, issues, and pull requests are welcome!
