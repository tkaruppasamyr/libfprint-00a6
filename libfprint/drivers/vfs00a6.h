/*
 * Validity / Synaptics VFS00A6 driver for libfprint
 * Reverse-engineered driver for Synaptics 138a:00a6 (Windsor / 57L0)
 *
 * This library is free software; you can redistribute it and/or
 * modify it under the terms of the GNU Lesser General Public
 * License as published by the Free Software Foundation; either
 * version 2.1 of the License, or (at your option) any later version.
 *
 * This library is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the GNU
 * Lesser General Public License for more details.
 */

#pragma once

#include "fpi-image-device.h"
#include "vfs00a6_tls.h"

#define VFS00A6_VENDOR_ID   0x138a
#define VFS00A6_PRODUCT_ID  0x00a6

#define VFS00A6_IMAGE_WIDTH  120
#define VFS00A6_IMAGE_HEIGHT 223
#define VFS00A6_ROW_STRIDE   120
#define VFS00A6_ROW_HEADER   0
#define VFS00A6_FRAME_SIZE   (120 * 224)
#define VFS00A6_TOTAL_FRAMES 39
#define VFS00A6_BURST_FRAMES 5
#define VFS00A6_BURST_BYTES  (VFS00A6_BURST_FRAMES * VFS00A6_FRAME_SIZE)
#define VFS00A6_MAX_SEARCH_OFFSET 4096
#define VFS00A6_CAPTURE_BUF_SIZE  VFS00A6_BURST_BYTES

#define VFS00A6_PATCH_ROW_START  40
#define VFS00A6_PATCH_ROW_END    180
#define VFS00A6_PATCH_COL_START  20
#define VFS00A6_PATCH_COL_END    100
#define VFS00A6_TOUCH_THRESH     49.0f
#define VFS00A6_LIFT_THRESH      36.0f
#define VFS00A6_POLL_INTERVAL_MS 50

#define VFS00A6_EP_IN        0x82
#define VFS00A6_EP_CMD_OUT   0x01
#define VFS00A6_EP_CMD_IN    0x81

#define VFS00A6_TIMEOUT_MS   5000

#define FPI_TYPE_DEVICE_VFS00A6 (fpi_device_vfs00a6_get_type ())
G_DECLARE_FINAL_TYPE (FpDeviceVfs00a6, fpi_device_vfs00a6, FPI, DEVICE_VFS00A6, FpImageDevice)

struct _FpDeviceVfs00a6
{
  FpImageDevice parent;

  gboolean active;
  gboolean deactivating;
  gboolean finger_present;
  gint     touch_frames;
  gint     lift_frames;

  FpiSsm *activate_ssm;
  FpiSsm *capture_ssm;
  Vfs00a6Tls *tls;
  GByteArray *tls_send_buf;
  guint   poll_timeout_id;

  /* Buffer for raw captured frames on EP 0x82 */
  guint8 *capture_buf;
  gsize   capture_buf_len;
  gsize   capture_buf_pos;

  /* Assembled 120 x 223 8-bit image buffer */
  guint8  img_data[VFS00A6_IMAGE_WIDTH * VFS00A6_IMAGE_HEIGHT];
};
