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

#define FP_COMPONENT "vfs00a6"

#include <math.h>

#include "drivers_api.h"
#include "vfs00a6.h"
#include "vfs00a6_blobs.h"
#include "vfs00a6_tls.h"

static void
vfs_log (const char *fmt, ...)
{
  va_list args;
  va_start (args, fmt);
  vfprintf (stderr, fmt, args);
  va_end (args);
  fprintf (stderr, "\n");
  fflush (stderr);
}

G_DEFINE_TYPE (FpDeviceVfs00a6, fpi_device_vfs00a6, FP_TYPE_IMAGE_DEVICE)

static const FpIdEntry id_table[] = {
  { .vid = VFS00A6_VENDOR_ID, .pid = VFS00A6_PRODUCT_ID },
  { .vid = 0,                 .pid = 0,                 .driver_data = 0 },
};

enum activate_states {
  ACTIVATE_CMD_ROM_INFO,
  ACTIVATE_RESP_ROM_INFO,
  ACTIVATE_TLS_CLIENT_HELLO,
  ACTIVATE_TLS_SERVER_HELLO,
  ACTIVATE_TLS_CLIENT_FINISH,
  ACTIVATE_TLS_SERVER_FINISH,
  ACTIVATE_CMD_75,
  ACTIVATE_RESP_75,
  ACTIVATE_CMD_01,
  ACTIVATE_RESP_01,
  ACTIVATE_CMD_6F,
  ACTIVATE_RESP_6F,
  ACTIVATE_NUM_STATES,
};

enum capture_states {
  CAPTURE_FLUSH_EP82,
  CAPTURE_SEND_CHUNK1,
  CAPTURE_RESP_CHUNK1,
  CAPTURE_SEND_CHUNK2,
  CAPTURE_RESP_CHUNK2,
  CAPTURE_READ_EP82,
  CAPTURE_NUM_STATES,
};

static const guint8 cmd_rom_info[] = { 0x01 };

static void start_capture_loop (FpDeviceVfs00a6 *self);

/* Safely submit an outgoing TLS command with buffer ownership transferred to the USB transfer */
static void
vfs00a6_submit_tls_cmd (FpDevice *dev, FpiSsm *ssm, GByteArray *arr)
{
  FpiUsbTransfer *transfer = fpi_usb_transfer_new (dev);
  transfer->ssm = ssm;
  transfer->short_is_error = TRUE;

  gsize len = arr->len;
  guint8 *data = g_byte_array_free (arr, FALSE);

  fpi_usb_transfer_fill_bulk_full (transfer, VFS00A6_EP_CMD_OUT,
                                   data, len, g_free);
  fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                           fpi_device_get_cancellable (dev),
                           fpi_ssm_usb_transfer_cb, NULL);
}

/* Calculate standard deviation of pixel intensity inside the active touch patch */
static gfloat
vfs00a6_calculate_patch_std (const guint8 *img)
{
  gdouble sum = 0.0;
  gdouble sum_sq = 0.0;
  gint count = 0;
  gint r, c;

  for (r = VFS00A6_PATCH_ROW_START; r < VFS00A6_PATCH_ROW_END; r++)
    {
      const guint8 *row = img + (r * VFS00A6_IMAGE_WIDTH);

      for (c = VFS00A6_PATCH_COL_START; c < VFS00A6_PATCH_COL_END; c++)
        {
          gdouble val = (gdouble) row[c];
          sum += val;
          sum_sq += val * val;
          count++;
        }
    }

  if (count == 0)
    return 0.0f;

  gdouble mean = sum / (gdouble) count;
  gdouble variance = (sum_sq / (gdouble) count) - (mean * mean);

  if (variance < 0.0)
    variance = 0.0;

  return (gfloat) sqrt (variance);
}

/* Find byte offset of first valid frame header (MAGIC_FRAME1: 0x01, 0xfe, 0x01, [any], 0xb8, 0xfa, 0x11, 0x00) */
static gsize
vfs00a6_find_frame_offset (const guint8 *buf, gsize len)
{
  if (!buf || len < VFS00A6_FRAME_SIZE)
    return 0;

  gsize max_search = len - VFS00A6_FRAME_SIZE;
  if (max_search > VFS00A6_MAX_SEARCH_OFFSET)
    max_search = VFS00A6_MAX_SEARCH_OFFSET;

  for (gsize i = 0; i < max_search; i++)
    {
      if (buf[i] == 0x01 && buf[i + 1] == 0xfe && buf[i + 2] == 0x01 &&
          buf[i + 4] == 0xb8 && buf[i + 5] == 0xfa && buf[i + 6] == 0x11 && buf[i + 7] == 0x00)
        return i;
    }

  return 0;
}

/* Average raw capacitive frames 1..4 (skipping row 0 header) into clean 120x223 image */
static gboolean
vfs00a6_assemble_image (FpDeviceVfs00a6 *self)
{
  FpImageDevice *idev = FP_IMAGE_DEVICE (self);
  gint r, c, f;
  const gint num_avg_frames = 4;
  gsize min_required_bytes = (num_avg_frames + 1) * VFS00A6_FRAME_SIZE;

  if (self->capture_buf_pos < min_required_bytes)
    {
      fp_dbg ("Capture buffer insufficient (%zu < %zu bytes)",
              self->capture_buf_pos, min_required_bytes);
      return FALSE;
    }

  gsize pos = vfs00a6_find_frame_offset (self->capture_buf, self->capture_buf_pos);

  /* Overflow-safe boundary check: pos + min_required_bytes <= self->capture_buf_pos */
  if (min_required_bytes > self->capture_buf_pos ||
      pos > self->capture_buf_pos - min_required_bytes)
    {
      fp_dbg ("Capture buffer insufficient for frame offset %zu (%zu required, %zu available)",
              pos, min_required_bytes, self->capture_buf_pos);
      return FALSE;
    }

  /* Reconstruct pixel matrix: row 0 is stripped; rows 1..223 of frames 1..4 are used */
  for (r = 0; r < VFS00A6_IMAGE_HEIGHT; r++)
    {
      for (c = 0; c < VFS00A6_IMAGE_WIDTH; c++)
        {
          guint32 pixel_sum = 0;

          for (f = 1; f <= num_avg_frames; f++)
            {
              gsize offset = pos + (f * VFS00A6_FRAME_SIZE) + ((r + 1) * VFS00A6_ROW_STRIDE) + c;
              pixel_sum += self->capture_buf[offset];
            }

          self->img_data[r * VFS00A6_IMAGE_WIDTH + c] = (guint8) (pixel_sum / num_avg_frames);
        }
    }

  gfloat patch_std = vfs00a6_calculate_patch_std (self->img_data);
  vfs_log ("assemble_image: pos=%zu, patch_std=%.2f (finger_present=%d)",
           pos, patch_std, self->finger_present);

  if (!self->finger_present)
    {
      /* Waiting for finger touch: requires patch_std >= VFS00A6_TOUCH_THRESH (49.0) */
      if (patch_std >= VFS00A6_TOUCH_THRESH)
        {
          self->touch_frames++;
          if (self->touch_frames >= 3)
            {
              self->finger_present = TRUE;
              self->touch_frames = 0;
              vfs_log ("Finger touch CONFIRMED (patch_std=%.2f >= %.1f)", patch_std, VFS00A6_TOUCH_THRESH);
              fpi_image_device_report_finger_status (idev, TRUE);

              FpImage *img = fp_image_new (VFS00A6_IMAGE_WIDTH, VFS00A6_IMAGE_HEIGHT);
              img->ppmm = 500.0 / 25.4;
              img->flags = FPI_IMAGE_COLORS_INVERTED | FPI_IMAGE_PARTIAL;
              memcpy (img->data, self->img_data, VFS00A6_IMAGE_WIDTH * VFS00A6_IMAGE_HEIGHT);

              fp_dbg ("Submitting captured fingerprint image to libfprint NBIS matcher");
              fpi_image_device_image_captured (idev, img);
              return TRUE;
            }
        }
      else
        {
          self->touch_frames = 0;
        }
    }
  else
    {
      /* Finger is on sensor: waiting for finger lift (patch_std < VFS00A6_LIFT_THRESH (34.0)) */
      if (patch_std < VFS00A6_LIFT_THRESH)
        {
          self->lift_frames++;
          if (self->lift_frames >= 2)
            {
              self->finger_present = FALSE;
              self->lift_frames = 0;
              vfs_log ("Finger lift CONFIRMED (patch_std=%.2f < %.1f)", patch_std, VFS00A6_LIFT_THRESH);
              fpi_image_device_report_finger_status (idev, FALSE);
            }
        }
      else
        {
          self->lift_frames = 0;
        }
    }

  return FALSE;
}

/* Generic callback that drains response on EP 0x81 and advances SSM */
static void
on_cmd_drain_ack_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  vfs_log ("on_cmd_drain_ack_cb: state=%d, len=%ld, err=%s",
           fpi_ssm_get_cur_state (transfer->ssm),
           (long) transfer->actual_length,
           error ? error->message : "none");

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  fpi_ssm_next_state (transfer->ssm);
}

/* Polling callback to trigger periodic sensor timeslot scan */
static gboolean
on_poll_timer (gpointer user_data)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (user_data);

  self->poll_timeout_id = 0;
  if (self->active)
    start_capture_loop (self);

  return G_SOURCE_REMOVE;
}

static void
on_ep82_read_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);

  vfs_log ("on_ep82_read_cb: len=%ld, err=%s", (long) transfer->actual_length, error ? error->message : "none");

  self->capture_buf_pos = 0;

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (transfer->actual_length > 0)
    {
      gsize to_copy = MIN ((gsize) transfer->actual_length, self->capture_buf_len);
      memcpy (self->capture_buf, transfer->buffer, to_copy);
      self->capture_buf_pos = to_copy;
    }

  fpi_ssm_next_state (transfer->ssm);
}

static void
on_flush_ep82_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  /* An empty endpoint naturally times out on flush; ignore error and proceed */
  if (error)
    g_error_free (error);

  fpi_ssm_next_state (transfer->ssm);
}

/* Capture SSM Callback */
static void
capture_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);
  FpiUsbTransfer *transfer;

  if (!self->active)
    {
      fpi_ssm_mark_failed (ssm, fpi_device_error_new (FP_DEVICE_ERROR_NOT_SUPPORTED));
      return;
    }

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case CAPTURE_FLUSH_EP82:
      /* Flush any leftover bulk packets on EP 0x82 */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_IN, 4096);
      fpi_usb_transfer_submit (transfer, 50, NULL,
                               on_flush_ep82_cb, NULL);
      break;

    case CAPTURE_SEND_CHUNK1:
      /* Send first half of timeslots (slices 0..14) wrapped in TLS Application Data */
      vfs00a6_submit_tls_cmd (dev, ssm,
                              vfs00a6_tls_encrypt_app_data (self->tls, vfs00a6_chunk1_cmd, VFS00A6_CHUNK1_CMD_LEN));
      break;

    case CAPTURE_RESP_CHUNK1:
      /* Read multi-packet response on EP 0x81 (up to 4096 bytes) */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 4096);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_cmd_drain_ack_cb, NULL);
      break;

    case CAPTURE_SEND_CHUNK2:
      /* Send second half of timeslots (slices 14..28) wrapped in TLS Application Data */
      vfs00a6_submit_tls_cmd (dev, ssm,
                              vfs00a6_tls_encrypt_app_data (self->tls, vfs00a6_chunk2_cmd, VFS00A6_CHUNK2_CMD_LEN));
      break;

    case CAPTURE_RESP_CHUNK2:
      /* Read response on EP 0x81 */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 1024);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_cmd_drain_ack_cb, NULL);
      break;

    case CAPTURE_READ_EP82:
      /* Read burst frames + header search offset window into capture buffer */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_IN, VFS00A6_CAPTURE_BUF_SIZE);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_ep82_read_cb, NULL);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
capture_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);
  FpImageDevice *idev = FP_IMAGE_DEVICE (self);

  vfs_log ("capture_complete: err=%s", error ? error->message : "none");

  self->capture_ssm = NULL;

  if (self->deactivating)
    {
      self->active = FALSE;
      self->deactivating = FALSE;
      g_clear_handle_id (&self->poll_timeout_id, g_source_remove);
      if (error)
        g_error_free (error);
      fpi_image_device_deactivate_complete (idev, NULL);
      return;
    }

  if (error)
    {
      if (g_error_matches (error, G_IO_ERROR, G_IO_ERROR_CANCELLED))
        {
          vfs_log ("capture_complete: Action cancelled by libfprint, stopping capture loop");
          self->active = FALSE;
          g_clear_handle_id (&self->poll_timeout_id, g_source_remove);
          g_error_free (error);
          return;
        }

      /* Transient bulk transfer timeout: log and retry in next polling cycle */
      if (g_error_matches (error, G_USB_DEVICE_ERROR, G_USB_DEVICE_ERROR_TIMED_OUT))
        {
          fp_dbg ("Transient USB transfer timeout during capture, retrying: %s", error->message);
          g_error_free (error);
        }
      else
        {
          /* Fatal hardware, protocol, disconnection, or permission error */
          fp_err ("Fatal USB transfer error during capture loop: %s", error->message);
          self->active = FALSE;
          g_clear_handle_id (&self->poll_timeout_id, g_source_remove);
          fpi_image_device_session_error (idev, error);
          return;
        }
    }
  else
    {
      vfs00a6_assemble_image (self);
    }

  /* Schedule next polling cycle only if still active and not deactivating */
  if (self->active && !self->deactivating && self->poll_timeout_id == 0)
    self->poll_timeout_id = g_timeout_add (VFS00A6_POLL_INTERVAL_MS, on_poll_timer, self);
}

static void
start_capture_loop (FpDeviceVfs00a6 *self)
{
  if (!self->active || self->capture_ssm)
    return;

  self->capture_ssm = fpi_ssm_new (FP_DEVICE (self), capture_run_state, CAPTURE_NUM_STATES);
  fpi_ssm_start (self->capture_ssm, capture_complete);
}

/* TLS Response Handlers */
static void
on_tls_server_hello_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (!vfs00a6_tls_parse_server_hello (self->tls, transfer->buffer, transfer->actual_length))
    {
      fpi_ssm_mark_failed (transfer->ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "Malformed TLS ServerHello"));
      return;
    }

  fp_dbg ("ServerHello transcript updated");
  fpi_ssm_next_state (transfer->ssm);
}

static void
on_tls_server_finish_cb (FpiUsbTransfer *transfer, FpDevice *dev, gpointer user_data, GError *error)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);

  if (error)
    {
      fpi_ssm_mark_failed (transfer->ssm, error);
      return;
    }

  if (!vfs00a6_tls_finalize_session (self->tls, transfer->buffer, transfer->actual_length))
    {
      fpi_ssm_mark_failed (transfer->ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_PROTO, "TLS ServerFinished verification failed"));
      return;
    }

  fp_dbg ("TLS 1.2 PSK Handshake finalized successfully");
  fpi_ssm_next_state (transfer->ssm);
}

/* Activation SSM */
static void
activate_run_state (FpiSsm *ssm, FpDevice *dev)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);
  FpiUsbTransfer *transfer;

  vfs_log ("activate_run_state: state=%d", fpi_ssm_get_cur_state (ssm));

  switch (fpi_ssm_get_cur_state (ssm))
    {
    case ACTIVATE_CMD_ROM_INFO:
      fp_dbg ("Checking RomInfo (command 0x01)");
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = TRUE;
      fpi_usb_transfer_fill_bulk_full (transfer, VFS00A6_EP_CMD_OUT,
                                       (guint8 *) cmd_rom_info, sizeof (cmd_rom_info), NULL);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS, NULL,
                               fpi_ssm_usb_transfer_cb, NULL);
      break;

    case ACTIVATE_RESP_ROM_INFO:
      /* Read RomInfo response on EP 0x81 */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 1024);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS, NULL,
                               on_cmd_drain_ack_cb, NULL);
      break;

    case ACTIVATE_TLS_CLIENT_HELLO:
      fp_dbg ("Initiating TLS 1.2 ClientHello over USB");
      g_clear_pointer (&self->tls, vfs00a6_tls_free);
      self->tls = vfs00a6_tls_new ();

      if (!vfs00a6_tls_has_credentials (self->tls))
        {
          fpi_ssm_mark_failed (ssm, fpi_device_error_new_msg (FP_DEVICE_ERROR_GENERAL,
                               "VFS00A6 pairing credentials missing from /var/lib/fprint/vfs00a6/"));
          return;
        }

      vfs00a6_submit_tls_cmd (dev, ssm, vfs00a6_tls_make_client_hello (self->tls));
      break;

    case ACTIVATE_TLS_SERVER_HELLO:
      /* Await ServerHello response on EP 0x81 */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 4096);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_tls_server_hello_cb, NULL);
      break;

    case ACTIVATE_TLS_CLIENT_FINISH:
      /* Send ClientKeyExchange + ChangeCipherSpec + Finished */
      vfs00a6_submit_tls_cmd (dev, ssm, vfs00a6_tls_make_client_finish (self->tls));
      break;

    case ACTIVATE_TLS_SERVER_FINISH:
      /* Await Server Finished on EP 0x81 */
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 1024);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_tls_server_finish_cb, NULL);
      break;

    case ACTIVATE_CMD_75:
      fp_dbg ("Transitioning sensor to operational state (0x75)");
      static const guint8 cmd_75[] = { 0x75 };
      vfs00a6_submit_tls_cmd (dev, ssm, vfs00a6_tls_encrypt_app_data (self->tls, cmd_75, sizeof (cmd_75)));
      break;

    case ACTIVATE_RESP_75:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 1024);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_cmd_drain_ack_cb, NULL);
      break;

    case ACTIVATE_CMD_01:
      fp_dbg ("Querying RomInfo over TLS (0x01)");
      static const guint8 cmd_01[] = { 0x01 };
      vfs00a6_submit_tls_cmd (dev, ssm, vfs00a6_tls_encrypt_app_data (self->tls, cmd_01, sizeof (cmd_01)));
      break;

    case ACTIVATE_RESP_01:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 1024);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_cmd_drain_ack_cb, NULL);
      break;

    case ACTIVATE_CMD_6F:
      fp_dbg ("Querying factory calibration bits over TLS (0x6f)");
      static const guint8 cmd_6f[] = { 0x6f, 0x00, 0x0e, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00 };
      vfs00a6_submit_tls_cmd (dev, ssm, vfs00a6_tls_encrypt_app_data (self->tls, cmd_6f, sizeof (cmd_6f)));
      break;

    case ACTIVATE_RESP_6F:
      transfer = fpi_usb_transfer_new (dev);
      transfer->ssm = ssm;
      transfer->short_is_error = FALSE;
      fpi_usb_transfer_fill_bulk (transfer, VFS00A6_EP_CMD_IN, 2048);
      fpi_usb_transfer_submit (transfer, VFS00A6_TIMEOUT_MS,
                               fpi_device_get_cancellable (dev),
                               on_cmd_drain_ack_cb, NULL);
      break;

    default:
      g_assert_not_reached ();
    }
}

static void
activate_complete (FpiSsm *ssm, FpDevice *dev, GError *error)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (dev);
  FpImageDevice *idev = FP_IMAGE_DEVICE (self);

  vfs_log ("activate_complete: err=%s", error ? error->message : "none");

  self->activate_ssm = NULL;

  if (self->deactivating)
    {
      self->active = FALSE;
      self->deactivating = FALSE;
      if (error)
        g_error_free (error);
      fpi_image_device_deactivate_complete (idev, NULL);
      return;
    }

  if (error)
    {
      fp_err ("Activation SSM failed: %s", error->message);
      fpi_image_device_activate_complete (idev, error);
      return;
    }

  fp_dbg ("Synaptics 138a:00a6 hardware initialization complete");
  fpi_image_device_activate_complete (idev, NULL);

  /* Begin continuous background polling loop */
  start_capture_loop (self);
}

static void
dev_open (FpImageDevice *idev)
{
  GError *error = NULL;
  GUsbDevice *usb_dev = fpi_device_get_usb_device (FP_DEVICE (idev));

  vfs_log ("Opening Synaptics 138a:00a6 device");

  /* Reset USB device to ensure clean firmware state across sessions */
  if (!g_usb_device_reset (usb_dev, &error))
    {
      vfs_log ("g_usb_device_reset: %s (proceeding)", error ? error->message : "none");
      g_clear_error (&error);
    }

  if (!g_usb_device_claim_interface (usb_dev, 0, 0, &error))
    {
      fp_err ("Failed to claim USB interface: %s", error->message);
      fpi_image_device_open_complete (idev, error);
      return;
    }

  vfs_log ("USB interface 0 claimed successfully");
  fpi_image_device_open_complete (idev, NULL);
}

static void
dev_close (FpImageDevice *idev)
{
  GError *error = NULL;
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (idev);
  GUsbDevice *usb_dev = fpi_device_get_usb_device (FP_DEVICE (idev));

  fp_dbg ("Closing Synaptics 138a:00a6 device");

  self->active = FALSE;
  g_clear_handle_id (&self->poll_timeout_id, g_source_remove);

  g_clear_pointer (&self->tls, vfs00a6_tls_free);
  g_clear_pointer (&self->tls_send_buf, g_byte_array_unref);
  g_clear_pointer (&self->capture_buf, g_free);

  g_usb_device_release_interface (usb_dev, 0, 0, &error);
  fpi_image_device_close_complete (idev, error);
}

static void
dev_activate (FpImageDevice *idev)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (idev);

  fp_dbg ("Activating Synaptics 138a:00a6 sensor for capture");
  self->active = TRUE;
  self->finger_present = FALSE;
  self->touch_frames = 0;
  self->lift_frames = 0;

  if (!self->capture_buf)
    {
      self->capture_buf_len = VFS00A6_CAPTURE_BUF_SIZE;
      self->capture_buf = g_malloc0 (self->capture_buf_len);
    }

  self->activate_ssm = fpi_ssm_new (FP_DEVICE (self), activate_run_state, ACTIVATE_NUM_STATES);
  fpi_ssm_start (self->activate_ssm, activate_complete);
}

static void
dev_deactivate (FpImageDevice *idev)
{
  FpDeviceVfs00a6 *self = FPI_DEVICE_VFS00A6 (idev);

  fp_dbg ("Deactivating Synaptics 138a:00a6 sensor");
  g_clear_handle_id (&self->poll_timeout_id, g_source_remove);
  self->finger_present = FALSE;
  self->touch_frames = 0;
  self->lift_frames = 0;

  if (self->activate_ssm)
    {
      self->deactivating = TRUE;
      /* activate_complete will handle the deactivate_complete call */
    }
  else if (self->capture_ssm)
    {
      self->deactivating = TRUE;
      /* capture_complete will handle the deactivate_complete call */
    }
  else
    {
      self->active = FALSE;
      fpi_image_device_deactivate_complete (idev, NULL);
    }
}

static void
fpi_device_vfs00a6_init (FpDeviceVfs00a6 *self)
{
  self->active = FALSE;
  self->deactivating = FALSE;
  self->finger_present = FALSE;
  self->touch_frames = 0;
  self->lift_frames = 0;
  self->activate_ssm = NULL;
  self->capture_ssm = NULL;
  self->tls = NULL;
  self->tls_send_buf = NULL;
  self->poll_timeout_id = 0;
  self->capture_buf = NULL;
  self->capture_buf_len = 0;
  self->capture_buf_pos = 0;
  memset (self->img_data, 0, sizeof (self->img_data));
  fpi_device_set_nr_enroll_stages (FP_DEVICE (self), 5);
}

static void
fpi_device_vfs00a6_class_init (FpDeviceVfs00a6Class *klass)
{
  FpDeviceClass *dev_class = FP_DEVICE_CLASS (klass);
  FpImageDeviceClass *img_class = FP_IMAGE_DEVICE_CLASS (klass);

  dev_class->id = "vfs00a6";
  dev_class->full_name = "Synaptics / Validity VFS00A6";
  dev_class->type = FP_DEVICE_TYPE_USB;
  dev_class->id_table = id_table;
  dev_class->scan_type = FP_SCAN_TYPE_PRESS;
  dev_class->nr_enroll_stages = 5;
  dev_class->temp_hot_seconds = -1;

  img_class->img_open = dev_open;
  img_class->img_close = dev_close;
  img_class->activate = dev_activate;
  img_class->deactivate = dev_deactivate;

  /* Bozorth3 minutiae matching score threshold */
  img_class->bz3_threshold = 8;

  img_class->img_width = VFS00A6_IMAGE_WIDTH;
  img_class->img_height = VFS00A6_IMAGE_HEIGHT;
}
