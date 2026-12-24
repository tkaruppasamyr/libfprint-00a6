/*
 * Standalone C Diagnostic Tool for Synaptics 138a:00a6 (Windsor)
 * Mirror of Python live_check_00a6 for step-by-step protocol debugging.
 */

#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <libusb-1.0/libusb.h>

#include "../libfprint/drivers/vfs00a6_blobs.h"
#include "../libfprint/drivers/vfs00a6_tls.h"

#define VID 0x138a
#define PID 0x00a6

#define EP_OUT 0x01
#define EP_IN  0x81
#define EP_82  0x82

static void
print_hex (const char *prefix, const unsigned char *buf, int len)
{
  printf ("%s (%d bytes): ", prefix, len);
  for (int i = 0; i < len; i++)
    printf ("%02x ", buf[i]);
  printf ("\n");
}

static int
usb_cmd (libusb_device_handle *handle, const unsigned char *cmd, int cmd_len, unsigned char *resp, int max_resp_len)
{
  int total_written = 0;
  while (total_written < cmd_len)
    {
      int transferred = 0;
      int to_write = cmd_len - total_written;
      int rc = libusb_bulk_transfer (handle, EP_OUT, (unsigned char *) cmd + total_written, to_write, &transferred, 3000);
      if (rc != 0)
        {
          printf ("  [!] EP 0x01 write failed: %s (%d), written %d / %d bytes\n",
                  libusb_error_name (rc), rc, total_written, cmd_len);
          return rc;
        }
      if (transferred <= 0)
        break;
      total_written += transferred;
    }

  int total_read = 0;
  while (total_read < max_resp_len)
    {
      int transferred = 0;
      int to_read = max_resp_len - total_read;
      if (to_read > 4096)
        to_read = 4096;
      int rc = libusb_bulk_transfer (handle, EP_IN, resp + total_read, to_read, &transferred, 3000);
      if (rc != 0)
        break;
      if (transferred <= 0)
        break;
      total_read += transferred;
      if (transferred < 64)
        break;
    }

  if (cmd_len > 100)
    printf ("      [DEBUG] EP 0x01 wrote %d / %d bytes, read %d bytes from EP 0x81\n",
            total_written, cmd_len, total_read);

  return total_read;
}

int
main (int argc, char **argv)
{
  libusb_context *ctx = NULL;
  libusb_device_handle *handle = NULL;
  unsigned char buf[8192];
  int rc, len;

  printf ("=======================================================\n");
  printf (" Synaptics 138a:00a6 C Diagnostic & Protocol Debugger\n");
  printf ("=======================================================\n");

  rc = libusb_init (&ctx);
  if (rc < 0)
    {
      printf ("Failed to initialize libusb: %s\n", libusb_error_name (rc));
      return 1;
    }

  handle = libusb_open_device_with_vid_pid (ctx, VID, PID);
  if (!handle)
    {
      printf ("Failed to open device 138a:00a6. Run with sudo!\n");
      libusb_exit (ctx);
      return 1;
    }

  printf ("[1/6] Claiming USB interface 0...\n");
  libusb_detach_kernel_driver (handle, 0);
  rc = libusb_claim_interface (handle, 0);
  if (rc < 0)
    {
      printf ("Failed to claim interface 0: %s\n", libusb_error_name (rc));
      libusb_close (handle);
      libusb_exit (ctx);
      return 1;
    }
  printf ("      Interface 0 claimed successfully!\n");

  libusb_reset_device (handle);
  usleep (200000);
  libusb_claim_interface (handle, 0);

  libusb_clear_halt (handle, EP_OUT);
  libusb_clear_halt (handle, EP_IN);
  libusb_clear_halt (handle, EP_82);

  /* Flush EP 0x82 */
  int drained = 0;
  while (1)
    {
      int act = 0;
      rc = libusb_bulk_transfer (handle, EP_82, buf, sizeof (buf), &act, 50);
      if (rc != 0 || act <= 0)
        break;
      drained += act;
    }
  if (drained > 0)
    printf ("      Flushed %d leftover bytes from EP 0x82\n", drained);

  /* Step 1: RomInfo command 0x01 */
  printf ("[2/6] Sending RomInfo command (0x01)...\n");
  const unsigned char cmd_01[] = { 0x01 };
  len = usb_cmd (handle, cmd_01, sizeof (cmd_01), buf, sizeof (buf));
  if (len > 0)
    print_hex ("      RomInfo Response", buf, len);

  /* Step 2: Check status */
  if (len >= 2 && buf[0] == 0x04 && buf[1] == 0x04)
    {
      printf ("      Status 0404: Device is already in fwext mode, ready for TLS!\n");
    }
  else
    {
      printf ("      Sending initial ROM sequence (0x19, 0x4302, init_hardcoded)...\n");
      const unsigned char cmd_19[] = { 0x19 };
      len = usb_cmd (handle, cmd_19, sizeof (cmd_19), buf, sizeof (buf));

      const unsigned char cmd_4302[] = { 0x43, 0x02 };
      len = usb_cmd (handle, cmd_4302, sizeof (cmd_4302), buf, sizeof (buf));

      len = usb_cmd (handle, vfs00a6_init_hardcoded, VFS00A6_INIT_HARDCODED_LEN, buf, sizeof (buf));
      print_hex ("      init_hardcoded response", buf, len);
    }

  /* Step 3: TLS 1.2 Handshake */
  printf ("[3/6] Starting TLS 1.2 Handshake...\n");
  Vfs00a6Tls *tls = vfs00a6_tls_new ();
  GByteArray *ch = vfs00a6_tls_make_client_hello (tls);

  len = usb_cmd (handle, ch->data, ch->len, buf, sizeof (buf));
  g_byte_array_unref (ch);

  if (len > 0)
    {
      print_hex ("      ServerHello response", buf, len);
      vfs00a6_tls_parse_server_hello (tls, buf, len);

      int act = 0;
      unsigned char buf2[4096];
      rc = libusb_bulk_transfer (handle, EP_IN, buf2, sizeof (buf2), &act, 500);
      if (rc == 0 && act > 0)
        print_hex ("      ServerHello Part 2", buf2, act);

      GByteArray *fin = vfs00a6_tls_make_client_finish (tls);
      print_hex ("      ClientFinish packet", fin->data, fin->len);
      len = usb_cmd (handle, fin->data, fin->len, buf, sizeof (buf));
      g_byte_array_unref (fin);

      if (len > 0)
        {
          print_hex ("      ServerFinish response", buf, len);
          vfs00a6_tls_finalize_session (tls, buf, len);
          printf ("      TLS 1.2 PSK Handshake successfully established!\n");
        }
    }

  /* Send command 0x75 (identify_sensor) to transition firmware into operational state */
  printf ("[3.5/6] Transitioning sensor to operational state (cmd 0x75)...\n");
  static const unsigned char cmd_75[] = { 0x75 };
  GByteArray *enc_75 = vfs00a6_tls_encrypt_app_data (tls, cmd_75, sizeof (cmd_75));
  len = usb_cmd (handle, enc_75->data, enc_75->len, buf, sizeof (buf));
  g_byte_array_unref (enc_75);
  if (len > 0)
    print_hex ("      Cmd 0x75 response", buf, len);

  /* Step 4: Timeslot Capture */
  printf ("[4/6] Sending Timeslot Capture Command (split 0..14 and 14..28)...\n");
  GByteArray *enc1 = vfs00a6_tls_encrypt_app_data (tls, vfs00a6_chunk1_cmd_fixed, VFS00A6_CHUNK1_CMD_FIXED_LEN);
  len = usb_cmd (handle, enc1->data, enc1->len, buf, sizeof (buf));
  g_byte_array_unref (enc1);
  if (len > 0)
    print_hex ("      Chunk 1 response", buf, len);

  GByteArray *enc2 = vfs00a6_tls_encrypt_app_data (tls, vfs00a6_chunk2_cmd_fixed, VFS00A6_CHUNK2_CMD_FIXED_LEN);
  len = usb_cmd (handle, enc2->data, enc2->len, buf, sizeof (buf));
  g_byte_array_unref (enc2);
  if (len > 0)
    print_hex ("      Chunk 2 response", buf, len);

  /* Step 5: Read raw frames from EP 0x82 */
  printf ("[5/6] Reading capacitive frame burst on EP 0x82 (1 MB buffer)...\n");
  int frame_buf_size = 39 * 120 * 224;
  unsigned char *frames = malloc (frame_buf_size);
  int total_read = 0;

  while (total_read < frame_buf_size)
    {
      int transferred = 0;
      int to_read = (frame_buf_size - total_read) > 32768 ? 32768 : (frame_buf_size - total_read);
      rc = libusb_bulk_transfer (handle, EP_82, frames + total_read, to_read, &transferred, 4000);
      if (rc != 0)
        {
          printf ("      EP 0x82 transfer status: %s (%d), transferred %d bytes\n",
                  libusb_error_name (rc), rc, transferred);
          break;
        }
      if (transferred <= 0)
        break;
      total_read += transferred;
    }

  printf ("      Read %d / %d bytes from EP 0x82!\n", total_read, frame_buf_size);

  /* Step 6: Save PGM image */
  if (total_read >= 2 * 120 * 224)
    {
      printf ("[6/6] Reconstructing 120x223 PGM image from frame 1...\n");
      FILE *fp = fopen ("/tmp/test_00a6_live.pgm", "wb");
      if (fp)
        {
          fprintf (fp, "P5\n120 223\n255\n");
          /* Skip 120-byte row 0 header */
          fwrite (frames + (120 * 224) + 120, 1, 120 * 223, fp);
          fclose (fp);
          printf ("      SUCCESS! Saved live capacitive fingerprint frame to /tmp/test_00a6_live.pgm\n");
        }
    }

  free (frames);
  vfs00a6_tls_free (tls);
  libusb_release_interface (handle, 0);
  libusb_close (handle);
  libusb_exit (ctx);

  printf ("\n=======================================================\n");
  printf (" Diagnostic test complete!\n");
  printf ("=======================================================\n");

  return 0;
}
