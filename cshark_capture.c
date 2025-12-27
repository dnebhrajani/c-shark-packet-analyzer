#define _POSIX_C_SOURCE 200809L
#include "cshark_capture.h"
#include "cshark_signals.h"
#include "cshark_store.h"    /* Phase 4 storage API (store_session_start, store_packet) */

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/* We keep a copy of the user's handler/arg so our wrapper can forward after storing. */
static pcap_handler cshark_user_handler = NULL;
static u_char *cshark_user_arg = NULL;

/* Per-sniff live packet counter: resets at the start of each sniff session and
 * is incremented for each captured packet in cshark_capture_wrapper().
 *
 * This is intentionally file-scoped; an accessor is provided below so other
 * modules can query the current live packet id without making other changes.
 */
static unsigned long live_pkt_counter = 0;

/* Accessor for other modules (optional usage). */
unsigned long cshark_capture_live_pktid(void) {
    return live_pkt_counter;
}

/* Internal wrapper that stores the packet then forwards to the user's handler */
static void cshark_capture_wrapper(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes)
{
    (void)user; /* we forward to stored handler/arg */

    /* increment per-session live counter (so live numbering starts at 1 each session) */
    ++live_pkt_counter;

    /* Phase 4: store the packet (ignore failures) */
    (void) store_packet(h, bytes);

    /* forward to user's handler if it exists */
    if (cshark_user_handler) {
        cshark_user_handler(cshark_user_arg, h, bytes);
    }
}

int cshark_capture_start(const char *devname,
                         const char *bpf_filter,
                         pcap_handler cb,
                         u_char *user)
{
  if (!devname || !cb) return 0;
  if (cshark_signals_exit_requested()) return -1;

  char errbuf[PCAP_ERRBUF_SIZE];
  int snaplen = 65535;
  int promisc = 1;
  int to_ms = 1000;

  pcap_t *handle = pcap_open_live(devname, snaplen, promisc, to_ms, errbuf);
  if (!handle) {
    fprintf(stderr, "pcap_open_live failed on %s: %s\n", devname, errbuf);
    return 0;
  }

  /* compile and set filter if requested */
  struct bpf_program prog;
  if (bpf_filter && bpf_filter[0] != '\0') {
    if (pcap_compile(handle, &prog, bpf_filter, 1, PCAP_NETMASK_UNKNOWN) == -1) {
      fprintf(stderr, "pcap_compile failed: %s\n", pcap_geterr(handle));
      pcap_close(handle);
      return 0;
    }
    if (pcap_setfilter(handle, &prog) == -1) {
      fprintf(stderr, "pcap_setfilter failed: %s\n", pcap_geterr(handle));
      pcap_freecode(&prog);
      pcap_close(handle);
      return 0;
    }
    pcap_freecode(&prog);
  }

  /* Start a new session store so only the current session is recorded. */
  store_session_start();

  /* reset live packet counter for this sniff session so live numbers start at 1 */
  live_pkt_counter = 0;

  /* remember user's handler/arg for the wrapper */
  cshark_user_handler = cb;
  cshark_user_arg = user;

  cshark_signals_set_pcap_handle(handle);
  cshark_signals_set_capture_running(1);
  /* Start stdin watcher so Ctrl+D can be detected during capture */
  cshark_signals_start_stdin_watcher();

  int dlt = pcap_datalink(handle);
  printf("[C-Shark] Opened device '%s' (DLT %d). Starting capture...\n", devname, dlt);

  /* Use our wrapper so packets get stored centrally before the user's cb runs */
  int res = pcap_loop(handle, -1, cshark_capture_wrapper, NULL);
  if (res == -1) {
    fprintf(stderr, "pcap_loop error: %s\n", pcap_geterr(handle));
  }

  /* cleanup */
  cshark_signals_set_capture_running(0);
  cshark_signals_set_pcap_handle(NULL);
  pcap_close(handle);

  /* Stop stdin watcher (it may be re-started later by other captures) */
  cshark_signals_stop_stdin_watcher();

  /* clear stored handler to avoid dangling pointer */
  cshark_user_handler = NULL;
  cshark_user_arg = NULL;

  /* If Ctrl+D was seen during capture, signal that to caller */
  if (cshark_signals_exit_requested()) return -1;
  return 1;
}