#define _POSIX_C_SOURCE 200809L

/* Standard headers */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <signal.h>
#include <time.h>
#include <unistd.h>
#include <sys/types.h>
#include <stdint.h>
#include <pthread.h>
#include <errno.h>
#include <fcntl.h>
#include <sys/select.h>

#include "cshark_common.h"
/* libpcap */
#include <pcap.h>

/* Phase-2 header (L2 decoding) */
#include "cshark_phase2.h"
#include "cshark_phase2_l3.h"
#include "cshark_phase2_l4.h"
#include "cshark_phase2_l7.h"
#include "cshark_phase3.h"

/* New central modules for signals & capture */
#include "cshark_signals.h"
#include "cshark_capture.h"
#include "cshark_store.h"    /* Phase 4: inspect_last_session() */
#include "cshark_inspect.h"

/* Globals */

/* Forward declarations */
int choose_interface(char **out_name);
int start_sniff_all(const char *devname);

/* print first `show` bytes (max 16) of data in hex */
void print_hex_snippet(const u_char *data, size_t len, size_t show) {
  size_t i;
  if (show > len) show = len;
  for (i = 0; i < show; ++i) {
    printf("%02X ", data[i]);
  }
  if (show < 16) {
    for (i = show; i < 16; ++i) printf("   ");
  }
  printf("\n");
}

/* pcap callback: prints header then delegates to L2 printer */
void packet_handler(u_char *user, const struct pcap_pkthdr *h, const u_char *bytes) {
  (void)user;

  /* use the centralized live packet id (reset per sniff by cshark_capture_start) */
  unsigned long packet_id = cshark_capture_live_pktid();

  printf("-----------------------------------------\n");
  /* Print epoch seconds + microseconds to match spec example */
  printf("Packet #%lu | Timestamp: %ld.%06ld | Length: %u bytes\n",
     packet_id, (long)h->ts.tv_sec, (long)h->ts.tv_usec, (unsigned)h->caplen);

  /* Delegate Layer-2/3/4/7 decoding/printing */
  l2_decode_and_print(h, bytes, packet_id);
  l3_decode_and_print(h, bytes, packet_id);
  l4_decode_and_print(h, bytes, packet_id);
  l7_decode_and_print(h, bytes, packet_id);

  fflush(stdout);
}


/* start capture on devname; blocks until pcap_breakloop or error
 * This is implemented using the centralized capture helper.
 */
int start_sniff_all(const char *devname) {
  /* Reset nothing here; centralized modules manage exit flags and watchers. */
  /* start capture with no filter (NULL) */
  int r = cshark_capture_start(devname, NULL, packet_handler, NULL);
  if (r == -1) {
    /* Ctrl+D requested during capture (global exit) */
    return -1;
  }
  return (r == 1) ? 0 : -1; /* return 0 for normal, -1 for error/exit (caller inspects signals_exit_requested) */
}

/* device selection UI */
int choose_interface(char **out_name) {
  pcap_if_t *alldevs;
  char errbuf[PCAP_ERRBUF_SIZE];
  if (pcap_findalldevs(&alldevs, errbuf) == -1) {
    fprintf(stderr, "Error finding devices: %s\n", errbuf);
    return -1;
  }

  printf("[C-Shark] The Command-Line Packet Predator\n");
  printf("==============================================\n");
  printf("[C-Shark] Searching for available interfaces... Found!\n\n");

  pcap_if_t *d;
  int idx = 0;
  for (d = alldevs; d != NULL; d = d->next) {
    idx++;
    printf("%2d. %s", idx, d->name);
    if (d->description) printf(" - %s", d->description);
    printf("\n");
  }
  if (idx == 0) {
    printf("No interfaces found.\n");
    pcap_freealldevs(alldevs);
    return -1;
  }

  printf("\nSelect an interface to sniff (1-%d): ", idx);
  char line[128];
  int sf = cshark_signals_safe_fgets(line, sizeof(line));
  if (sf == 0) { /* Ctrl+D at selection -> exit */
    pcap_freealldevs(alldevs);
    return 0;
  } else if (sf == -2) {
    /* Ctrl+C at selection -> treat as cancel (prompt again) */
    pcap_freealldevs(alldevs);
    return -2;
  } else if (sf != 1) {
    pcap_freealldevs(alldevs);
    return -2;
  }

  int choice = atoi(line);
  if (choice < 1 || choice > idx) {
    printf("Invalid selection.\n");
    pcap_freealldevs(alldevs);
    return -2;
  }

  int cur = 0;
  for (d = alldevs; d != NULL; d = d->next) {
    cur++;
    if (cur == choice) {
      *out_name = strdup(d->name);
      break;
    }
  }

  pcap_freealldevs(alldevs);
  return 1;
}

/* ---------- main: minimal changes; uses centralized signals/capture ---------- */
int main(void) {
  /* initialize centralized signal handling (SIGINT) */
  cshark_init_signals();

  while (1) {
    char *devname = NULL;
    int r = choose_interface(&devname);
    if (r == 0) { /* user pressed Ctrl+D at selection */
      printf("\n[CTRL+D] Exiting C-Shark. Bye.\n");
      return 0;
    }
    if (r < 0) {
      continue;
    }

    while (1) {
      printf("\n[C-Shark] Interface '%s' selected. What's next?\n\n", devname);
      printf("1. Start Sniffing (All Packets)\n");
      printf("2. Start Sniffing (With Filters)\n");
      printf("3. Inspect Last Session\n");
      printf("4. Exit C-Shark\n");
      printf("\nSelect option (1-4): ");

      char line[128];
      int sf = cshark_signals_safe_fgets(line, sizeof(line));
      if (sf == 0) { /* Ctrl+D in menu -> exit immediately */
        printf("\n[CTRL+D] Exiting C-Shark. Bye.\n");
        free(devname);
        return 0;
      } else if (sf == -2) {
        /* Ctrl+C in menu: redisplay menu */
        printf("\n");
        continue;
      } else if (sf != 1) {
        printf("Input error. Returning to top.\n");
        break;
      }

      int opt = atoi(line);
      if (opt == 1) {
        printf("[C-Shark] Starting sniffing (All Packets). Press Ctrl+C to stop capture and return to menu.\n");
        start_sniff_all(devname);
        if (cshark_signals_exit_requested()) {
          /* Ctrl+D was pressed during capture -> exit program */
          printf("\n[CTRL+D] Exiting C-Shark. Bye.\n");
          free(devname);
          return 0;
        }
        /* otherwise capture ended; go back to menu */
      }
      else if (opt == 2) {
        /* Start Sniffing (With Filters) - Phase 3 */
        int ph3 = phase3_start_sniff_with_filter(devname, packet_handler, NULL);
        if (ph3 == -1) {
          /* Ctrl+D received inside Phase-3 menu -> exit whole program */
          printf("\n[CTRL+D] Exiting C-Shark. Bye.\n");
          free(devname);
          return 0;
        }
        else if (ph3 == 0) {
          /* User cancelled or an error occurred when opening/setting filter.
             Return to the main menu and allow user to choose again. */
        }
        else {
          /* ph3 == 1 : filtered capture finished (user pressed Ctrl+C) and returned to menu */
        }
      }
      else if (opt == 3) {
	/* Inspect Last Session (Phase 5 interactive inspector).
	 * cshark_inspect_menu returns:
	 *   1  : inspected and returned to menu normally
	 *   0  : no session available (message printed)
	 *  -1  : global exit requested (Ctrl+D)
	 */
	int rc = cshark_inspect_menu();
	if (rc == -1) {
	  /* Ctrl+D requested inside the inspect UI -> exit whole program */
	  printf("\n[CTRL+D] Exiting C-Shark. Bye.\n");
	  free(devname);
	  return 0;
	}
	/* rc == 0 or rc == 1 -> just return to main menu */
      }


      else if (opt == 4) {
        printf("[C-Shark] Exiting. Bye.\n");
        free(devname);
        return 0;
      }
      else {
        printf("Invalid option. Try again.\n");
      }
    }
  }

  return 0;
}