#define _POSIX_C_SOURCE 200809L
#include "cshark_phase3.h"
#include "cshark_signals.h"
#include "cshark_capture.h"
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* Map selection to BPF string */
static const char *filter_for_choice(int choice) {
  switch (choice) {
  case 1: return "tcp port 80";                /* HTTP */
  case 2: return "tcp port 443";               /* HTTPS */
  case 3: return "port 53";                    /* DNS (tcp or udp port 53) */
  case 4: return "arp";                        /* ARP */
  case 5: return "tcp";                        /* TCP */
  case 6: return "udp";                        /* UDP */
  default: return NULL;
  }
}

int phase3_start_sniff_with_filter(const char *devname, pcap_handler cb, u_char *user) {
  if (!devname || !cb) return 0;

  while (1) {
    printf("\n[Phase 3] Start Sniffing (With Filters)\n");
    printf("-----------------------------------------\n");
    printf("Select a filter to apply:\n");
    printf("1. HTTP\n");
    printf("2. HTTPS\n");
    printf("3. DNS\n");
    printf("4. ARP\n");
    printf("5. TCP\n");
    printf("6. UDP\n");
    printf("Select option (1-6): ");

    char line[128];
    int sf = cshark_signals_safe_fgets(line, sizeof(line));
    if (sf == 0) {
      /* Ctrl+D -> request global exit */
      return -1;
    } else if (sf == -2) {
      /* Ctrl+C -> cancel and go back to menu */
      printf("\n[Phase 3] Cancelled (Ctrl+C). Returning to main menu.\n");
      return 0;
    } else if (sf != 1) {
      printf("Input error. Returning to main menu.\n");
      return 0;
    }

    int choice = atoi(line);
    const char *bpf = filter_for_choice(choice);
    if (!bpf) {
      printf("Invalid selection. Try again.\n");
      continue;
    }

    printf("[Phase 3] Using filter: %s\n", bpf);
    int r = cshark_capture_start(devname, bpf, cb, user);
    if (r == -1) {
      /* Ctrl+D requested during capture — bubble up as program exit */
      return -1;
    } else if (r == 0) {
      /* Error setting up capture / filter */
      printf("[Phase 3] Failed to start capture with filter.\n");
      return 0;
    } else {
      /* r == 1: capture ended (Ctrl+C), back to phase3 menu or main menu per your flow */
      return 1;
    }
  }
}
