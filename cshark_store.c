#define _POSIX_C_SOURCE 200809L

#include "cshark_store.h"
#include <stdlib.h>
#include <string.h>
#include <stdio.h>
#include <pthread.h>

/* We call the decoders provided by Phase 2 modules to print stored packets.
 * Ensure these headers are available in your build.
 */
#include "cshark_phase2.h"
#include "cshark_phase2_l3.h"
#include "cshark_phase2_l4.h"
#include "cshark_phase2_l7.h"

/* Stored packet representation */
struct stored_packet {
  struct pcap_pkthdr hdr;
  u_char *data;    /* length = hdr.caplen */
};

static struct stored_packet **packets = NULL; /* array of pointers, length MAX_PACKETS */
static size_t pkt_count = 0;
static pthread_mutex_t store_lock = PTHREAD_MUTEX_INITIALIZER;

/* Helper: free everything and reset */
void store_session_free(void) {
  pthread_mutex_lock(&store_lock);
  if (packets) {
    for (size_t i = 0; i < pkt_count; ++i) {
      if (packets[i]) {
	free(packets[i]->data);
	free(packets[i]);
      }
    }
    free(packets);
    packets = NULL;
  }
  pkt_count = 0;
  pthread_mutex_unlock(&store_lock);
}

/* Start a fresh session; frees previous session if any. */
void store_session_start(void) {
  store_session_free();
  pthread_mutex_lock(&store_lock);
  packets = (struct stored_packet **)calloc(MAX_PACKETS, sizeof(struct stored_packet *));
  if (!packets) {
    /* allocation failed: leave packets as NULL to indicate disabled store */
    pkt_count = 0;
  } else {
    pkt_count = 0;
  }
  pthread_mutex_unlock(&store_lock);
}

/* Store one packet (called from packet handler). */
int store_packet(const struct pcap_pkthdr *h, const u_char *bytes) {
  if (!h || !bytes) return -1;

  pthread_mutex_lock(&store_lock);
  if (!packets) {
    /* store not initialized */
    pthread_mutex_unlock(&store_lock);
    return -1;
  }

  /* If full, drop the oldest (shift left) to keep only last MAX_PACKETS */
  if (pkt_count >= (size_t)MAX_PACKETS) {
    /* free packets[0] and shift */
    if (packets[0]) {
      free(packets[0]->data);
      free(packets[0]);
    }
    memmove(&packets[0], &packets[1], sizeof(struct stored_packet *) * (MAX_PACKETS - 1));
    packets[MAX_PACKETS - 1] = NULL;
    pkt_count = MAX_PACKETS - 1;
  }

  struct stored_packet *p = (struct stored_packet *)malloc(sizeof(struct stored_packet));
  if (!p) {
    pthread_mutex_unlock(&store_lock);
    return -1;
  }
  /* copy header */
  memcpy(&p->hdr, h, sizeof(struct pcap_pkthdr));
  /* copy packet bytes */
  p->data = (u_char *)malloc(h->caplen);
  if (!p->data) {
    free(p);
    pthread_mutex_unlock(&store_lock);
    return -1;
  }
  memcpy(p->data, bytes, h->caplen);

  packets[pkt_count++] = p;
  pthread_mutex_unlock(&store_lock);
  return 0;
}

/* Return packet count */
size_t store_packet_count(void) {
  pthread_mutex_lock(&store_lock);
  size_t c = pkt_count;
  pthread_mutex_unlock(&store_lock);
  return c;
}

/* Inspect last session: print stored packets using the same decoders as live output.
 * Returns 1 if session exists and was printed; 0 if no session available.
 */
int inspect_last_session(void) {
  pthread_mutex_lock(&store_lock);
  if (!packets || pkt_count == 0) {
    pthread_mutex_unlock(&store_lock);
    printf("[C-Shark] No previous session captured. Run a sniffing session first.\n");
    return 0;
  }

  /* Make a local copy of pointers so we can unlock while printing (printing may call pcap-related code
   * or time formatting; to avoid holding the lock during long prints).
   */
  size_t local_count = pkt_count;
  struct stored_packet **local_arr = (struct stored_packet **)malloc(sizeof(struct stored_packet *) * local_count);
  if (!local_arr) {
    pthread_mutex_unlock(&store_lock);
    fprintf(stderr, "[C-Shark] inspect_last_session: memory error\n");
    return 0;
  }
  for (size_t i = 0; i < local_count; ++i) local_arr[i] = packets[i];
  pthread_mutex_unlock(&store_lock);

  for (size_t i = 0; i < local_count; ++i) {
    struct pcap_pkthdr *h = &local_arr[i]->hdr;
    const u_char *bytes = local_arr[i]->data;

    printf("-----------------------------------------\n");
    printf("Stored Packet #%zu | Timestamp: %ld.%06ld | Length: %u bytes\n",
	   i + 1, (long)h->ts.tv_sec, (long)h->ts.tv_usec, (unsigned)h->caplen);

    /* Call the same decoders used in live capture so output matches */
    l2_decode_and_print(h, bytes, (unsigned long)(i + 1));
    l3_decode_and_print(h, bytes, (unsigned long)(i + 1));
    l4_decode_and_print(h, bytes, (unsigned long)(i + 1));
    l7_decode_and_print(h, bytes, (unsigned long)(i + 1));

    fflush(stdout);
  }

  free(local_arr);
  return 1;
}

/* Add these near the end of cshark_store.c (after existing functions) */

const struct pcap_pkthdr *store_peek_hdr(size_t idx) {
  pthread_mutex_lock(&store_lock);
  if (!packets || idx >= pkt_count) {
    pthread_mutex_unlock(&store_lock);
    return NULL;
  }
  const struct pcap_pkthdr *hdr = &packets[idx]->hdr;
  pthread_mutex_unlock(&store_lock);
  return hdr;
}

const u_char *store_peek_data(size_t idx) {
  pthread_mutex_lock(&store_lock);
  if (!packets || idx >= pkt_count) {
    pthread_mutex_unlock(&store_lock);
    return NULL;
  }
  const u_char *data = packets[idx]->data;
  pthread_mutex_unlock(&store_lock);
  return data;
}
