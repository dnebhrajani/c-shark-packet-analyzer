#ifndef CSHARK_STORE_H
#define CSHARK_STORE_H

#define MAX_PACKETS 10000

#include "cshark_common.h"
#include <pcap.h>

/* Start a new session: free any previous session storage and prepare for a fresh one.
 * Must be called before beginning a sniffing session whose packets you want stored.
 */
void store_session_start(void);

/* Free any memory associated with the last session (safe to call multiple times). */
void store_session_free(void);

/* Called from your pcap packet handler to store the captured packet.
 * Returns 0 on success, -1 on failure (e.g., store not initialized).
 */
int store_packet(const struct pcap_pkthdr *h, const u_char *bytes);

/* Print the last saved session (calls your L2/L3/L4/L7 decoders so format matches live view).
 * Returns 1 if a session exists and was printed, 0 if no session exists.
 */
int inspect_last_session(void);

/* Return number of stored packets in the current session. */
size_t store_packet_count(void);


/* ------------------------------------------------------------------
 * New: read-only accessors so other modules can peek at stored packets
 * without copying them. Returned pointers point into the store memory;
 * they remain valid until store_session_free() is called.
 *
 * If the index is out of range or store uninitialized, NULL is returned.
 * ------------------------------------------------------------------ */

/* Return pointer to packet header for stored packet at index (0-based). */
const struct pcap_pkthdr *store_peek_hdr(size_t idx);

/* Return pointer to packet bytes for stored packet at index (0-based). */
const u_char *store_peek_data(size_t idx);

#endif /* CSHARK_STORE_H */
