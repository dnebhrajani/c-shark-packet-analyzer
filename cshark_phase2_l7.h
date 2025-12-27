#ifndef CSHARK_PHASE2_L7_H
#define CSHARK_PHASE2_L7_H

/* L7 header: depends on cshark_phase2.h for pcap typedefs */
#include "cshark_phase2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Decode application layer (identify protocol by port) and print the
 * first up-to-64 bytes of payload as combined hex + ASCII dump.
 *
 * Caller: pass the same (h, bytes, packet_id) used for L2/L3/L4 modules.
 */
void l7_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id);

#ifdef __cplusplus
}
#endif

#endif /* CSHARK_PHASE2_L7_H */
