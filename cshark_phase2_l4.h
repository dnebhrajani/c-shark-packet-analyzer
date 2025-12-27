#ifndef CSHARK_PHASE2_L4_H
#define CSHARK_PHASE2_L4_H

/* Pull in the Phase2 base header which already includes pcap and
 * provides safe typedefs for u_char/u_int on macOS.
 */
#include "cshark_phase2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Decode & print L4 info (TCP, UDP) for a packet. Caller passes full frame. */
void l4_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id);

#ifdef __cplusplus
}
#endif

#endif /* CSHARK_PHASE2_L4_H */
