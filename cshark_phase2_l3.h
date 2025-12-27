#ifndef CSHARK_PHASE2_L3_H
#define CSHARK_PHASE2_L3_H

/* Reuse the typedefs and pcap include from your existing phase-2 header.
 * This header intentionally includes the Phase-2 header (which already ensures
 * u_char/u_int typedefs and includes <pcap.h>).
 */
#include "cshark_phase2.h"

#ifdef __cplusplus
extern "C" {
#endif

/* Decode & print L3 info (IPv4, IPv6, ARP).
 * Caller must pass the full frame pointer `bytes` and its pcap header `h`.
 * packet_id is only for printing the packet number if desired.
 */
void l3_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id);

#ifdef __cplusplus
}
#endif

#endif /* CSHARK_PHASE2_L3_H */
