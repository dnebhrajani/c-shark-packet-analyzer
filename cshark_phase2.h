#ifndef CSHARK_PHASE2_H
#define CSHARK_PHASE2_H

/* Ensure common shorthand types exist before including pcap headers.
 * This prevents "unknown type name 'u_int'" on macOS SDK headers.
 */
#include <sys/types.h>
#include <stdint.h>
#include <stddef.h>

#include "cshark_common.h"
#include <pcap.h>

/* Ethernet header definitions */
#include <net/ethernet.h>
#include <arpa/inet.h>

#ifdef __cplusplus
extern "C" {
#endif

/* Phase-2 Layer 2 function:
 * Print Ethernet L2 fields for packet `packet_id` (packet numbering done by caller).
 * The caller (your packet_handler) should already print the Packet header line
 * ( Packet #N | Timestamp: ... | Length: ... ), then call this function to
 * append L2 info.
 */
void l2_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id);

#ifdef __cplusplus
}
#endif

#endif /* CSHARK_PHASE2_H */
