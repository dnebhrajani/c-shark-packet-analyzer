#ifndef CSHARK_PHASE3_H
#define CSHARK_PHASE3_H

#include "cshark_common.h"
#include <pcap.h>

/* Entry point for Phase 3 menu:
 * - devname: interface selected
 * - cb: pcap_handler (your packet_handler)
 * - user: user data passed to cb
 *
 * Returns:
 *  -1 : Ctrl+D / exit whole program
 *   0 : user cancelled / setup error -> return to main menu
 *   1 : filtered capture finished (e.g., Ctrl+C) and returned to menu
 */
int phase3_start_sniff_with_filter(const char *devname, pcap_handler cb, u_char *user);

#endif /* CSHARK_PHASE3_H */
