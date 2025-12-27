#ifndef CSHARK_CAPTURE_H
#define CSHARK_CAPTURE_H

#include "cshark_common.h"
#include <pcap.h>

/* Start a capture on devname with optional BPF filter.
 * cb is the pcap_handler (packet callback) and user is passed to it.
 *
 * Returns:
 *   1 : capture ran and ended normally (e.g., Ctrl+C break)
 *   0 : error / failed to open or set filter
 *  -1 : exit requested (Ctrl+D) before/during capture
 */
int cshark_capture_start(const char *devname,
                         const char *bpf_filter,
                         pcap_handler cb,
                         u_char *user);

unsigned long cshark_capture_live_pktid(void);

#endif /* CSHARK_CAPTURE_H */
