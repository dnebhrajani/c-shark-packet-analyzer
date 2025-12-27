/* cshark_globals.h - shared pcap handle for signal/stdin watchers */
#ifndef CSHARK_GLOBALS_H
#define CSHARK_GLOBALS_H

#include <pcap.h>

/* The currently active pcap handle, or NULL if none.
 * One (and only one) module in the program should define:
 *   pcap_t *global_handle = NULL;
 * Other modules should include this header to reference it.
 */
extern pcap_t *global_handle;

#endif /* CSHARK_GLOBALS_H */
