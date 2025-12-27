#ifndef CSHARK_SIGNALS_H
#define CSHARK_SIGNALS_H

#include "cshark_common.h"
#include <pcap.h>
#include <stddef.h>

/* Initialize SIGINT handler (idempotent). Call once at program start. */
void cshark_init_signals(void);

/* Start/stop the stdin-watcher thread (detects EOF while capture running). */
int  cshark_signals_start_stdin_watcher(void); /* returns 1 on started, 0 if already running, -1 on error */
void cshark_signals_stop_stdin_watcher(void);

/* Register/unregister the active pcap handle so the signal handler can break loops. */
void cshark_signals_set_pcap_handle(pcap_t *h);

/* Mark capture running/not-running (used by capture wrapper) */
void cshark_signals_set_capture_running(int running);

/* Query whether Ctrl+D exit has been requested (EOF on stdin) */
int cshark_signals_exit_requested(void);

/* A safe fgets replacement that is interrupt-aware:
 * Returns: 1 => success (buffer filled, nul-terminated)
 *          0 => EOF (Ctrl+D)
 *         -2 => interrupted by signal (Ctrl+C)
 *         -1 => other error
 */
int cshark_signals_safe_fgets(char *buf, size_t size);

#endif /* CSHARK_SIGNALS_H */
