#define _POSIX_C_SOURCE 200809L
#include "cshark_signals.h"
#include <signal.h>
#include <pthread.h>
#include <unistd.h>
#include <stdio.h>
#include <errno.h>
#include <string.h>
#include <stdlib.h>

/* Internal state */
static volatile sig_atomic_t g_exit_requested = 0;
static volatile sig_atomic_t g_capture_running = 0;
static pcap_t *g_pcap_handle = NULL;

static pthread_t g_stdin_thread = 0;
static pthread_mutex_t g_lock = PTHREAD_MUTEX_INITIALIZER;

/* SIGINT handler: break pcap loop (if running) and write newline */
static void cshark_sigint_handler(int sig) {
  (void)sig;
  if (g_capture_running && g_pcap_handle) {
    /* pcap_breakloop is not async-signal-safe everywhere, but on most platforms it's ok.
       We also mark capture_running=0 so other code sees it. */
    pcap_breakloop(g_pcap_handle);
  }
  const char nl = '\n';
  (void)write(STDOUT_FILENO, &nl, 1);
}

/* stdin watcher thread: reads stdin to detect EOF (Ctrl+D). Only used while capturing. */
static void *stdin_watcher(void *arg) {
  (void)arg;
  char buf;
  /* make thread cancellable */
  pthread_setcancelstate(PTHREAD_CANCEL_ENABLE, NULL);
  pthread_setcanceltype(PTHREAD_CANCEL_DEFERRED, NULL);

  for (;;) {
    ssize_t r = read(STDIN_FILENO, &buf, 1);
    if (r == 0) {
      /* EOF (Ctrl+D) */
      g_exit_requested = 1;
      if (g_capture_running && g_pcap_handle) {
	pcap_breakloop(g_pcap_handle);
      }
      break;
    } else if (r > 0) {
      /* consume keyboard input while capturing; ignore */
      continue;
    } else {
      if (errno == EINTR) {
	continue;
      } else {
	/* unexpected error — exit thread */
	break;
      }
    }
  }
  return NULL;
}

/* Public API */

void cshark_init_signals(void) {
  static int initialized = 0;
  if (initialized) return;
  struct sigaction sa;
  sa.sa_handler = cshark_sigint_handler;
  sigemptyset(&sa.sa_mask);
  sa.sa_flags = 0; /* do NOT set SA_RESTART so blocking syscalls can be interrupted */
  sigaction(SIGINT, &sa, NULL);
  initialized = 1;
}

int cshark_signals_start_stdin_watcher(void) {
  int rc = 0;
  pthread_mutex_lock(&g_lock);
  if (g_stdin_thread != 0) {
    rc = 0; /* already running */
  } else {
    if (pthread_create(&g_stdin_thread, NULL, stdin_watcher, NULL) != 0) {
      rc = -1;
      g_stdin_thread = 0;
    } else rc = 1;
  }
  pthread_mutex_unlock(&g_lock);
  return rc;
}

void cshark_signals_stop_stdin_watcher(void) {
  pthread_mutex_lock(&g_lock);
  if (g_stdin_thread) {
    pthread_cancel(g_stdin_thread);
    pthread_join(g_stdin_thread, NULL);
    g_stdin_thread = 0;
  }
  pthread_mutex_unlock(&g_lock);
}

void cshark_signals_set_pcap_handle(pcap_t *h) {
  g_pcap_handle = h;
}

void cshark_signals_set_capture_running(int running) {
  g_capture_running = running ? 1 : 0;
}

int cshark_signals_exit_requested(void) {
  return g_exit_requested ? 1 : 0;
}

/* safe fgets implemented with read() to reliably detect EINTR vs EOF */
int cshark_signals_safe_fgets(char *buf, size_t size) {
  if (!buf || size == 0) return -1;
  size_t idx = 0;
  for (;;) {
    char ch;
    ssize_t r = read(STDIN_FILENO, &ch, 1);
    if (r == 0) {
      /* EOF */
      if (idx == 0) return 0;
      buf[idx] = '\0';
      return 1;
    } else if (r < 0) {
      if (errno == EINTR) {
	/* interrupted by signal (likely SIGINT) */
	return -2;
      } else {
	return -1;
      }
    } else {
      /* got a byte */
      if (ch == '\n') {
	buf[idx < size ? idx : (size - 1)] = '\0';
	return 1;
      } else {
	if (idx + 1 < size) {
	  buf[idx++] = ch;
	} else {
	  /* overflow: drop bytes until newline; preserve last char */
	  continue;
	}
      }
    }
  }
}
