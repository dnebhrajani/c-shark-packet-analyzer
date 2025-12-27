#define _POSIX_C_SOURCE 200809L

/* cshark_inspect.c
 *
 * Interactive "Inspect Last Session" UI for Phase 5.
 * - Lists stored packets (ID, timestamp, length, short L3/L4 summary)
 * - Allows selecting an ID to view a full-frame hex dump + layer-by-layer decoders
 *
 * This implementation avoids including <netinet/ip.h> / <netinet/tcp.h> / <netinet/udp.h>
 * to prevent platform header conflicts. It parses required fields from raw bytes.
 */

#include "cshark_inspect.h"
#include "cshark_store.h"
#include "cshark_signals.h"   /* cshark_signals_safe_fgets and exit checks */
#include "cshark_common.h"

#include <pcap.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <arpa/inet.h>    /* inet_ntop */
#include <net/ethernet.h> /* struct ether_header, ETHERTYPE_* */
#include <ctype.h>
#include <stdint.h>
#include <stddef.h>

/* Provide INET6_ADDRSTRLEN if not defined by platform headers */
#ifndef INET6_ADDRSTRLEN
#define INET6_ADDRSTRLEN 46
#endif

/* Forward-declare the decoder print functions to avoid pulling heavy headers */
void l2_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long pktid);
void l3_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long pktid);
void l4_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long pktid);
void l7_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long pktid);

/* Small safe BE reads */
static inline uint16_t read_u16_be(const void *p) {
  uint16_t v;
  memcpy(&v, p, sizeof(v));
  return ntohs(v);
}

/* Hex + ascii full-frame dump (offset left, 16 bytes/line) */
static void print_full_hexdump(const u_char *data, size_t len) {
  /* Print header row: offsets 0..F and ASCII label */
  printf("Offset   ");
  for (int i = 0; i < 16; ++i) {
    printf(" %X", i);
  }
  printf("  ASCII\n");

  size_t off = 0;
  while (off < len) {
    size_t chunk = (len - off > 16) ? 16 : (len - off);
    printf("%04zx  ", off);
    for (size_t i = 0; i < 16; ++i) {
      if (i < chunk) printf("%02X ", data[off + i]);
      else printf("   ");
    }
    printf(" ");
    for (size_t i = 0; i < chunk; ++i) {
      unsigned char c = data[off + i];
      putchar(isprint(c) ? c : '.');
    }
    printf("\n");
    off += chunk;
  }
}

/* Hex + ascii dump with a base offset for nicer payload snippets (same format) */
static void print_hexdump_with_base(const u_char *data, size_t len, size_t base_offset) {
  printf("Offset   ");
  for (int i = 0; i < 16; ++i) {
    printf(" %X", i);
  }
  printf("  ASCII\n");

  size_t off = 0;
  while (off < len) {
    size_t chunk = (len - off > 16) ? 16 : (len - off);
    printf("%04zx  ", base_offset + off);
    for (size_t i = 0; i < 16; ++i) {
      if (i < chunk) printf("%02X ", data[off + i]);
      else printf("   ");
    }
    printf(" ");
    for (size_t i = 0; i < chunk; ++i) {
      unsigned char c = data[off + i];
      putchar(isprint(c) ? c : '.');
    }
    printf("\n");
    off += chunk;
  }
}

/* Build a short summary string for L3/L4 (no newlines).
 * Buffer should be at least 256 bytes.
 *
 * This function parses IPv4/IPv6/TCP/UDP header fields from raw bytes to avoid
 * depending on platform struct definitions.
 */
static void build_short_summary(const u_char *bytes, size_t caplen, char *out, size_t outlen) {
  out[0] = '\0';
  if (!bytes || caplen < sizeof(struct ether_header)) {
    snprintf(out, outlen, "Frame too short");
    return;
  }

  const struct ether_header *eth = (const struct ether_header *)bytes;
  uint16_t ethertype = ntohs(eth->ether_type);

  /* IPv4 (EtherType 0x0800) */
  if (ethertype == ETHERTYPE_IP) {
    const size_t eth_hdr = sizeof(struct ether_header);
    if (caplen < eth_hdr + 20) {
      snprintf(out, outlen, "IPv4 truncated");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F;
    size_t ip_header_len = (ihl == 0) ? 20 : (size_t)ihl * 4;
    if (caplen < eth_hdr + ip_header_len) {
      snprintf(out, outlen, "IPv4 truncated (ihl claims %zu)", ip_header_len);
      return;
    }

    /* protocol */
    uint8_t proto = l3[9];

    /* src/dst */
    char s4[INET6_ADDRSTRLEN], d4[INET6_ADDRSTRLEN];
    struct in_addr src4, dst4;
    memcpy(&src4.s_addr, l3 + 12, 4);
    memcpy(&dst4.s_addr, l3 + 16, 4);
    inet_ntop(AF_INET, &src4, s4, sizeof(s4));
    inet_ntop(AF_INET, &dst4, d4, sizeof(d4));

    if (proto == 6) { /* TCP */
      /* ensure we can read ports: 4 bytes (sport,dport) after IP header */
      if (caplen >= eth_hdr + ip_header_len + 4) {
        uint16_t sp = read_u16_be(l3 + ip_header_len + 0);
        uint16_t dp = read_u16_be(l3 + ip_header_len + 2);
        snprintf(out, outlen, "IPv4 %s -> %s TCP %u->%u", s4, d4, (unsigned)sp, (unsigned)dp);
        return;
      } else {
        snprintf(out, outlen, "IPv4 %s -> %s TCP (truncated)", s4, d4);
        return;
      }
    } else if (proto == 17) { /* UDP */
      if (caplen >= eth_hdr + ip_header_len + 4) {
        uint16_t sp = read_u16_be(l3 + ip_header_len + 0);
        uint16_t dp = read_u16_be(l3 + ip_header_len + 2);
        snprintf(out, outlen, "IPv4 %s -> %s UDP %u->%u", s4, d4, (unsigned)sp, (unsigned)dp);
        return;
      } else {
        snprintf(out, outlen, "IPv4 %s -> %s UDP (truncated)", s4, d4);
        return;
      }
    } else {
      snprintf(out, outlen, "IPv4 %s -> %s Proto %u", s4, d4, (unsigned)proto);
      return;
    }
  }

  /* IPv6 (EtherType 0x86DD) */
  else if (ethertype == ETHERTYPE_IPV6) {
    const size_t eth_hdr = sizeof(struct ether_header);
    if (caplen < eth_hdr + 40) {
      snprintf(out, outlen, "IPv6 truncated");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    uint8_t next_header = l3[6];
    /* src/dst are at fixed offsets in IPv6 header */
    char s6[INET6_ADDRSTRLEN], d6[INET6_ADDRSTRLEN];
    inet_ntop(AF_INET6, l3 + 8, s6, sizeof(s6));
    inet_ntop(AF_INET6, l3 + 24, d6, sizeof(d6));

    if (next_header == 6) { /* TCP */
      if (caplen >= eth_hdr + 40 + 4) {
        uint16_t sp = read_u16_be(l3 + 40 + 0);
        uint16_t dp = read_u16_be(l3 + 40 + 2);
        snprintf(out, outlen, "IPv6 %s -> %s TCP %u->%u", s6, d6, (unsigned)sp, (unsigned)dp);
        return;
      } else {
        snprintf(out, outlen, "IPv6 %s -> %s TCP (truncated)", s6, d6);
        return;
      }
    } else if (next_header == 17) { /* UDP */
      if (caplen >= eth_hdr + 40 + 4) {
        uint16_t sp = read_u16_be(l3 + 40 + 0);
        uint16_t dp = read_u16_be(l3 + 40 + 2);
        snprintf(out, outlen, "IPv6 %s -> %s UDP %u->%u", s6, d6, (unsigned)sp, (unsigned)dp);
        return;
      } else {
        snprintf(out, outlen, "IPv6 %s -> %s UDP (truncated)", s6, d6);
        return;
      }
    } else {
      snprintf(out, outlen, "IPv6 %s -> %s NextHeader %u", s6, d6, (unsigned)next_header);
      return;
    }
  }

  /* ARP */
  else if (ethertype == ETHERTYPE_ARP) {
    snprintf(out, outlen, "ARP");
    return;
  }

  /* fallback */
  else {
    snprintf(out, outlen, "EtherType 0x%04X", ethertype);
    return;
  }
}

/* Try to compute payload start offset & length (conservative/simple parsing).
 * Prints a short payload summary & first up-to-64 bytes snippet.
 */
static void print_payload_summary(const u_char *bytes, size_t caplen) {
  if (!bytes || caplen < sizeof(struct ether_header)) {
    printf("\n📦 PAYLOAD SUMMARY: Not available (frame too short)\n");
    return;
  }

  const struct ether_header *eth = (const struct ether_header *)bytes;
  uint16_t ethertype = ntohs(eth->ether_type);
  size_t eth_hdr = sizeof(struct ether_header);
  size_t payload_offset = 0;
  size_t payload_len = 0;

  if (ethertype == ETHERTYPE_IP) {
    if (caplen < eth_hdr + 20) {
      printf("\n📦 PAYLOAD SUMMARY: IPv4 truncated, cannot determine payload.\n");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F;
    size_t ip_header_len = (ihl == 0) ? 20 : (size_t)ihl * 4;
    if (caplen < eth_hdr + ip_header_len) {
      printf("\n📦 PAYLOAD SUMMARY: IPv4 truncated (ihl claims %zu bytes)\n", ip_header_len);
      return;
    }
    uint16_t total_len = read_u16_be(l3 + 2);
    uint8_t proto = l3[9];

    payload_offset = eth_hdr + ip_header_len;
    if (proto == 6) { /* TCP */
      if (caplen >= payload_offset + 14) {
        uint8_t data_off_reserved = bytes[payload_offset + 12];
        uint8_t tcp_data_offset = (data_off_reserved >> 4) & 0x0F;
        size_t tcp_header_len = (tcp_data_offset == 0) ? 20 : (size_t)tcp_data_offset * 4;
        payload_offset += tcp_header_len;
      }
    } else if (proto == 17) { /* UDP */
      if (caplen >= payload_offset + 8) payload_offset += 8;
    }
    /* payload_len based on captured bytes (caplen may be truncated) */
    payload_len = (caplen > payload_offset) ? (caplen - payload_offset) : 0;

    printf("\n📦 PAYLOAD SUMMARY:\n");
    printf("  Network: IPv4\n");
    printf("  IP Total Length: %u bytes (from header)\n", (unsigned)total_len);
    printf("  Payload starts at byte offset: %zu\n", payload_offset);
    printf("  Payload length (in captured bytes): %zu\n", payload_len);
  }
  else if (ethertype == ETHERTYPE_IPV6) {
    if (caplen < eth_hdr + 40) {
      printf("\n📦 PAYLOAD SUMMARY: IPv6 truncated, cannot determine payload.\n");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    uint8_t next_header = l3[6];
    payload_offset = eth_hdr + 40;
    if (next_header == 6) { /* TCP */
      if (caplen >= payload_offset + 14) {
        uint8_t data_off_reserved = bytes[payload_offset + 12];
        uint8_t tcp_data_offset = (data_off_reserved >> 4) & 0x0F;
        size_t tcp_header_len = (tcp_data_offset == 0) ? 20 : (size_t)tcp_data_offset * 4;
        payload_offset += tcp_header_len;
      }
    } else if (next_header == 17) { /* UDP */
      if (caplen >= payload_offset + 8) payload_offset += 8;
    }
    payload_len = (caplen > payload_offset) ? (caplen - payload_offset) : 0;

    printf("\n📦 PAYLOAD SUMMARY:\n");
    printf("  Network: IPv6\n");
    printf("  Next Header: %u\n", (unsigned)next_header);
    printf("  Payload starts at byte offset: %zu\n", payload_offset);
    printf("  Payload length (in captured bytes): %zu\n", payload_len);
  }
  else {
    /* Non-IP EtherType — treat whole remainder as payload */
    payload_offset = eth_hdr;
    payload_len = (caplen > payload_offset) ? (caplen - payload_offset) : 0;
    printf("\n📦 PAYLOAD SUMMARY:\n");
    printf("  EtherType: 0x%04X\n", ethertype);
    printf("  Payload starts at byte offset: %zu\n", payload_offset);
    printf("  Payload length (in captured bytes): %zu\n", payload_len);
  }

  /* Print first up-to-64 bytes of payload with offsets relative to frame */
  if (payload_len > 0) {
    size_t show = (payload_len < 64) ? payload_len : 64;
    printf("\nFirst %zu bytes of payload (hex + ASCII):\n", show);
    print_hexdump_with_base(bytes + payload_offset, show, payload_offset);
    if (payload_len > show) {
      printf("... and %zu more bytes\n", payload_len - show);
    }
  } else {
    printf("No payload bytes captured (or payload length is zero).\n");
  }
}

/* New helper: print raw hex slices for L2/L3/L4 headers (so each layer shows raw hex + interpretation).
 * Conservative parsing only (IPv4/IPv6/TCP/UDP basics). Does not alter program state.
 */
static void print_layer_raw_hex_summaries(const u_char *bytes, size_t caplen) {
  if (!bytes || caplen == 0) return;

  size_t eth_hdr = sizeof(struct ether_header);
  printf("\n🔎 LAYER RAW HEX (per-layer header slices)\n");

  /* L2: Ethernet header bytes 0..13 (if available) */
  printf("\nL2 RAW (Ethernet header) bytes [0-%zu]:\n", (eth_hdr > 0) ? eth_hdr - 1 : 0);
  size_t l2_show = (caplen < eth_hdr) ? caplen : eth_hdr;
  print_hexdump_with_base(bytes, l2_show, 0);

  /* Determine EtherType if possible */
  if (caplen >= 14) {
    uint16_t ethertype = read_u16_be(bytes + 12);
    printf("EtherType: 0x%04X\n", ethertype);
  } else {
    printf("EtherType: (insufficient bytes)\n");
    return;
  }

  /* L3: IPv4 or IPv6 header slice */
  uint16_t ethertype = read_u16_be(bytes + 12);
  if (ethertype == ETHERTYPE_IP) {
    if (caplen < eth_hdr + 20) {
      printf("\nL3 RAW: IPv4 - truncated (not enough bytes to show header)\n");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F;
    size_t ip_header_len = (ihl == 0) ? 20 : (size_t)ihl * 4;
    size_t l3_show = ((caplen < eth_hdr + ip_header_len) ? (caplen - eth_hdr) : ip_header_len);

    printf("\nL3 RAW (IPv4 header) bytes [%zu-%zu]:\n", eth_hdr, eth_hdr + l3_show - 1);
    print_hexdump_with_base(bytes + eth_hdr, l3_show, eth_hdr);

    /* print a compact mapping of important fields with their raw hex bytes */
    printf("\nL3 FIELDS (raw hex -> interpretation):\n");
    printf("  Version/IHL: 0x%02X -> Version: %u, IHL: %u (words)\n",
           l3[0], (unsigned)(l3[0] >> 4), (unsigned)(l3[0] & 0x0F));
    printf("  Type of Service: 0x%02X\n", l3[1]);
    printf("  Total Length: 0x%02X%02X -> %u\n", l3[2], l3[3], (unsigned)read_u16_be(l3 + 2));
    printf("  Identification: 0x%02X%02X -> 0x%04X\n", l3[4], l3[5], (unsigned)read_u16_be(l3 + 4));
    printf("  Flags/FragOffset: 0x%02X%02X\n", l3[6], l3[7]);
    printf("  TTL: 0x%02X  Protocol: 0x%02X\n", l3[8], l3[9]);
    printf("  Header Checksum: 0x%02X%02X\n", l3[10], l3[11]);
    printf("  Src IP (raw): %02X %02X %02X %02X\n", l3[12], l3[13], l3[14], l3[15]);
    printf("  Dst IP (raw): %02X %02X %02X %02X\n", l3[16], l3[17], l3[18], l3[19]);
  }
  else if (ethertype == ETHERTYPE_IPV6) {
    if (caplen < eth_hdr + 40) {
      printf("\nL3 RAW: IPv6 - truncated (not enough bytes to show header)\n");
      return;
    }
    const u_char *l3 = bytes + eth_hdr;
    size_t ip6_len = 40;
    printf("\nL3 RAW (IPv6 header) bytes [%zu-%zu]:\n", eth_hdr, eth_hdr + ip6_len - 1);
    print_hexdump_with_base(bytes + eth_hdr, ip6_len, eth_hdr);

    printf("\nL3 FIELDS (raw hex -> interpretation):\n");
    printf("  Version/Traffic Class/Flow Label (raw): %02X %02X %02X %02X\n", l3[0], l3[1], l3[2], l3[3]);
    printf("  Payload Length: 0x%02X%02X\n", l3[4], l3[5]);
    printf("  Next Header: 0x%02X\n", l3[6]);
    printf("  Hop Limit: 0x%02X\n", l3[7]);
    /* show src/dst addresses in raw hex (split) */
    printf("  Src IP (raw): ");
    for (int i = 8; i < 24; ++i) printf("%02X ", l3[i]);
    printf("\n  Dst IP (raw): ");
    for (int i = 24; i < 40; ++i) printf("%02X ", l3[i]);
    printf("\n");
  } else {
    printf("\nL3 RAW: Unknown EtherType (0x%04X) — not showing L3 slice.\n", ethertype);
  }

  /* L4: attempt to print raw bytes for ports/header if IP + sufficient bytes */
  if (ethertype == ETHERTYPE_IP && caplen >= eth_hdr + 20) {
    const u_char *l3 = bytes + eth_hdr;
    uint8_t proto = l3[9];
    uint8_t ihl = l3[0] & 0x0F;
    size_t ip_header_len = (ihl == 0) ? 20 : (size_t)ihl * 4;
    size_t l4_start = eth_hdr + ip_header_len;
    if (caplen <= l4_start) {
      printf("\nL4 RAW: not enough bytes for L4 header\n");
      return;
    }
    if (proto == 6) { /* TCP */
      /* need at least 20 bytes of TCP header to show header slice */
      size_t min_tcp = 20;
      size_t l4_avail = (caplen >= l4_start + min_tcp) ? min_tcp : (caplen - l4_start);
      printf("\nL4 RAW (TCP) bytes [%zu-%zu]:\n", l4_start, l4_start + l4_avail - 1);
      print_hexdump_with_base(bytes + l4_start, l4_avail, l4_start);

      if (l4_avail >= 4) {
        printf("\nL4 FIELDS (raw hex -> interpretation):\n");
        printf("  Src Port (raw): 0x%02X%02X -> %u\n", bytes[l4_start], bytes[l4_start+1], (unsigned)read_u16_be(bytes + l4_start));
        printf("  Dst Port (raw): 0x%02X%02X -> %u\n", bytes[l4_start+2], bytes[l4_start+3], (unsigned)read_u16_be(bytes + l4_start + 2));
        if (l4_avail >= 14) { /* print seq/ack portion if available */
          printf("  Seq (raw): %02X %02X %02X %02X\n", bytes[l4_start+4], bytes[l4_start+5], bytes[l4_start+6], bytes[l4_start+7]);
          printf("  Ack (raw): %02X %02X %02X %02X\n", bytes[l4_start+8], bytes[l4_start+9], bytes[l4_start+10], bytes[l4_start+11]);
        }
      }
    }
    else if (proto == 17) { /* UDP */
      /* UDP header is 8 bytes */
      size_t l4_avail = (caplen >= l4_start + 8) ? 8 : (caplen - l4_start);
      printf("\nL4 RAW (UDP) bytes [%zu-%zu]:\n", l4_start, l4_start + l4_avail - 1);
      print_hexdump_with_base(bytes + l4_start, l4_avail, l4_start);
      if (l4_avail >= 4) {
        printf("\nL4 FIELDS (raw hex -> interpretation):\n");
        printf("  Src Port (raw): 0x%02X%02X -> %u\n", bytes[l4_start], bytes[l4_start+1], (unsigned)read_u16_be(bytes + l4_start));
        printf("  Dst Port (raw): 0x%02X%02X -> %u\n", bytes[l4_start+2], bytes[l4_start+3], (unsigned)read_u16_be(bytes + l4_start + 2));
        if (l4_avail >= 8) {
          printf("  Length (raw): 0x%02X%02X -> %u\n", bytes[l4_start+4], bytes[l4_start+5], (unsigned)read_u16_be(bytes + l4_start + 4));
          printf("  Checksum (raw): 0x%02X%02X\n", bytes[l4_start+6], bytes[l4_start+7]);
        }
      }
    } else {
      printf("\nL4 RAW: protocol 0x%02X - not showing L4 slice.\n", proto);
    }
  }
}

/* Main interactive menu for inspecting stored session */
int cshark_inspect_menu(void) {
  size_t total = store_packet_count();
  if (total == 0) {
    printf("[C-Shark] No previous session captured. Run a sniffing session first.\n");
    return 0;
  }

  for (;;) {
    /* Print brief summary list */
    printf("\n[C-Shark] Stored packets from last session: %zu packets\n", total);
    printf("ID   Timestamp           Length   Summary\n");
    printf("---- ------------------ -------- -----------------------------------------\n");
    for (size_t i = 0; i < total; ++i) {
      const struct pcap_pkthdr *h = store_peek_hdr(i);
      const u_char *data = store_peek_data(i);
      if (!h || !data) continue;
      char sum[256];
      build_short_summary(data, h->caplen, sum, sizeof(sum));
      printf("%3zu  %10ld.%06ld   %6u   %s\n",
             i + 1, (long)h->ts.tv_sec, (long)h->ts.tv_usec, (unsigned)h->caplen, sum);
    }
    printf("----\n");
    printf("Enter packet ID to inspect (or 0 to return): ");

    char line[64];
    int sf = cshark_signals_safe_fgets(line, sizeof(line));
    if (sf == 0) { /* Ctrl+D -> exit program */
      return -1;
    } else if (sf == -2) { /* Ctrl+C -> back to main menu */
      return 1;
    } else if (sf != 1) {
      printf("[C-Shark] Input error — returning to menu.\n");
      return 1;
    }

    long choice = strtol(line, NULL, 10);
    if (choice == 0) {
      return 1; /* back to main menu */
    }
    if (choice < 1 || (size_t)choice > total) {
      printf("Invalid packet ID. Try again.\n");
      continue;
    }

    size_t idx = (size_t)choice - 1;
    const struct pcap_pkthdr *h = store_peek_hdr(idx);
    const u_char *data = store_peek_data(idx);
    if (!h || !data) {
      printf("[C-Shark] Packet not available.\n");
      continue;
    }

    /* Print the full-frame hex dump first (spec requires it) */
    printf("\n==================== C-SHARK DETAILED PACKET ANALYSIS ====================\n");
    printf("Packet ID: #%zu | Timestamp: %ld.%06ld | Captured: %u bytes\n\n",
           idx + 1, (long)h->ts.tv_sec, (long)h->ts.tv_usec, (unsigned)h->caplen);

    printf("FULL FRAME HEX DUMP:\n");
    print_full_hexdump(data, h->caplen);
    printf("\n");

    /* NEW: print per-layer raw hex slices & a small mapping to fields so each layer shows
     * both raw hex and human-readable interpretations.
     */
    print_layer_raw_hex_summaries(data, h->caplen);

    /* Layer-by-layer analysis using existing decoders for parity with live view */
    l2_decode_and_print(h, data, (unsigned long)(idx + 1));
    l3_decode_and_print(h, data, (unsigned long)(idx + 1));
    l4_decode_and_print(h, data, (unsigned long)(idx + 1));
    l7_decode_and_print(h, data, (unsigned long)(idx + 1));

    /* Payload summary (first up to 64 bytes) */
    print_payload_summary(data, h->caplen);

    printf("\n==================== END OF PACKET ANALYSIS ====================\n");
    printf("Press Enter to continue...");
    /* Wait for Enter (use safe_fgets) */
    int s2 = cshark_signals_safe_fgets(line, sizeof(line));
    if (s2 == 0) return -1;        /* Ctrl+D -> global exit */
    if (s2 == -2) return 1;        /* Ctrl+C during "Press Enter" -> back to main menu */

  }
}