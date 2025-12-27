#define _POSIX_C_SOURCE 200809L

#include "cshark_phase2_l7.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <stdint.h>
#include <ctype.h>

/* Safe big-endian reads for unaligned memory */
static uint16_t read_u16_be(const void *p) {
  uint16_t v;
  memcpy(&v, p, sizeof(v));
  return ntohs(v);
}

/* Heuristic DNS detector: checks that pointer p (to start of DNS header)
 * has at least the 12-byte DNS header and QDCOUNT (offset 4) > 0.
 */
static int looks_like_dns(const u_char *p, size_t len) {
  if (!p || len < 12) return 0;
  uint16_t qdcount = read_u16_be(p + 4);
  return (qdcount > 0);
}

/* Return a human-friendly label for a well-known port, or NULL if unknown.
 */
static const char *label_for_port(uint16_t port) {
  switch (port) {
  case 443: return "HTTPS/TLS";
  case 80:  return "HTTP";
  case 53:  return "DNS";
  case 853: return "DNS/TLS";
  default:  return NULL;
  }
}

/* Print combined hex + ASCII for at most `len` bytes starting at ptr.
 * Format: 16 bytes per line: "HH HH ...   ASCII..."
 */
static void print_hex_ascii(const u_char *ptr, size_t len) {
  size_t off = 0;
  const size_t perline = 16;
  while (off < len) {
    size_t chunk = (len - off > perline) ? perline : (len - off);
    for (size_t i = 0; i < chunk; ++i) {
      printf("%02X ", ptr[off + i]);
    }
    if (chunk < perline) {
      for (size_t i = chunk; i < perline; ++i) printf("   ");
    }
    printf(" ");
    for (size_t i = 0; i < chunk; ++i) {
      unsigned char c = ptr[off + i];
      putchar(isprint(c) ? c : '.');
    }
    printf("\n");
    off += chunk;
  }
}

/* Public function */
void l7_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id) {
  (void)packet_id;

  if (!h || !bytes) return;

  if (h->caplen < sizeof(struct ether_header)) {
    printf("L7: Frame too short for Ethernet header (%u bytes)\n", (unsigned)h->caplen);
    fflush(stdout);
    return;
  }

  const struct ether_header *eth = (const struct ether_header *)bytes;
  uint16_t ethertype = ntohs(eth->ether_type);
  const u_char *l3 = bytes + sizeof(struct ether_header);
  size_t l3_caplen = (h->caplen > sizeof(struct ether_header)) ? (size_t)(h->caplen - sizeof(struct ether_header)) : 0;

  const u_char *payload_ptr = NULL;
  size_t payload_len = 0;
  const char *identified_label = "Unknown";
  uint16_t identified_port = 0;

  /* IPv4 */
  if (ethertype == 0x0800) {
    if (l3_caplen < 20) {
      printf("L7 (IPv4): truncated IPv4 header\n");
      fflush(stdout);
      return;
    }
    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F;
    size_t ip_header_len = (ihl == 0 ? 20 : ihl * 4);
    if (l3_caplen < ip_header_len) {
      printf("L7 (IPv4): truncated IPv4 header (ihl claims %zu)\n", ip_header_len);
      fflush(stdout);
      return;
    }
    uint16_t total_len = read_u16_be(l3 + 2);
    uint8_t proto = l3[9];

    const u_char *l4 = l3 + ip_header_len;
    size_t l4_caplen = (l3_caplen > ip_header_len) ? (size_t)(l3_caplen - ip_header_len) : 0;

    if (proto == 6 && l4_caplen >= 20) { /* TCP */
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint8_t data_off = (l4[12] >> 4) & 0x0F;
      size_t tcp_header_len = (data_off == 0 ? 20 : data_off * 4);
      size_t ip_payload_len = (total_len > ip_header_len) ? (size_t)(total_len - ip_header_len) : 0;

      payload_ptr = l4 + tcp_header_len;
      size_t available = (l4_caplen > tcp_header_len) ? (size_t)(l4_caplen - tcp_header_len) : 0;
      payload_len = (ip_payload_len > tcp_header_len) ? (ip_payload_len - tcp_header_len) : 0;
      if (payload_len > available) payload_len = available;

      /* choose label by port */
      const char *lab = label_for_port(dport);
      if (lab) { identified_label = lab; identified_port = dport; }
      else { lab = label_for_port(sport); if (lab) { identified_label = lab; identified_port = sport; } }

      /* DNS over TCP: check for 2-byte length prefix, then inspect DNS header */
      if (sport == 53 || dport == 53) {
        const u_char *dns_start = payload_ptr;
        size_t dns_len = payload_len;
        if (dns_len >= 2) {
          uint16_t tcp_len_prefix = read_u16_be(payload_ptr);
          if ((size_t)tcp_len_prefix == dns_len - 2 && dns_len >= 2 + 12) {
            dns_start = payload_ptr + 2;
            dns_len = dns_len - 2;
          }
        }
        if (dns_len >= 12 && looks_like_dns(dns_start, dns_len)) {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        } else {
          /* still label as DNS by port (conservative) */
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        }
      }

      /* DoT check */
      if (sport == 853 || dport == 853) {
        identified_label = "DNS/TLS";
        identified_port = (dport == 853) ? dport : sport;
      }

    } else if (proto == 17 && l4_caplen >= 8) { /* UDP */
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint16_t udplen = read_u16_be(l4 + 4);
      size_t udp_payload_len = (udplen >= 8) ? (size_t)(udplen - 8) : 0;

      payload_ptr = l4 + 8;
      size_t available = (l4_caplen > 8) ? (size_t)(l4_caplen - 8) : 0;
      payload_len = udp_payload_len;
      if (payload_len > available) payload_len = available;

      const char *lab = label_for_port(dport);
      if (lab) { identified_label = lab; identified_port = dport; }
      else { lab = label_for_port(sport); if (lab) { identified_label = lab; identified_port = sport; } }

      if (sport == 53 || dport == 53) {
        if (payload_len >= 12 && looks_like_dns(payload_ptr, payload_len)) {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        } else {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        }
      }
    } else {
      payload_ptr = l3 + ip_header_len;
      payload_len = (l3_caplen > ip_header_len) ? (size_t)(l3_caplen - ip_header_len) : 0;
      identified_label = "Unknown";
      identified_port = 0;
      (void)total_len;
    }
  }
  /* IPv6 */
  else if (ethertype == 0x86DD) {
    if (l3_caplen < 40) {
      printf("L7 (IPv6): truncated IPv6 header\n");
      fflush(stdout);
      return;
    }
    uint16_t payload_length = read_u16_be(l3 + 4);
    uint8_t next_header = l3[6];
    const u_char *l4 = l3 + 40;
    size_t l4_caplen = (l3_caplen > 40) ? (size_t)(l3_caplen - 40) : 0;

    if (next_header == 6 && l4_caplen >= 20) { /* TCP */
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint8_t data_off = (l4[12] >> 4) & 0x0F;
      size_t tcp_header_len = (data_off == 0 ? 20 : data_off * 4);

      payload_ptr = l4 + tcp_header_len;
      size_t available = (l4_caplen > tcp_header_len) ? (size_t)(l4_caplen - tcp_header_len) : 0;
      payload_len = (payload_length > tcp_header_len) ? (size_t)(payload_length - tcp_header_len) : available;
      if (payload_len > available) payload_len = available;

      const char *lab = label_for_port(dport);
      if (lab) { identified_label = lab; identified_port = dport; }
      else { lab = label_for_port(sport); if (lab) { identified_label = lab; identified_port = sport; } }

      if (sport == 53 || dport == 53) {
        const u_char *dns_start = payload_ptr;
        size_t dns_len = payload_len;
        if (dns_len >= 2) {
          uint16_t tcp_len_prefix = read_u16_be(payload_ptr);
          if ((size_t)tcp_len_prefix == dns_len - 2 && dns_len >= 2 + 12) {
            dns_start = payload_ptr + 2;
            dns_len = dns_len - 2;
          }
        }
        if (dns_len >= 12 && looks_like_dns(dns_start, dns_len)) {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        } else {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        }
      }
      if (sport == 853 || dport == 853) {
        identified_label = "DNS/TLS";
        identified_port = (dport == 853) ? dport : sport;
      }
    } else if (next_header == 17 && l4_caplen >= 8) { /* UDP */
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint16_t udplen = read_u16_be(l4 + 4);
      size_t udp_payload_len = (udplen >= 8) ? (size_t)(udplen - 8) : 0;

      payload_ptr = l4 + 8;
      size_t available = (l4_caplen > 8) ? (size_t)(l4_caplen - 8) : 0;
      payload_len = udp_payload_len;
      if (payload_len > available) payload_len = available;

      const char *lab = label_for_port(dport);
      if (lab) { identified_label = lab; identified_port = dport; }
      else { lab = label_for_port(sport); if (lab) { identified_label = lab; identified_port = sport; } }

      if (sport == 53 || dport == 53) {
        if (payload_len >= 12 && looks_like_dns(payload_ptr, payload_len)) {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        } else {
          identified_label = "DNS";
          identified_port = (dport == 53) ? dport : sport;
        }
      }
    } else {
      payload_ptr = l3 + 40;
      payload_len = (l3_caplen > 40) ? (size_t)(l3_caplen - 40) : 0;
      identified_label = "Unknown";
      identified_port = 0;
      (void)next_header;
    }
  }
  /* ARP */
  else if (ethertype == 0x0806) {
    printf("L7: ARP - no application payload\n");
    fflush(stdout);
    return;
  } else {
    printf("L7: Unsupported EtherType 0x%04X\n", ethertype);
    fflush(stdout);
    return;
  }

  /* Print final L7 identification + hex/ascii dump */
  if (!payload_ptr || payload_len == 0) {
    if (identified_port != 0) {
      printf("L7 (Payload): Identified as %s on port %u - 0 bytes\n", identified_label, (unsigned)identified_port);
    } else {
      printf("L7 (Payload): Identified as %s - 0 bytes\n", identified_label);
    }
    fflush(stdout);
    return;
  }

  /* Ensure payload_ptr is inside capture */
  const u_char *cap_start = bytes;
  const u_char *cap_end = bytes + h->caplen;
  if (payload_ptr < cap_start) payload_ptr = cap_start;
  if (payload_ptr > cap_end) {
    if (identified_port != 0) {
      printf("L7 (Payload): Identified as %s on port %u - 0 bytes (out-of-bounds)\n", identified_label, (unsigned)identified_port);
    } else {
      printf("L7 (Payload): Identified as %s - 0 bytes (out-of-bounds)\n", identified_label);
    }
    fflush(stdout);
    return;
  }
  size_t max_avail = (size_t)(cap_end - payload_ptr);
  if (payload_len > max_avail) payload_len = max_avail;

  if (identified_port != 0) {
    printf("L7 (Payload): Identified as %s on port %u - %zu bytes\n", identified_label, (unsigned)identified_port, payload_len);
  } else {
    printf("L7 (Payload): Identified as %s - %zu bytes\n", identified_label, payload_len);
  }

  size_t show = (payload_len > 64) ? 64 : payload_len;
  printf("Data (first %zu bytes):\n", show);
  print_hex_ascii(payload_ptr, show);

  fflush(stdout);
}
