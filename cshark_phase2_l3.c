/* cshark_phase2_l3.c
 * Layer-3 decoder (IPv4, IPv6, ARP) implemented by parsing raw bytes
 * to avoid including netinet/ip.h / ip6.h on macOS which caused duplicate
 * struct-definition errors in combined translation units.
 */

#define _POSIX_C_SOURCE 200809L

#include "cshark_phase2_l3.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h> /* struct ether_header, common ETHERTYPE constants */
#include <stdint.h>

/* Helper: print MAC in conventional notation */
static void print_mac(const u_char mac[6]) {
  printf("%02X:%02X:%02X:%02X:%02X:%02X",
	 mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Map common protocol numbers */
static const char *ip_proto_name(uint8_t p) {
  switch (p) {
  case 6: return "TCP";
  case 17: return "UDP";
  case 1: return "ICMP";
  default: return "Unknown";
  }
}

/* Safely read big-endian 16/32-bit integers from unaligned addresses */
static uint16_t read_u16_be(const void *p) {
  uint16_t v;
  memcpy(&v, p, sizeof(v));
  return ntohs(v);
}
static uint32_t read_u32_be(const void *p) {
  uint32_t v;
  memcpy(&v, p, sizeof(v));
  return ntohl(v);
}

/* Public function: decode L3 based on EtherType and print fields required by spec */
void l3_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id) {
  (void)packet_id;

  if (!h || !bytes) return;

  if (h->caplen < sizeof(struct ether_header)) {
    printf("L3: Frame too short for Ethernet header (%u bytes)\n", (unsigned)h->caplen);
    fflush(stdout);
    return;
  }

  const struct ether_header *eth = (const struct ether_header *)bytes;
  uint16_t ethertype = ntohs(eth->ether_type);
  const u_char *l3 = bytes + sizeof(struct ether_header);
  size_t l3_caplen = (h->caplen > sizeof(struct ether_header)) ? (size_t)(h->caplen - sizeof(struct ether_header)) : 0;

  /* ---------- IPv4 (0x0800) ---------- */
  if (ethertype == 0x0800) {
    if (l3_caplen < 20) {
      printf("L3 (IPv4): Truncated IPv4 header (%zu bytes)\n", l3_caplen);
      fflush(stdout);
      return;
    }

    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F; /* in 32-bit words */
    uint8_t ihl_bytes = ihl * 4;
    uint16_t total_len = read_u16_be(l3 + 2);
    uint16_t id = read_u16_be(l3 + 4);
    uint16_t frag_off = read_u16_be(l3 + 6);
    uint8_t ttl = l3[8];
    uint8_t proto = l3[9];

    /* source/dest IP */
    char srcbuf[INET_ADDRSTRLEN] = {0}, dstbuf[INET_ADDRSTRLEN] = {0};
    struct in_addr s4, d4;
    memcpy(&s4.s_addr, l3 + 12, 4);
    memcpy(&d4.s_addr, l3 + 16, 4);
    inet_ntop(AF_INET, &s4, srcbuf, sizeof(srcbuf));
    inet_ntop(AF_INET, &d4, dstbuf, sizeof(dstbuf));

    printf("L3 (IPv4): Src IP: %s | Dst IP: %s | Protocol: %s (%u) |\n",
	   srcbuf, dstbuf, ip_proto_name(proto), (unsigned)proto);
    printf("TTL: %u\n", (unsigned)ttl);
    printf("ID: 0x%04X | Total Length: %u | Header Length: %u bytes\n",
	   (unsigned)id, (unsigned)total_len, (unsigned)ihl_bytes);

    /* Flags and fragment offset */
    const uint16_t IP_DF = 0x4000;
    const uint16_t IP_MF = 0x2000;
    const uint16_t IP_OFFMASK = 0x1FFF;
    printf("Flags:");
    int any = 0;
    if (frag_off & IP_DF) { printf(" DF"); any = 1; }
    if (frag_off & IP_MF) { printf(" MF"); any = 1; }
    if (!any) printf(" None");
    printf(" | Frag Offset: %u\n", (unsigned)(frag_off & IP_OFFMASK));

    fflush(stdout);
    return;
  }

  /* ---------- IPv6 (0x86DD) ---------- */
  if (ethertype == 0x86DD) {
    if (l3_caplen < 40) {
      printf("L3 (IPv6): Truncated IPv6 header (%zu bytes)\n", l3_caplen);
      fflush(stdout);
      return;
    }

    uint32_t vtcfl = read_u32_be(l3); /* version(4)|tc(8)|flow(20) */
    uint8_t traffic_class = (vtcfl >> 20) & 0xFF;
    uint32_t flow_label = vtcfl & 0x000FFFFF;
    uint16_t payload_len = read_u16_be(l3 + 4);
    uint8_t next_header = l3[6];
    uint8_t hop_limit = l3[7];

    char srcbuf[INET6_ADDRSTRLEN] = {0}, dstbuf[INET6_ADDRSTRLEN] = {0};
    inet_ntop(AF_INET6, l3 + 8, srcbuf, sizeof(srcbuf));
    inet_ntop(AF_INET6, l3 + 24, dstbuf, sizeof(dstbuf));

    printf("L3 (IPv6): Src IP: %s | Dst IP: %s\n", srcbuf, dstbuf);
    printf("Next Header: %s (%u) | Hop Limit: %u\n",
	   ip_proto_name(next_header), (unsigned)next_header, (unsigned)hop_limit);
    printf("Traffic Class: %u | Flow Label: 0x%05X | Payload Length: %u\n",
	   (unsigned)traffic_class, (unsigned)flow_label, (unsigned)payload_len);

    fflush(stdout);
    return;
  }

  /* ---------- ARP (0x0806) ---------- */
  if (ethertype == 0x0806) {
    /* Minimal ARP parsing: ar_hrd(2), ar_pro(2), ar_hln(1), ar_pln(1), ar_op(2), then addresses */
    if (l3_caplen < 8) {
      printf("L3 (ARP): Truncated ARP header (%zu bytes)\n", l3_caplen);
      fflush(stdout);
      return;
    }

    uint16_t ar_hrd = read_u16_be(l3 + 0);
    uint16_t ar_pro = read_u16_be(l3 + 2);
    uint8_t ar_hln = l3[4];
    uint8_t ar_pln = l3[5];
    uint16_t ar_op = read_u16_be(l3 + 6);

    size_t needed = 8 + 2 * ar_hln + 2 * ar_pln;
    if (l3_caplen < needed) {
      printf("L3 (ARP): Truncated ARP payload (%zu bytes, need %zu)\n", l3_caplen, needed);
      fflush(stdout);
      return;
    }

    const u_char *p = l3 + 8;
    const u_char *sha = p;                 /* sender hw addr */
    const u_char *spa = p + ar_hln;        /* sender proto addr */
    const u_char *tha = spa + ar_pln;      /* target hw addr */
    const u_char *tpa = tha + ar_hln;      /* target proto addr */

    char sender_ip[64] = "N/A", target_ip[64] = "N/A";
    if (ar_pln == 4) {
      inet_ntop(AF_INET, spa, sender_ip, sizeof(sender_ip));
      inet_ntop(AF_INET, tpa, target_ip, sizeof(target_ip));
    }

    printf("L3 (ARP): Operation: ");
    if (ar_op == 1) printf("Request (1)");
    else if (ar_op == 2) printf("Reply (2)");
    else printf("Unknown (%u)", (unsigned)ar_op);
    printf(" | Sender IP: %s | Target IP: %s\n", sender_ip, target_ip);

    printf("Sender MAC: ");
    print_mac(sha);
    printf(" | Target MAC: ");
    print_mac(tha);
    printf("\n");

    printf("HW Type: %u | Proto Type: 0x%04X | HW Len: %u | Proto Len: %u\n",
	   (unsigned)ar_hrd, (unsigned)ar_pro, (unsigned)ar_hln, (unsigned)ar_pln);

    fflush(stdout);
    return;
  }

  /* Unknown EtherType */
  printf("L3: Unsupported/unknown EtherType 0x%04X\n", ethertype);
  fflush(stdout);
}
