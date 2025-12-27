#define _POSIX_C_SOURCE 200809L

#include "cshark_phase2_l4.h"
#include <stdio.h>
#include <string.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <stdint.h>

/* Safe BE reads for unaligned memory */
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

/* Map a few common ports to protocol names (spec requires HTTP, HTTPS, DNS) */
static const char *port_name(uint16_t port) {
  switch (port) {
  case 80:   return "HTTP";
  case 443:  return "HTTPS";
  case 53:   return "DNS";
  case 22:   return "SSH";
  case 25:   return "SMTP";
  case 123:  return "NTP";
  case 110:  return "POP3";
  case 143:  return "IMAP";
  default:   return NULL;
  }
}

/* Print TCP flags set in a human readable list */
static void print_tcp_flags(uint8_t flags) {
  int first = 1;
  if (flags & 0x02) { if(!first) printf(","); printf("SYN"); first = 0; }
  if (flags & 0x10) { if(!first) printf(","); printf("ACK"); first = 0; }
  if (flags & 0x01) { if(!first) printf(","); printf("FIN"); first = 0; }
  if (flags & 0x04) { if(!first) printf(","); printf("RST"); first = 0; }
  if (flags & 0x08) { if(!first) printf(","); printf("PSH"); first = 0; }
  if (flags & 0x20) { if(!first) printf(","); printf("URG"); first = 0; }
  if (flags & 0x40) { if(!first) printf(","); printf("ECE"); first = 0; }
  if (flags & 0x80) { if(!first) printf(","); printf("CWR"); first = 0; }
  if (first) printf("None");
}

/* Public function: decode and print L4 (TCP/UDP) */
void l4_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id) {
  (void)packet_id;

  if (!h || !bytes) return;
  if (h->caplen < sizeof(struct ether_header)) {
    printf("L4: Frame too short for Ethernet header (%u bytes)\n", (unsigned)h->caplen);
    fflush(stdout);
    return;
  }

  const struct ether_header *eth = (const struct ether_header *)bytes;
  uint16_t ethertype = ntohs(eth->ether_type);
  const u_char *l3 = bytes + sizeof(struct ether_header);
  size_t l3_caplen = (h->caplen > sizeof(struct ether_header)) ? (size_t)(h->caplen - sizeof(struct ether_header)) : 0;

  /* IPv4 */
  if (ethertype == 0x0800) {
    if (l3_caplen < 20) {
      printf("L4: Truncated IPv4 header (need 20 bytes, have %zu)\n", l3_caplen);
      fflush(stdout);
      return;
    }
    uint8_t ver_ihl = l3[0];
    uint8_t ihl = ver_ihl & 0x0F;
    size_t ip_header_len = (ihl == 0 ? 20 : ihl * 4);
    if (l3_caplen < ip_header_len) {
      printf("L4: IPv4 header truncated (IHL claims %zu bytes, have %zu)\n", ip_header_len, l3_caplen);
      fflush(stdout);
      return;
    }
    uint8_t proto = l3[9];
    const u_char *l4 = l3 + ip_header_len;
    size_t l4_caplen = (l3_caplen > ip_header_len) ? (l3_caplen - ip_header_len) : 0;

    /* TCP */
    if (proto == 6) {
      if (l4_caplen < 20) {
        printf("L4 (TCP): Truncated TCP header (%zu bytes)\n", l4_caplen);
        fflush(stdout);
        return;
      }
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint32_t seq = read_u32_be(l4 + 4);
      uint32_t ack = read_u32_be(l4 + 8);
      uint8_t data_off = (l4[12] >> 4) & 0x0F;
      size_t tcp_header_len = (data_off == 0 ? 20 : data_off * 4);
      uint8_t flags = l4[13];
      uint16_t window = read_u16_be(l4 + 14);
      uint16_t checksum = read_u16_be(l4 + 16);

      const char *sname = port_name(sport);
      const char *dname = port_name(dport);
      char sname_buf[32] = "";
      char dname_buf[32] = "";
      if (sname) snprintf(sname_buf, sizeof(sname_buf), " (%s)", sname);
      if (dname) snprintf(dname_buf, sizeof(dname_buf), " (%s)", dname);

      printf("L4 (TCP): Src Port: %u%s | Dst Port: %u%s | Seq: %u | Ack: %u |\n",
             (unsigned)sport, sname_buf,
             (unsigned)dport, dname_buf,
             (unsigned)seq, (unsigned)ack);

      printf("Flags: [");
      print_tcp_flags(flags);
      printf("] | Window: %u | Checksum: 0x%04X | Header Length: %zu bytes\n",
             (unsigned)window, (unsigned)checksum, tcp_header_len);
      fflush(stdout);
      return;
    }

    /* UDP */
    if (proto == 17) {
      if (l4_caplen < 8) {
        printf("L4 (UDP): Truncated UDP header (%zu bytes)\n", l4_caplen);
        fflush(stdout);
        return;
      }
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint16_t udplen = read_u16_be(l4 + 4);
      uint16_t checksum = read_u16_be(l4 + 6);

      const char *sname = port_name(sport);
      const char *dname = port_name(dport);
      char sname_buf[32] = "";
      char dname_buf[32] = "";
      if (sname) snprintf(sname_buf, sizeof(sname_buf), " (%s)", sname);
      if (dname) snprintf(dname_buf, sizeof(dname_buf), " (%s)", dname);

      printf("L4 (UDP): Src Port: %u%s | Dst Port: %u%s | Length: %u | Checksum: 0x%04X\n",
             (unsigned)sport, sname_buf, (unsigned)dport, dname_buf, (unsigned)udplen, (unsigned)checksum);
      fflush(stdout);
      return;
    }

    /* Other protocols */
    printf("L4: IPv4 protocol %u (not TCP/UDP or not decoded)\n", (unsigned)proto);
    fflush(stdout);
    return;
  }

  /* IPv6 */
  if (ethertype == 0x86DD) {
    if (l3_caplen < 40) {
      printf("L4: Truncated IPv6 header (need 40 bytes, have %zu)\n", l3_caplen);
      fflush(stdout);
      return;
    }
    uint8_t next_header = l3[6];
    const u_char *l4 = l3 + 40;
    size_t l4_caplen = (l3_caplen > 40) ? (l3_caplen - 40) : 0;

    /* TCP over IPv6 */
    if (next_header == 6) {
      if (l4_caplen < 20) {
        printf("L4 (TCP): Truncated TCP header (%zu bytes)\n", l4_caplen);
        fflush(stdout);
        return;
      }
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint32_t seq = read_u32_be(l4 + 4);
      uint32_t ack = read_u32_be(l4 + 8);
      uint8_t data_off = (l4[12] >> 4) & 0x0F;
      size_t tcp_header_len = (data_off == 0 ? 20 : data_off * 4);
      uint8_t flags = l4[13];
      uint16_t window = read_u16_be(l4 + 14);
      uint16_t checksum = read_u16_be(l4 + 16);

      const char *sname = port_name(sport);
      const char *dname = port_name(dport);
      char sname_buf[32] = "";
      char dname_buf[32] = "";
      if (sname) snprintf(sname_buf, sizeof(sname_buf), " (%s)", sname);
      if (dname) snprintf(dname_buf, sizeof(dname_buf), " (%s)", dname);

      printf("L4 (TCP): Src Port: %u%s | Dst Port: %u%s | Seq: %u | Ack: %u |\n",
             (unsigned)sport, sname_buf,
             (unsigned)dport, dname_buf,
             (unsigned)seq, (unsigned)ack);

      printf("Flags: [");
      print_tcp_flags(flags);
      printf("] | Window: %u | Checksum: 0x%04X | Header Length: %zu bytes\n",
             (unsigned)window, (unsigned)checksum, tcp_header_len);
      fflush(stdout);
      return;
    }

    /* UDP over IPv6 */
    if (next_header == 17) {
      if (l4_caplen < 8) {
        printf("L4 (UDP): Truncated UDP header (%zu bytes)\n", l4_caplen);
        fflush(stdout);
        return;
      }
      uint16_t sport = read_u16_be(l4 + 0);
      uint16_t dport = read_u16_be(l4 + 2);
      uint16_t udplen = read_u16_be(l4 + 4);
      uint16_t checksum = read_u16_be(l4 + 6);

      const char *sname = port_name(sport);
      const char *dname = port_name(dport);
      char sname_buf[32] = "";
      char dname_buf[32] = "";
      if (sname) snprintf(sname_buf, sizeof(sname_buf), " (%s)", sname);
      if (dname) snprintf(dname_buf, sizeof(dname_buf), " (%s)", dname);

      printf("L4 (UDP): Src Port: %u%s | Dst Port: %u%s | Length: %u | Checksum: 0x%04X\n",
             (unsigned)sport, sname_buf, (unsigned)dport, dname_buf, (unsigned)udplen, (unsigned)checksum);
      fflush(stdout);
      return;
    }

    /* If IPv6 Next Header is not TCP/UDP we simply report it */
    printf("L4: IPv6 Next Header %u (not TCP/UDP or not decoded)\n", (unsigned)next_header);
    fflush(stdout);
    return;
  }

  /* ARP or unknown EtherType: no L4 */
  if (ethertype == 0x0806) {
    /* ARP has no L4 */
    printf("L4: ARP (no transport layer)\n");
    fflush(stdout);
    return;
  }

  printf("L4: Unsupported/unknown EtherType 0x%04X\n", ethertype);
  fflush(stdout);
}
