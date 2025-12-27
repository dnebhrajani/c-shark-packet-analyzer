/*
 * cshark_phase2.c
 * Implements Task 2.1: Ethernet (Layer 2) decoding and printing.
 *
 * Usage: call l2_decode_and_print(h, bytes, packet_id) from your packet_handler
 * after printing the packet header line (Packet #… | Timestamp … | Length …).
 */

#define _POSIX_C_SOURCE 200809L

#include "cshark_phase2.h"
#include <stdio.h>
#include <string.h>

/* Helper: print MAC in conventional notation */
static void print_mac(const u_char mac[6]) {
    printf("%02X:%02X:%02X:%02X:%02X:%02X",
           mac[0], mac[1], mac[2], mac[3], mac[4], mac[5]);
}

/* Public function */
void l2_decode_and_print(const struct pcap_pkthdr *h, const u_char *bytes, unsigned long packet_id) {
    (void)packet_id; /* packet_id available if you want to use it here too */

    /* Ensure enough bytes for Ethernet header */
    if (h->caplen < sizeof(struct ether_header)) {
        printf("L2 (Ethernet): Frame too short for Ethernet header (%u bytes)\n", (unsigned)h->caplen);
        fflush(stdout);
        return;
    }

    const struct ether_header *eth = (const struct ether_header *)bytes;
    uint16_t ethertype = ntohs(eth->ether_type);

    printf("L2 (Ethernet): Dst MAC: ");
    print_mac(eth->ether_dhost);
    printf(" | Src MAC: ");
    print_mac(eth->ether_shost);
    printf(" | EtherType: ");

    /* Recognize common EtherTypes; print hex value as well */
#if defined(ETHERTYPE_IP) || defined(ETHERTYPE_IPV6) || defined(ETHERTYPE_ARP)
    if (ethertype == ETHERTYPE_IP) {
        printf("IPv4 (0x%04X)\n", ethertype);
    }
    else if (ethertype == ETHERTYPE_IPV6) {
        printf("IPv6 (0x%04X)\n", ethertype);
    }
    else if (ethertype == ETHERTYPE_ARP) {
        printf("ARP (0x%04X)\n", ethertype);
    }
    else {
        printf("Unknown (0x%04X)\n", ethertype);
    }
#else
    /* Fallback magic numbers */
    if (ethertype == 0x0800) {
        printf("IPv4 (0x%04X)\n", ethertype);
    }
    else if (ethertype == 0x86DD) {
        printf("IPv6 (0x%04X)\n", ethertype);
    }
    else if (ethertype == 0x0806) {
        printf("ARP (0x%04X)\n", ethertype);
    }
    else {
        printf("Unknown (0x%04X)\n", ethertype);
    }
#endif

    fflush(stdout);
}
