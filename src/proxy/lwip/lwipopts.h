/* lwIP settings for the userspace network stack behind WireGuard.
 * One stack serves every tunnel: each tunnel is a netif, and its sockets
 * are bound to that netif. The caller holds one lock around every lwIP
 * call and runs the timers (NO_SYS). */
#ifndef MIAOSPEED_LWIPOPTS_H
#define MIAOSPEED_LWIPOPTS_H

#define NO_SYS 1
#define LWIP_TIMERS 1
#define SYS_LIGHTWEIGHT_PROT 0
#define LWIP_NETCONN 0
#define LWIP_SOCKET 0
#define LWIP_NETIF_API 0
#define LWIP_SINGLE_NETIF 0
#define LWIP_NETIF_STATUS_CALLBACK 0
#define LWIP_NETIF_LINK_CALLBACK 0

/* Heap memory from malloc, no fixed pools. */
#define MEM_LIBC_MALLOC 1
#define MEMP_MEM_MALLOC 1
#define MEM_ALIGNMENT 8
#define MEM_SIZE (1024 * 1024)

#define LWIP_ARP 0
#define LWIP_ETHERNET 0
#define LWIP_DHCP 0
#define LWIP_AUTOIP 0
#define LWIP_ACD 0
#define LWIP_IGMP 0
#define LWIP_DNS 0
#define LWIP_RAW 0
#define LWIP_ICMP 1
#define LWIP_BROADCAST_PING 0
#define LWIP_STATS 0

#define LWIP_IPV4 1
#define IP_FORWARD 0
#define IP_REASSEMBLY 1
#define IP_FRAG 1
#define IP_REASS_MAX_PBUFS 64
#define LWIP_IPV6 1
#define LWIP_IPV6_MLD 0
#define LWIP_IPV6_AUTOCONFIG 0
#define LWIP_IPV6_DHCP6 0
#define LWIP_IPV6_SEND_ROUTER_SOLICIT 0
#define LWIP_IPV6_DUP_DETECT_ATTEMPTS 0
#define LWIP_IPV6_FRAG 1
#define LWIP_IPV6_REASS 1
// Pointers are 8 bytes here, so the reassembly helper does not fit in the
// fragment header and lwIP keeps a copy of the header instead.
#define IPV6_FRAG_COPYHEADER 1
#define LWIP_ND6_QUEUEING 0
#define LWIP_IPV6_SCOPES 0
#define LWIP_ICMP6 1

#define LWIP_UDP 1
#define LWIP_TCP 1
#define TCP_MSS 1460
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 6
#define TCP_WND (2 * 1024 * 1024)
#define TCP_SND_BUF (2 * 1024 * 1024)
#define TCP_SND_QUEUELEN ((4 * TCP_SND_BUF + TCP_MSS - 1) / TCP_MSS)
#define MEMP_NUM_TCP_SEG TCP_SND_QUEUELEN
#define TCP_SNDLOWAT 32768
#define TCP_QUEUE_OOSEQ 1
#define TCP_OOSEQ_MAX_BYTES (4 * 1024 * 1024)
#define LWIP_TCP_SACK_OUT 1
#define TCP_OVERSIZE TCP_MSS
#define TCP_LISTEN_BACKLOG 0
#define LWIP_TCP_KEEPALIVE 0
#define TCP_MSL 10000UL
/* lwIP counts RTOs in slow-timer ticks (2 * TCP_TMR_INTERVAL). The default
   250 ms timer makes the retransmission timeout at least about a second,
   and three seconds until enough RTT samples arrive, which stalls a fast
   tunnel for seconds after a burst loss. Use 100 ms ticks and RFC 6298's
   one-second initial RTO, as other userspace stacks do. */
#define TCP_TMR_INTERVAL 50
#define LWIP_TCP_RTO_TIME 1000
#define LWIP_RANDOMIZE_INITIAL_LOCAL_PORTS 1

/* WireGuard authenticates every packet; skip the checksum checks. */
#define CHECKSUM_CHECK_IP 0
#define CHECKSUM_CHECK_TCP 0
#define CHECKSUM_CHECK_UDP 0
#define CHECKSUM_CHECK_ICMP 0
#define CHECKSUM_CHECK_ICMP6 0

#define LWIP_NOASSERT_ON_ERROR 1

#ifdef __cplusplus
extern "C" {
#endif
unsigned int miaospeed_lwip_rand(void);
#ifdef __cplusplus
}
#endif
#define LWIP_RAND() ((u32_t)miaospeed_lwip_rand())

#endif
