/* SPDX-License-Identifier: GPL-3.0-or-later */
#ifndef LWIPOPTS_H
#define LWIPOPTS_H

/* Core OS & threading */
#define NO_SYS 0
#define SYS_LIGHTWEIGHT_PROT 1
#define LWIP_TIMERS 1
#define LWIP_TCPIP_CORE_LOCKING 1
#define DEFAULT_THREAD_STACKSIZE 0
#define TCPIP_THREAD_STACKSIZE 0
#define TCPIP_THREAD_PRIO 0

/* Socket & netconn API */
#define LWIP_COMPAT_SOCKETS 0
#define LWIP_POSIX_SOCKETS_IO_NAMES 0
#define LWIP_SOCKET 1
#define LWIP_NETCONN 1
#define LWIP_NETCONN_SEM_PER_THREAD 1
#define LWIP_NETCONN_FULLDUPLEX 1
#define LWIP_TCP_KEEPALIVE 1
#define SO_REUSE 1
#define LWIP_SOCKET_SELECT 1
#define LWIP_SOCKET_POLL 1
#define LWIP_SO_RCVTIMEO 1
#define LWIP_SO_SNDTIMEO 1
#define LWIP_SO_SNDRCVTIMEO_NONSTANDARD 0
#define LWIP_SO_LINGER 1
#define LWIP_SOCKET_OFFSET 0

/* Protocols: LAN address via DHCP/AutoIP, DNS for USB-NIC SMB hostnames, ICMP, TCP */
#define LWIP_IPV4 1
#define LWIP_IPV6 0
#define LWIP_ARP 1
#define LWIP_ETHERNET 1
#define LWIP_ICMP 1
#define LWIP_IGMP 0
#define LWIP_RAW 0
#define LWIP_UDP 1
#define LWIP_TCP 1
#define LWIP_DHCP 1
#define LWIP_AUTOIP 1
#define LWIP_DHCP_AUTOIP_COOP 1
#define LWIP_DHCP_AUTOIP_COOP_TRIES 3
#define LWIP_DNS 1
#define DNS_TABLE_SIZE 8
#define LWIP_DHCP_MAX_DNS_SERVERS 2
#define IP_FORWARD 0
#define IP_REASSEMBLY 0
#define IP_FRAG 0
#define LWIP_NETIF_LOOPBACK 0
#define LWIP_HAVE_LOOPIF 0

/* Memory & pools sized for a 10 GbE link:
 * - 16 MiB heap allocated at run time so a refusal is logged rather than failing ELF load.
 * - 2 MiB TCP window keeps a 10 GbE pipe fed across ~1.6 ms stalls.
 * - Up to 32 forwarded ports, 16 FTP data listeners, and their connections (src/forward.c). */
#define MEM_ALIGNMENT 8
#define MEM_SIZE (16 * 1024 * 1024)
#define LWIP_RAM_HEAP_POINTER net_heap
extern unsigned char *net_heap;
#define MEMP_NUM_PBUF 512
#define MEMP_NUM_UDP_PCB 8
#define MEMP_NUM_TCP_PCB 192
#define MEMP_NUM_TCP_PCB_LISTEN 64
#define MEMP_NUM_TCP_SEG 4096
#define MEMP_NUM_NETCONN 256
#define PBUF_POOL_SIZE 4096
#define PBUF_POOL_BUFSIZE 1600

/* TCP tuning */
#define TCP_MSS 1460
#define LWIP_WND_SCALE 1
#define TCP_RCV_SCALE 6
#define TCP_WND (2 * 1024 * 1024)
#define TCP_SND_BUF (2 * 1024 * 1024)
#define TCP_SND_QUEUELEN 4096
/* Upstream's timers lose a segment for 1.5 s at best, and 3 s before the first round
 * trip is measured. Timeouts are in slow ticks, twice this, and bottom out at three of
 * them. */
#define TCP_TMR_INTERVAL 50
#define LWIP_TCP_RTO_TIME 1000
#define TCP_SNDLOWAT (32 * 1024)
#define TCP_LISTEN_BACKLOG 1
#define LWIP_TCP_SACK_OUT 1
#define LWIP_CHECKSUM_ON_COPY 1
#define LWIP_CHECKSUM_CTRL_PER_NETIF 0

/* Mailboxes: every queued RX frame holds one TCPIP_MSG_INPKT. */
#define TCPIP_MBOX_SIZE 512
#define MEMP_NUM_TCPIP_MSG_INPKT TCPIP_MBOX_SIZE
#define DEFAULT_TCP_RECVMBOX_SIZE 4096
#define DEFAULT_UDP_RECVMBOX_SIZE 16
#define DEFAULT_ACCEPTMBOX_SIZE 32

/* Diagnostics, errno, RNG */
#define LWIP_STATS 1
#define LWIP_STATS_DISPLAY 0
#define MIB2_STATS 1
#define SYS_STATS 0
/* LWIP_PROVIDE_ERRNO must remain undefined: upstream tests it with #ifdef. */
#define LWIP_ERRNO_STDINCLUDE 1
#define LWIP_RAND() un_port_rand()
unsigned int un_port_rand(void);
#endif
