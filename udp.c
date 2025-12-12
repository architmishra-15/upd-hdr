#include <netinet/in.h>
#include <stddef.h>
#include <inttypes.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <arpa/inet.h>
#include <stdint.h>
#include <sys/types.h>
#include <unistd.h>

#ifndef PORT
#define PORT 6666
#endif // !PORT

typedef enum {
  UDP_SUCCESS = 0,
  UDP_INVALID_CHECKSUM = -1,
  UDP_SEND_ERR = -2,
  UDP_RECV_ERR = -3,
  UDP_SOCKET_ERR = -4,
  UDP_MEMORY_ERR = -5,
  UDP_INVALID_PARAM = -6
} udp_error_t;

// UDP Header structure
typedef struct __attribute__((packed)) {  // Using tihs attribute won't make any kind of additional padding; reducing the memory footprint
  uint16_t src_port;
  uint16_t des_port;
  uint16_t len;       // UDP header (8b) + data, network order byte
  uint16_t checksum;
} udp_hdr_t;

// Main payload data struct
typedef struct __attribute__((packed)) {
  udp_hdr_t hdr;
  uint8_t data[];
} udp_packet_t;

// IP Header struct
typedef struct __attribute__((packed)) {
  uint8_t   ihl:4;        // header length
  uint8_t   ip:4;
  uint8_t   tos;         // service type
  uint16_t  total_len;
  uint16_t  id;
  uint16_t  frag_off;    // fragment offset
  uint8_t   ttl;         // time to live
  uint8_t   protocol;    // for: UDP = 17
  uint16_t  checksum;
  uint32_t  saddr;       // source address
  uint32_t  daddr;       // destination address
} ip_hdr_t;

typedef struct {
  int raw_sockfd;
} udp_socket_t;

udp_packet_t* create_udp_packet(uint16_t src_port, uint16_t dst_port, uint16_t *data,
                                size_t data_len, uint32_t src_ip, uint32_t dst_ip);

int verify_udp_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t *udp_packet, size_t udp_len);

// Send UDP packet using raw sockets
ssize_t send_udp_packet(int sockfd, udp_packet_t *packet, size_t packet_len,
                        struct sockaddr_in *dest);

ssize_t receive_udp_packet(int sockfd, udp_packet_t *buffer, size_t max_len,
                           struct sockaddr_in *src);

udp_socket_t* udp_create_socket(void);

void udp_close_socket(udp_socket_t *sock);

uint16_t ip_checksum(ip_hdr_t *ip_header);

ssize_t udp_send(udp_socket_t *sock, const char *dest_ip, uint16_t dest_port,
                 const char *src_ip, uint16_t src_port,
                 uint8_t *data, size_t data_len);

ssize_t udp_receive(udp_socket_t *sock, char *src_ip, uint16_t *src_port,
                    uint8_t *buffer, size_t buffer_len);

// #ifdef UDP_IMPLEMENTATIONS

uint16_t calculate_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t *udp_packet, size_t udp_len)
{
  uint32_t sum = 0;

  // Add pseudo-header (all values need to be in network byte order for calculation)
  sum += (src_ip >> 16) & 0xFFFF;
  sum += src_ip & 0xFFFF;
  sum += (dst_ip >> 16) & 0xFFFF;
  sum += dst_ip & 0xFFFF;
  
  // Protocol and length as 16-bit values in network byte order
  sum += htons(17);           // Protocol (UDP = 17)
  sum += htons(udp_len);      // UDP length

  // Add UDP header and data (as 16-bit words)
  uint16_t *data = (uint16_t *)udp_packet;
  size_t words = udp_len / 2;
    
  for (size_t i = 0; i < words; i++) {
    sum += data[i];  // Already in correct byte order from packet
  }

  // Handle odd byte if present
  if (udp_len % 2 == 1) {
    sum += ((uint16_t)udp_packet[udp_len - 1]) << 8;
  }
    
  // Fold 32-bit sum to 16 bits (add carries)
  while (sum >> 16) {
    sum = (sum & 0xFFFF) + (sum >> 16);
  }

  // Return one's complement
  return (uint16_t)~sum;
}

udp_packet_t* create_udp_packet(uint16_t src_port, uint16_t dst_port, uint16_t *data, size_t data_len, uint32_t src_ip, uint32_t dst_ip)
{
  size_t total_len = sizeof(udp_hdr_t) + data_len;
  udp_packet_t* packet = malloc(total_len);

  if (!packet) return NULL;

  packet->hdr.src_port = htons(src_port);
  packet->hdr.des_port = htons(dst_port);
  packet->hdr.len = htons(total_len);
  packet->hdr.checksum = 0;

  memcpy(packet->data, data, data_len);

  packet->hdr.checksum = calculate_checksum(src_ip, dst_ip, (uint8_t*)packet, total_len);
  return packet;
}

int verify_udp_checksum(uint32_t src_ip, uint32_t dst_ip, uint8_t *udp_packet, size_t udp_len)
{
  udp_packet_t *packet = (udp_packet_t *)udp_packet;
    uint16_t original_checksum = packet->hdr.checksum;
    packet->hdr.checksum = 0;
    uint16_t calculated = calculate_checksum(src_ip, dst_ip, udp_packet, udp_len);
    packet->hdr.checksum = original_checksum;
    return (original_checksum == calculated) ? 1 : UDP_INVALID_CHECKSUM;
}

// Returns the total bytes of data sent
ssize_t send_udp_packet(int sockfd, udp_packet_t *packet, size_t packet_len, struct sockaddr_in *dest)
{
  if (!packet || !dest || packet_len == 0)
  {
    fprintf(stderr, "[ERROR]: Invalid UDP Parameters\n");
    return UDP_INVALID_PARAM;
  }
  
  ssize_t bytes_sent = sendto(sockfd, packet, packet_len, 0, (struct sockaddr *)dest, sizeof(*dest));

  if (bytes_sent < 0) {
        perror("sendto failed");
        return UDP_SEND_ERR;
  }

  return bytes_sent;
}

// Returns total bytes received
ssize_t receive_udp_packet(int sockfd, udp_packet_t *buffer, size_t max_len,
                           struct sockaddr_in *src)
{
  if (!buffer || max_len == 0) {
        return UDP_INVALID_PARAM;
  }

  socklen_t src_len = sizeof(*src);
  ssize_t bytes_received = recvfrom(sockfd, buffer, max_len, 0, (struct sockaddr *)src, src ? &src_len : NULL);

  if (bytes_received < 0) {
        perror("recvfrom failed");
        return UDP_RECV_ERR;
  }

  // Basic sanity check
  if (bytes_received < sizeof(udp_hdr_t)) {
    fprintf(stderr, "Received packet too small\n");
    return UDP_RECV_ERR;
  }

  return bytes_received;
}

udp_socket_t* udp_create_socket(void)
{
  udp_socket_t *sock = malloc(sizeof(udp_socket_t));
  if (!sock) return NULL;

  sock->raw_sockfd = socket(AF_INET, SOCK_RAW, IPPROTO_UDP);  // IPPROTO_UDP -> Tells the kernel to only give the packets which has protocol field = 17, IPPROTO_RAW can also be used but then, UDP packets must be filtered out manually.

  if (sock->raw_sockfd < 0) {
    perror("Raw socket creation failed (need root/CAP_NET_RAW)");
    free(sock);
    return NULL;
  }

  int one = 1;

  if (setsockopt(sock->raw_sockfd, IPPROTO_IP, IP_HDRINCL, &one, sizeof(one)) < 0) {
    perror("setsockopt IP_HDRINCL failed");
    close(sock->raw_sockfd);
    free(sock);
    return NULL;
  }
  return sock;
}

void udp_close_socket(udp_socket_t *sock)
{
  if (sock) {
    close(sock->raw_sockfd);
    free(sock);
  }
}

uint16_t ip_checksum(ip_hdr_t* ip_hdr)
{
  uint32_t sum = 0;
  uint16_t *buf = (uint16_t *)ip_hdr;
  int len = sizeof(ip_hdr_t);

  for (int i = 0; i < len / 2; i++) {
    sum += buf[i];
  }

  return (uint16_t)~sum;
}

// #endif // UDP_IMPLEMENTATIONS
