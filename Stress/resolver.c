#include <arpa/inet.h>
#include <netdb.h>
#include <stdio.h>
#include <unistd.h>

int getnameinfo(const struct sockaddr *address, socklen_t length, char *host, socklen_t hostLength, char *service, socklen_t serviceLength, int flags) {
    usleep(20000);
    unsigned value = 0;
    if (address->sa_family == AF_INET) value = ntohl(((const struct sockaddr_in *)address)->sin_addr.s_addr);
    snprintf(host, hostLength, "host-%08x.stress.invalid", value);
    return 0;
}
