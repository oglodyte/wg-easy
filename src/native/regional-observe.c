#define _GNU_SOURCE
#include <arpa/inet.h>
#include <errno.h>
#include <inttypes.h>
#include <linux/netfilter/nf_tables.h>
#include <linux/netfilter/nfnetlink.h>
#include <linux/rtnetlink.h>
#include <net/if.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <poll.h>
#include <unistd.h>

#ifndef SO_NETNS_COOKIE
#include <asm/socket.h>
#endif

/* Read-only observations in the invoking process's network namespace. No
 * mutation messages are accepted. Reject interrupted or truncated dumps. */
static int open_netlink(int protocol)
{
    return socket(AF_NETLINK, SOCK_RAW | SOCK_CLOEXEC, protocol);
}

static int request(int fd, const struct nlmsghdr *hdr)
{
    const struct sockaddr_nl kernel = { .nl_family = AF_NETLINK };
    return sendto(fd, hdr, hdr->nlmsg_len, 0, (const struct sockaddr *)&kernel,
                  sizeof(kernel)) == (ssize_t)hdr->nlmsg_len ? 0 : -1;
}

static int receive(int fd, void *buf, size_t size)
{
    struct sockaddr_nl sender = {0};
    struct iovec io = { .iov_base = buf, .iov_len = size };
    struct msghdr msg = { .msg_name = &sender, .msg_namelen = sizeof(sender), .msg_iov = &io, .msg_iovlen = 1 };
    struct pollfd ready = { .fd = fd, .events = POLLIN };
    if (poll(&ready, 1, 4000) != 1 || !(ready.revents & POLLIN)) return -1;
    ssize_t count;
    do { count = recvmsg(fd, &msg, 0); } while (count < 0 && errno == EINTR);
    if (count <= 0 || sender.nl_pid != 0 || (msg.msg_flags & MSG_TRUNC)) return -1;
    return (int)count;
}

static int generation(int fd)
{
    struct { struct nlmsghdr h; struct nfgenmsg g; } req = {
        .h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct nfgenmsg)),
               .nlmsg_type = (NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_GETGEN,
               .nlmsg_flags = NLM_F_REQUEST, .nlmsg_seq = 1 },
        .g = { .nfgen_family = AF_UNSPEC, .version = NFNETLINK_V0 }
    };
    uint64_t cookie = 0;
    socklen_t size = sizeof(cookie);
    if (getsockopt(fd, SOL_SOCKET, SO_NETNS_COOKIE, &cookie, &size) != 0 ||
        size != sizeof(cookie) || !cookie || request(fd, &req.h) < 0) return -1;
    struct nlmsghdr buf[512];
    int bytes = receive(fd, buf, sizeof(buf));
    if (bytes < (int)NLMSG_LENGTH(sizeof(struct nfgenmsg)) || !NLMSG_OK(buf, bytes) ||
        buf->nlmsg_seq != 1 || buf->nlmsg_type != ((NFNL_SUBSYS_NFTABLES << 8) | NFT_MSG_NEWGEN)) return -1;
    int left = NLMSG_PAYLOAD(buf, sizeof(struct nfgenmsg));
    struct rtattr *a = (struct rtattr *)((char *)NLMSG_DATA(buf) + NLMSG_ALIGN(sizeof(struct nfgenmsg)));
    for (; RTA_OK(a, left); a = RTA_NEXT(a, left)) {
        if ((a->rta_type & NLA_TYPE_MASK) == NFTA_GEN_ID && RTA_PAYLOAD(a) == sizeof(uint32_t)) {
            uint32_t value;
            memcpy(&value, RTA_DATA(a), sizeof(value));
            return printf("%"PRIu64":%"PRIu32"\n", cookie, ntohl(value)) > 0 ? 0 : -1;
        }
    }
    return -1;
}

struct tables { uint32_t site, first, last; };
static int print_route(const struct nlmsghdr *h, const struct tables *owned, struct if_nameindex *devices)
{
    const struct rtmsg *r = NLMSG_DATA(h);
    uint32_t table = r->rtm_table, dev = 0;
    unsigned char dst[16] = {0};
    const size_t width = r->rtm_family == AF_INET ? 4 : 16;
    int extra = (r->rtm_type != RTN_UNICAST && r->rtm_type != RTN_UNREACHABLE) ||
                r->rtm_src_len || r->rtm_tos;
    int left = RTM_PAYLOAD(h);
    for (struct rtattr *a = RTM_RTA(r); RTA_OK(a, left); a = RTA_NEXT(a, left)) {
        switch (a->rta_type) {
        case RTA_TABLE:
        case RTA_OIF:
            if (RTA_PAYLOAD(a) != sizeof(uint32_t)) return -1;
            memcpy(a->rta_type == RTA_TABLE ? &table : &dev, RTA_DATA(a), sizeof(uint32_t));
            break;
        case RTA_DST:
            if (RTA_PAYLOAD(a) != width) return -1;
            memcpy(dst, RTA_DATA(a), width);
            break;
        case RTA_PRIORITY: {
            uint32_t metric;
            if (RTA_PAYLOAD(a) != sizeof(metric)) return -1;
            memcpy(&metric, RTA_DATA(a), sizeof(metric));
            /* ip route add without an explicit metric uses 1024 for IPv6. */
            if (metric != (r->rtm_family == AF_INET6 ? 1024u : 0u)) extra = 1;
            break;
        }
        case RTA_PREF:
            if (r->rtm_family != AF_INET6 || RTA_PAYLOAD(a) != 1 ||
                *(unsigned char *)RTA_DATA(a) != 0) extra = 1;
            break;
        case RTA_CACHEINFO: case RTA_PAD: break;
        default: extra = 1;
        }
    }
    if (left || r->rtm_dst_len > width * 8) return -1;
    if (table != owned->site && (table < owned->first || table > owned->last)) return 0;
    char address[INET6_ADDRSTRLEN];
    const char *ifname = "-";
    if (dev) {
        struct if_nameindex *d = devices;
        while (d->if_index && d->if_index != dev) ++d;
        if (!d->if_index) return -1;
        ifname = d->if_name;
    }
    if (!inet_ntop(r->rtm_family, dst, address, sizeof(address))) return -1;
    return printf("%u %u %u %c %s/%u %s\n", width == 4 ? 4 : 6, table,
                  r->rtm_protocol, extra ? '?' : (r->rtm_type == RTN_UNREACHABLE ? 'b' : 'u'),
                  address, r->rtm_dst_len, ifname) > 0 ? 0 : -1;
}

static int routes(int fd, int family, const struct tables *owned, struct if_nameindex *devices)
{
    struct { struct nlmsghdr h; struct rtmsg r; } req = {
        .h = { .nlmsg_len = NLMSG_LENGTH(sizeof(struct rtmsg)), .nlmsg_type = RTM_GETROUTE,
               .nlmsg_flags = NLM_F_REQUEST | NLM_F_DUMP, .nlmsg_seq = (uint32_t)family },
        .r = { .rtm_family = (unsigned char)family }
    };
    if (request(fd, &req.h)) return -1;
    struct nlmsghdr buf[8192];
    for (;;) {
        int bytes = receive(fd, buf, sizeof(buf));
        if (bytes < 0) return -1;
        for (struct nlmsghdr *h = buf; NLMSG_OK(h, bytes); h = NLMSG_NEXT(h, bytes)) {
            if (h->nlmsg_seq != (unsigned)family || (h->nlmsg_flags & NLM_F_DUMP_INTR)) return -1;
            if (h->nlmsg_type == NLMSG_DONE) {
                int status = 0;
                if (NLMSG_PAYLOAD(h, 0) >= sizeof(status)) memcpy(&status, NLMSG_DATA(h), sizeof(status));
                return status == 0 ? 0 : -1;
            }
            if (h->nlmsg_type != RTM_NEWROUTE || h->nlmsg_len < NLMSG_LENGTH(sizeof(struct rtmsg)) ||
                print_route(h, owned, devices)) return -1;
        }
        if (bytes) return -1;
    }
}

static int number(const char *text, uint32_t *out)
{
    char *last;
    errno = 0;
    unsigned long n = strtoul(text, &last, 10);
    if (errno || !*text || *last || n == 0 || n > UINT32_MAX) return -1;
    *out = (uint32_t)n;
    return 0;
}

int main(int argc, char **argv)
{
    int fd, result;
    if (argc == 2 && !strcmp(argv[1], "nft-generation")) {
        fd = open_netlink(NETLINK_NETFILTER);
        if (fd < 0) return 1;
        result = generation(fd);
    } else if (argc == 5 && !strcmp(argv[1], "routes")) {
        struct tables t;
        if (number(argv[2], &t.site) || number(argv[3], &t.first) || number(argv[4], &t.last) ||
            t.first > t.last) return 1;
        fd = open_netlink(NETLINK_ROUTE);
        if (fd < 0) return 1;
        struct if_nameindex *devices = if_nameindex();
        if (!devices) { close(fd); return 1; }
        result = routes(fd, AF_INET, &t, devices) || routes(fd, AF_INET6, &t, devices);
        if_freenameindex(devices);
    } else return 1;
    return close(fd) != 0 || result != 0 || fflush(stdout) != 0;
}
