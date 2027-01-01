#define _POSIX_C_SOURCE 200809L

#include <arpa/inet.h>
#include <ctype.h>
#include <errno.h>
#include <fcntl.h>
#include <netdb.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <strings.h>
#include <sys/socket.h>
#include <sys/time.h>
#include <sys/types.h>
#include <time.h>
#include <unistd.h>

#define MAX_PKT     8192
#define MAX_RECORDS 128
#define MAX_NAME    256
#define MAX_NS      16
#define MAX_IPS     32

typedef struct {
    char     name[MAX_NAME];
    uint16_t type;
    uint16_t cls;
    uint32_t ttl;
    uint16_t rdlen;
    size_t   rdata_off;
    int      section; /* 0 = ANSWER, 1 = AUTHORITY, 2 = ADDITIONAL */
} DnsRR;

typedef struct {
    uint8_t  raw[MAX_PKT];
    size_t   len;
    uint16_t id;
    uint16_t flags;
    uint16_t rcode;
    uint16_t qdcount;
    uint16_t ancount;
    uint16_t nscount;
    uint16_t arcount;
    int      has_opt;
    uint16_t opt_udp;
    uint8_t  opt_ver;
    uint16_t opt_flags;
    int      used_tcp;
    int      rr_truncated;
    long     rtt_ms;
    DnsRR    q_rr;
    DnsRR    rrs[MAX_RECORDS];
    size_t   rr_count;
} DnsResp;

typedef struct {
    uint8_t qbuf[512];
    size_t  qlen;
} HexCap;

typedef struct {
    uint16_t covered;
    uint8_t  alg;
    uint8_t  labels;
    uint32_t orig_ttl;
    uint32_t exp_ts;
    uint32_t inc_ts;
    uint16_t key_tag;
    char     signer[MAX_NAME];
    size_t   sig_off;
    size_t   sig_len;
} RrsigInfo;

typedef struct {
    uint16_t flags;
    uint8_t  proto;
    uint8_t  alg;
    uint16_t key_tag;
    int      has_sha256;
    uint8_t  sha256_digest[32];
} DnskeyInfo;

typedef struct {
    uint16_t key_tag;
    uint8_t  alg;
    uint8_t  digest_type;
    size_t   digest_off;
    size_t   digest_len;
} DsInfo;

typedef struct {
    uint32_t state[8];
    uint64_t total_bits;
    uint8_t  block[64];
    size_t   block_len;
} Sha256Ctx;

/* --- Dahili SHA-256 (FIPS 180-4, -lm gerektirmez) --- */

static uint32_t g_sha_h0[8];
static uint32_t g_sha_k[64];
static int      g_sha_ready = 0;

static uint32_t rotr32(uint32_t x, unsigned n) {
    return (x >> n) | (x << (32u - n));
}

static uint32_t root_frac_u32(unsigned p, int is_cube) {
    long double lo = 1.0L;
    long double hi = (long double)p;
    for (int i = 0; i < 128; i++) {
        long double mid = (lo + hi) * 0.5L;
        if (mid == lo || mid == hi) break;
        long double val = is_cube ? (mid * mid * mid) : (mid * mid);
        if (val <= (long double)p) {
            lo = mid;
        } else {
            hi = mid;
        }
    }
    uint32_t ipart = (uint32_t)lo;
    return (uint32_t)((lo - (long double)ipart) * 4294967296.0L);
}

static void sha256_init_tables(void) {
    if (g_sha_ready) return;
    unsigned found = 0;
    for (unsigned cand = 2; found < 64; cand++) {
        int is_prime = 1;
        for (unsigned d = 2; d * d <= cand; d++) {
            if (cand % d == 0) {
                is_prime = 0;
                break;
            }
        }
        if (!is_prime) continue;
        if (found < 8) {
            g_sha_h0[found] = root_frac_u32(cand, 0);
        }
        g_sha_k[found] = root_frac_u32(cand, 1);
        found++;
    }
    g_sha_ready = 1;
}

static void sha256_compress(Sha256Ctx *ctx, const uint8_t *blk) {
    uint32_t w[64];
    for (size_t i = 0; i < 16; i++) {
        w[i] = ((uint32_t)blk[i * 4] << 24) |
               ((uint32_t)blk[i * 4 + 1] << 16) |
               ((uint32_t)blk[i * 4 + 2] << 8) |
               ((uint32_t)blk[i * 4 + 3]);
    }
    for (size_t i = 16; i < 64; i++) {
        uint32_t s0 = rotr32(w[i - 15], 7) ^ rotr32(w[i - 15], 18) ^ (w[i - 15] >> 3);
        uint32_t s1 = rotr32(w[i - 2], 17) ^ rotr32(w[i - 2], 19) ^ (w[i - 2] >> 10);
        w[i] = w[i - 16] + s0 + w[i - 7] + s1;
    }

    uint32_t a = ctx->state[0], b = ctx->state[1];
    uint32_t c = ctx->state[2], d = ctx->state[3];
    uint32_t e = ctx->state[4], f = ctx->state[5];
    uint32_t g = ctx->state[6], h = ctx->state[7];

    for (size_t i = 0; i < 64; i++) {
        uint32_t big_s1 = rotr32(e, 6) ^ rotr32(e, 11) ^ rotr32(e, 25);
        uint32_t ch     = (e & f) ^ ((~e) & g);
        uint32_t t1     = h + big_s1 + ch + g_sha_k[i] + w[i];
        uint32_t big_s0 = rotr32(a, 2) ^ rotr32(a, 13) ^ rotr32(a, 22);
        uint32_t maj    = (a & b) ^ (a & c) ^ (b & c);
        uint32_t t2     = big_s0 + maj;

        h = g; g = f; f = e; e = d + t1;
        d = c; c = b; b = a; a = t1 + t2;
    }

    ctx->state[0] += a; ctx->state[1] += b;
    ctx->state[2] += c; ctx->state[3] += d;
    ctx->state[4] += e; ctx->state[5] += f;
    ctx->state[6] += g; ctx->state[7] += h;
}

static void sha256_init(Sha256Ctx *ctx) {
    sha256_init_tables();
    memcpy(ctx->state, g_sha_h0, sizeof(g_sha_h0));
    ctx->total_bits = 0;
    ctx->block_len  = 0;
}

static void sha256_update(Sha256Ctx *ctx, const uint8_t *data, size_t len) {
    if (len == 0) return;
    ctx->total_bits += (uint64_t)len * 8u;

    size_t offset = 0;
    while (offset < len) {
        size_t take = 64u - ctx->block_len;
        if (take > len - offset) take = len - offset;
        memcpy(ctx->block + ctx->block_len, data + offset, take);
        ctx->block_len += take;
        offset += take;
        if (ctx->block_len == 64u) {
            sha256_compress(ctx, ctx->block);
            ctx->block_len = 0;
        }
    }
}

static void sha256_final(Sha256Ctx *ctx, uint8_t out[32]) {
    ctx->block[ctx->block_len++] = 0x80;
    if (ctx->block_len > 56u) {
        memset(ctx->block + ctx->block_len, 0, 64u - ctx->block_len);
        sha256_compress(ctx, ctx->block);
        ctx->block_len = 0;
    }
    memset(ctx->block + ctx->block_len, 0, 56u - ctx->block_len);

    for (size_t i = 0; i < 8; i++) {
        ctx->block[56 + i] = (uint8_t)((ctx->total_bits >> (56u - i * 8u)) & 0xFFu);
    }
    sha256_compress(ctx, ctx->block);

    for (size_t i = 0; i < 8; i++) {
        out[i * 4]     = (uint8_t)((ctx->state[i] >> 24) & 0xFFu);
        out[i * 4 + 1] = (uint8_t)((ctx->state[i] >> 16) & 0xFFu);
        out[i * 4 + 2] = (uint8_t)((ctx->state[i] >> 8)  & 0xFFu);
        out[i * 4 + 3] = (uint8_t)(ctx->state[i] & 0xFFu);
    }
}

/* --- Genel yardimcilar --- */

static uint16_t read_u16(const uint8_t *p) {
    return (uint16_t)(((uint16_t)p[0] << 8) | p[1]);
}

static uint32_t read_u32(const uint8_t *p) {
    return ((uint32_t)p[0] << 24) |
           ((uint32_t)p[1] << 16) |
           ((uint32_t)p[2] << 8)  |
           (uint32_t)p[3];
}

static void write_u16(uint8_t *p, uint16_t v) {
    p[0] = (uint8_t)((v >> 8) & 0xFF);
    p[1] = (uint8_t)(v & 0xFF);
}

static void write_u32(uint8_t *p, uint32_t v) {
    p[0] = (uint8_t)((v >> 24) & 0xFF);
    p[1] = (uint8_t)((v >> 16) & 0xFF);
    p[2] = (uint8_t)((v >> 8) & 0xFF);
    p[3] = (uint8_t)(v & 0xFF);
}

static void copy_str(char *dst, size_t cap, const char *src) {
    if (cap == 0) return;
    size_t n = strlen(src);
    if (n >= cap) n = cap - 1;
    memcpy(dst, src, n);
    dst[n] = '\0';
}

static size_t append_str(char *dst, size_t cap, size_t pos, const char *s) {
    if (pos + 1 >= cap) return pos;
    size_t n = strlen(s);
    size_t avail = cap - pos - 1;
    if (n > avail) n = avail;
    memcpy(dst + pos, s, n);
    pos += n;
    dst[pos] = '\0';
    return pos;
}

static void normalize_domain(const char *in, char *out, size_t cap) {
    copy_str(out, cap, in);
    size_t len = strlen(out);
    while (len > 1 && out[len - 1] == '.') {
        out[--len] = '\0';
    }
    for (size_t i = 0; i < len; i++) {
        out[i] = (char)tolower((unsigned char)out[i]);
    }
}

static int is_all_digits(const char *s) {
    if (s[0] == '\0') return 0;
    for (size_t i = 0; s[i] != '\0'; i++) {
        if (!isdigit((unsigned char)s[i])) return 0;
    }
    return 1;
}

static uint16_t random_txid(void) {
    uint16_t id = 0;
    int fd = open("/dev/urandom", O_RDONLY);
    if (fd >= 0) {
        ssize_t r = read(fd, &id, sizeof(id));
        close(fd);
        if (r == (ssize_t)sizeof(id)) return id;
    }
    return (uint16_t)(getpid() ^ (unsigned)time(NULL));
}

static long elapsed_ms(const struct timespec *a, const struct timespec *b) {
    return (b->tv_sec - a->tv_sec) * 1000L +
           (b->tv_nsec - a->tv_nsec) / 1000000L;
}

static void sort_u32(uint32_t *arr, size_t n) {
    for (size_t i = 1; i < n; i++) {
        uint32_t key = arr[i];
        size_t j = i;
        while (j > 0 && arr[j - 1] > key) {
            arr[j] = arr[j - 1];
            j--;
        }
        arr[j] = key;
    }
}

static void sort_strings(char arr[][2048], size_t n) {
    char tmp[2048];
    for (size_t i = 1; i < n; i++) {
        copy_str(tmp, sizeof(tmp), arr[i]);
        size_t j = i;
        while (j > 0 && strcmp(arr[j - 1], tmp) > 0) {
            copy_str(arr[j], 2048, arr[j - 1]);
            j--;
        }
        copy_str(arr[j], 2048, tmp);
    }
}

static uint16_t str_to_type(const char *s) {
    if (strcasecmp(s, "A") == 0)      return 1;
    if (strcasecmp(s, "NS") == 0)     return 2;
    if (strcasecmp(s, "CNAME") == 0)  return 5;
    if (strcasecmp(s, "SOA") == 0)    return 6;
    if (strcasecmp(s, "MX") == 0)     return 15;
    if (strcasecmp(s, "TXT") == 0)    return 16;
    if (strcasecmp(s, "AAAA") == 0)   return 28;
    if (strcasecmp(s, "DS") == 0)     return 43;
    if (strcasecmp(s, "RRSIG") == 0)  return 46;
    if (strcasecmp(s, "DNSKEY") == 0) return 48;
    if (strcasecmp(s, "CAA") == 0)    return 257;
    return 0;
}

static const char *type_to_str(uint16_t t) {
    static char buf[16];
    switch (t) {
        case 1:   return "A";
        case 2:   return "NS";
        case 5:   return "CNAME";
        case 6:   return "SOA";
        case 15:  return "MX";
        case 16:  return "TXT";
        case 28:  return "AAAA";
        case 41:  return "OPT";
        case 43:  return "DS";
        case 46:  return "RRSIG";
        case 48:  return "DNSKEY";
        case 257: return "CAA";
        default:
            snprintf(buf, sizeof(buf), "TYPE%u", t);
            return buf;
    }
}

static const char *alg_to_str(uint8_t alg) {
    static char buf[16];
    switch (alg) {
        case 5:  return "RSASHA1";
        case 7:  return "RSASHA1-NSEC3";
        case 8:  return "RSASHA256";
        case 10: return "RSASHA512";
        case 13: return "ECDSAP256SHA256";
        case 14: return "ECDSAP384SHA384";
        case 15: return "ED25519";
        case 16: return "ED448";
        default:
            snprintf(buf, sizeof(buf), "ALG%u", alg);
            return buf;
    }
}

static const char *rcode_to_str(uint16_t rcode) {
    switch (rcode) {
        case 0: return "NOERROR";
        case 1: return "FORMERR";
        case 2: return "SERVFAIL";
        case 3: return "NXDOMAIN";
        case 4: return "NOTIMP";
        case 5: return "REFUSED";
        default: return "UNKNOWN";
    }
}

/* RFC 4034 Appendix B key tag hesabi */
static uint16_t calc_key_tag(const uint8_t *rd, uint16_t rdlen) {
    if (rdlen < 4) return 0;
    if (rd[3] == 1) {
        return (uint16_t)(((uint16_t)rd[rdlen - 3] << 8) | rd[rdlen - 2]);
    }
    uint32_t ac = 0;
    for (uint16_t i = 0; i < rdlen; i++) {
        ac += (i & 1) ? rd[i] : ((uint32_t)rd[i] << 8);
    }
    ac += (ac >> 16) & 0xFFFFu;
    return (uint16_t)(ac & 0xFFFFu);
}

static void format_dns_time(uint32_t ts, char *buf, size_t cap) {
    time_t t = (time_t)ts;
    struct tm tm_utc;
    if (gmtime_r(&t, &tm_utc) != NULL) {
        strftime(buf, cap, "%Y%m%d%H%M%S", &tm_utc);
    } else {
        snprintf(buf, cap, "%u", ts);
    }
}

static void format_utc_readable(uint32_t ts, char *buf, size_t cap) {
    time_t t = (time_t)ts;
    struct tm tm_utc;
    if (gmtime_r(&t, &tm_utc) != NULL) {
        strftime(buf, cap, "%Y-%m-%d %H:%M UTC", &tm_utc);
    } else {
        snprintf(buf, cap, "%u", ts);
    }
}

static void format_local_hms(char *buf, size_t cap) {
    time_t now = time(NULL);
    struct tm tm_loc;
    if (localtime_r(&now, &tm_loc) != NULL) {
        strftime(buf, cap, "%H:%M:%S", &tm_loc);
    } else {
        copy_str(buf, cap, "--:--:--");
    }
}

static void format_duration(int64_t secs, char *buf, size_t cap) {
    if (secs < 0) secs = 0;
    long long days  = (long long)(secs / 86400);
    long long hours = (long long)((secs % 86400) / 3600);
    long long mins  = (long long)((secs % 3600) / 60);
    if (days > 0) {
        snprintf(buf, cap, "%lld gun %lld saat", days, hours);
    } else if (hours > 0) {
        snprintf(buf, cap, "%lld saat %lld dk", hours, mins);
    } else {
        snprintf(buf, cap, "%lld dk", mins);
    }
}

static void print_json_str(const char *s) {
    putchar('"');
    while (*s != '\0') {
        unsigned char c = (unsigned char)*s++;
        switch (c) {
            case '"':  fputs("\\\"", stdout); break;
            case '\\': fputs("\\\\", stdout); break;
            case '\b': fputs("\\b", stdout);  break;
            case '\f': fputs("\\f", stdout);  break;
            case '\n': fputs("\\n", stdout);  break;
            case '\r': fputs("\\r", stdout);  break;
            case '\t': fputs("\\t", stdout);  break;
            default:
                if (c < 0x20) {
                    printf("\\u%04x", c);
                } else {
                    putchar((int)c);
                }
                break;
        }
    }
    putchar('"');
}

/* --- Tel formati kodlama / cozme --- */

static int encode_name(const char *domain, uint8_t *buf, size_t cap, size_t *written) {
    if (*domain == '\0') return -1;
    if (strcmp(domain, ".") == 0) {
        if (cap < 1) return -1;
        buf[0] = 0;
        *written = 1;
        return 0;
    }

    size_t pos = 0;
    const char *p = domain;
    while (*p != '\0') {
        const char *dot = strchr(p, '.');
        size_t len = dot ? (size_t)(dot - p) : strlen(p);
        if (len == 0 || len > 63) return -1;
        if (pos + 1 + len + 1 > cap || pos + 1 + len >= 255) return -1;

        buf[pos++] = (uint8_t)len;
        memcpy(buf + pos, p, len);
        pos += len;

        if (!dot) break;
        p = dot + 1;
        if (*p == '\0') break;
    }
    if (pos + 1 > cap) return -1;
    buf[pos++] = 0;
    *written = pos;
    return 0;
}

static int decode_name(const uint8_t *pkt, size_t pkt_len, size_t offset,
                       char *out, size_t out_size, size_t *next_offset) {
    size_t cur = offset;
    size_t pos = 0;
    int jumped = 0;
    int jumps = 0;

    for (;;) {
        if (cur >= pkt_len) return -1;
        uint8_t len = pkt[cur];

        if ((len & 0xC0) == 0xC0) {
            if (cur + 1 >= pkt_len) return -1;
            if (!jumped) {
                *next_offset = cur + 2;
                jumped = 1;
            }
            uint16_t ptr = (uint16_t)(((uint16_t)(len & 0x3F) << 8) | pkt[cur + 1]);
            if (ptr >= pkt_len) return -1;
            if (++jumps > 20) return -1;
            cur = ptr;
            continue;
        }
        if ((len & 0xC0) != 0) return -1;

        if (len == 0) {
            if (!jumped) *next_offset = cur + 1;
            break;
        }

        cur++;
        if (len > pkt_len - cur) return -1;
        if (pos + len + 2 > out_size) return -1;

        for (size_t i = 0; i < len; i++) {
            unsigned char c = pkt[cur + i];
            out[pos++] = isprint(c) ? (char)c : '?';
        }
        out[pos++] = '.';
        cur += len;
    }

    if (pos == 0) {
        if (out_size < 2) return -1;
        out[0] = '.';
        out[1] = '\0';
    } else {
        out[pos] = '\0';
    }
    return 0;
}

static size_t append_base64(char *dst, size_t cap, size_t pos,
                            const uint8_t *data, size_t len) {
    static const char tbl[] =
        "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    for (size_t i = 0; i < len; i += 3) {
        if (pos + 5 > cap) {
            return append_str(dst, cap, pos, "...");
        }
        uint32_t v = (uint32_t)data[i] << 16;
        if (i + 1 < len) v |= (uint32_t)data[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t)data[i + 2];

        dst[pos++] = tbl[(v >> 18) & 0x3F];
        dst[pos++] = tbl[(v >> 12) & 0x3F];
        dst[pos++] = (i + 1 < len) ? tbl[(v >> 6) & 0x3F] : '=';
        dst[pos++] = (i + 2 < len) ? tbl[v & 0x3F] : '=';
    }
    if (pos < cap) dst[pos] = '\0';
    return pos;
}

/* --- Ozel RDATA ayristiricilari --- */

static int extract_soa_serial(const DnsResp *r, const DnsRR *rr, uint32_t *serial_out) {
    if (rr->type != 6 || rr->rdata_off + rr->rdlen > r->len) return -1;
    char tmp[MAX_NAME];
    size_t off = rr->rdata_off;
    size_t end = rr->rdata_off + rr->rdlen;
    if (decode_name(r->raw, r->len, off, tmp, sizeof(tmp), &off) != 0 || off > end) {
        return -1;
    }
    if (decode_name(r->raw, r->len, off, tmp, sizeof(tmp), &off) != 0 || off + 20 > end) {
        return -1;
    }
    *serial_out = read_u32(r->raw + off);
    return 0;
}

static int extract_txt_joined(const DnsResp *r, const DnsRR *rr, char *out, size_t cap) {
    if (rr->type != 16 || cap == 0 || rr->rdata_off + rr->rdlen > r->len) return -1;
    const uint8_t *rd = r->raw + rr->rdata_off;
    size_t i = 0, pos = 0;
    while (i < rr->rdlen) {
        uint8_t slen = rd[i++];
        if (slen > rr->rdlen - i) return -1;
        for (uint8_t j = 0; j < slen && pos + 1 < cap; j++) {
            unsigned char c = rd[i + j];
            out[pos++] = isprint(c) ? (char)c : '?';
        }
        i += slen;
    }
    out[pos] = '\0';
    return 0;
}

static int extract_rrsig(const DnsResp *r, const DnsRR *rr, RrsigInfo *info) {
    if (rr->type != 46 || rr->rdlen < 18 || rr->rdata_off + rr->rdlen > r->len) {
        return -1;
    }
    const uint8_t *rd = r->raw + rr->rdata_off;
    info->covered  = read_u16(rd);
    info->alg      = rd[2];
    info->labels   = rd[3];
    info->orig_ttl = read_u32(rd + 4);
    info->exp_ts   = read_u32(rd + 8);
    info->inc_ts   = read_u32(rd + 12);
    info->key_tag  = read_u16(rd + 16);

    size_t sig_off = 0;
    if (decode_name(r->raw, r->len, rr->rdata_off + 18,
                    info->signer, sizeof(info->signer), &sig_off) != 0 ||
        sig_off > rr->rdata_off + rr->rdlen) {
        return -1;
    }
    info->sig_off = sig_off;
    info->sig_len = (rr->rdata_off + rr->rdlen) - sig_off;
    return 0;
}

static int extract_dnskey(const DnsResp *r, const DnsRR *rr, DnskeyInfo *info) {
    if (rr->type != 48 || rr->rdlen < 4 || rr->rdata_off + rr->rdlen > r->len) {
        return -1;
    }
    const uint8_t *rd = r->raw + rr->rdata_off;
    info->flags      = read_u16(rd);
    info->proto      = rd[2];
    info->alg        = rd[3];
    info->key_tag    = calc_key_tag(rd, rr->rdlen);
    info->has_sha256 = 0;
    return 0;
}

static int extract_ds(const DnsResp *r, const DnsRR *rr, DsInfo *info) {
    if (rr->type != 43 || rr->rdlen < 4 || rr->rdata_off + rr->rdlen > r->len) {
        return -1;
    }
    const uint8_t *rd = r->raw + rr->rdata_off;
    info->key_tag     = read_u16(rd);
    info->alg         = rd[2];
    info->digest_type = rd[3];
    info->digest_off  = rr->rdata_off + 4;
    info->digest_len  = rr->rdlen - 4;
    return 0;
}

static void format_rdata(const DnsResp *r, const DnsRR *rr, char *out, size_t cap) {
    if (cap == 0) return;
    out[0] = '\0';
    if (rr->rdata_off + rr->rdlen > r->len) {
        copy_str(out, cap, "<bozuk RDATA>");
        return;
    }

    const uint8_t *rd = r->raw + rr->rdata_off;
    char tmp[MAX_NAME];
    char tmp2[MAX_NAME];

    switch (rr->type) {
        case 1: /* A */
            if (rr->rdlen == 4 && inet_ntop(AF_INET, rd, tmp, sizeof(tmp))) {
                copy_str(out, cap, tmp);
            } else {
                copy_str(out, cap, "<gecersiz A>");
            }
            break;

        case 28: /* AAAA */
            if (rr->rdlen == 16 && inet_ntop(AF_INET6, rd, tmp, sizeof(tmp))) {
                copy_str(out, cap, tmp);
            } else {
                copy_str(out, cap, "<gecersiz AAAA>");
            }
            break;

        case 2: /* NS */
        case 5: { /* CNAME */
            size_t end_off = 0;
            if (decode_name(r->raw, r->len, rr->rdata_off,
                            tmp, sizeof(tmp), &end_off) == 0 &&
                end_off <= rr->rdata_off + rr->rdlen) {
                copy_str(out, cap, tmp);
            } else {
                copy_str(out, cap, "<gecersiz domain>");
            }
            break;
        }

        case 6: { /* SOA */
            size_t off = rr->rdata_off;
            size_t end = rr->rdata_off + rr->rdlen;
            if (decode_name(r->raw, r->len, off, tmp, sizeof(tmp), &off) == 0 &&
                off <= end &&
                decode_name(r->raw, r->len, off, tmp2, sizeof(tmp2), &off) == 0 &&
                off + 20 <= end) {
                snprintf(out, cap, "%s %s %u %u %u %u %u",
                         tmp, tmp2,
                         read_u32(r->raw + off),
                         read_u32(r->raw + off + 4),
                         read_u32(r->raw + off + 8),
                         read_u32(r->raw + off + 12),
                         read_u32(r->raw + off + 16));
            } else {
                copy_str(out, cap, "<gecersiz SOA>");
            }
            break;
        }

        case 15: { /* MX */
            size_t end_off = 0;
            if (rr->rdlen >= 3 &&
                decode_name(r->raw, r->len, rr->rdata_off + 2,
                            tmp, sizeof(tmp), &end_off) == 0 &&
                end_off <= rr->rdata_off + rr->rdlen) {
                snprintf(out, cap, "%u %s", read_u16(rd), tmp);
            } else {
                copy_str(out, cap, "<gecersiz MX>");
            }
            break;
        }

        case 16: { /* TXT */
            size_t i = 0, pos = 0;
            while (i < rr->rdlen) {
                uint8_t slen = rd[i++];
                if (slen > rr->rdlen - i) {
                    append_str(out, cap, pos, "<bozuk TXT>");
                    break;
                }
                if (i > 1) pos = append_str(out, cap, pos, " ");
                if (pos + 1 < cap) { out[pos++] = '"'; out[pos] = '\0'; }
                for (uint8_t j = 0; j < slen && pos + 2 < cap; j++) {
                    unsigned char c = rd[i + j];
                    if ((c == '"' || c == '\\') && pos + 3 < cap) {
                        out[pos++] = '\\';
                    }
                    out[pos++] = isprint(c) ? (char)c : '?';
                }
                if (pos + 1 < cap) { out[pos++] = '"'; out[pos] = '\0'; }
                i += slen;
            }
            break;
        }

        case 43: { /* DS */
            DsInfo info;
            if (extract_ds(r, rr, &info) != 0) {
                copy_str(out, cap, "<gecersiz DS>");
                break;
            }
            int n = snprintf(out, cap, "%u %u %u ",
                             info.key_tag, info.alg, info.digest_type);
            size_t pos = (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
            for (size_t i = 0; i < info.digest_len && pos + 3 < cap; i++) {
                n = snprintf(out + pos, cap - pos, "%02X",
                             r->raw[info.digest_off + i]);
                if (n > 0) pos += (size_t)n;
            }
            break;
        }

        case 46: { /* RRSIG */
            RrsigInfo info;
            if (extract_rrsig(r, rr, &info) != 0) {
                copy_str(out, cap, "<gecersiz RRSIG>");
                break;
            }
            char exp_buf[32], inc_buf[32];
            format_dns_time(info.exp_ts, exp_buf, sizeof(exp_buf));
            format_dns_time(info.inc_ts, inc_buf, sizeof(inc_buf));
            int n = snprintf(out, cap, "%s %u %u %u %s %s %u %s ",
                             type_to_str(info.covered), info.alg, info.labels,
                             info.orig_ttl, exp_buf, inc_buf, info.key_tag,
                             info.signer);
            size_t pos = (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
            append_base64(out, cap, pos, r->raw + info.sig_off, info.sig_len);
            break;
        }

        case 48: { /* DNSKEY */
            DnskeyInfo info;
            if (extract_dnskey(r, rr, &info) != 0) {
                copy_str(out, cap, "<gecersiz DNSKEY>");
                break;
            }
            int n = snprintf(out, cap, "%u %u %u ",
                             info.flags, info.proto, info.alg);
            size_t pos = (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
            append_base64(out, cap, pos, rd + 4, (size_t)(rr->rdlen - 4));
            break;
        }

        case 257: { /* CAA */
            if (rr->rdlen < 2 || 2u + rd[1] > rr->rdlen) {
                copy_str(out, cap, "<gecersiz CAA>");
                break;
            }
            uint8_t flags = rd[0];
            uint8_t tlen  = rd[1];
            snprintf(out, cap, "%u %.*s \"%.*s\"",
                     flags,
                     (int)tlen, (const char *)(rd + 2),
                     (int)(rr->rdlen - 2 - tlen),
                     (const char *)(rd + 2 + tlen));
            break;
        }

        default: {
            int n = snprintf(out, cap, "\\# %u", rr->rdlen);
            size_t pos = (n > 0 && (size_t)n < cap) ? (size_t)n : 0;
            for (uint16_t i = 0; i < rr->rdlen && i < 32 && pos + 4 < cap; i++) {
                n = snprintf(out + pos, cap - pos, " %02X", rd[i]);
                if (n > 0) pos += (size_t)n;
            }
            if (rr->rdlen > 32) append_str(out, cap, pos, " ...");
            break;
        }
    }
}

/* --- Paket olusturma, ag katmani ve parse --- */

static int build_query(uint8_t *buf, size_t cap, uint16_t txid,
                       const char *domain, uint16_t qtype,
                       int want_dnssec, int rd) {
    if (cap < 12) return -1;
    memset(buf, 0, 12);
    write_u16(buf + 0, txid);
    write_u16(buf + 2, rd ? 0x0100 : 0x0000);
    write_u16(buf + 4, 1);
    write_u16(buf + 10, want_dnssec ? 1 : 0);

    size_t off = 12, nlen = 0;
    if (encode_name(domain, buf + off, cap - off, &nlen) != 0) return -1;
    off += nlen;

    if (off + 4 > cap) return -1;
    write_u16(buf + off, qtype);
    write_u16(buf + off + 2, 1);
    off += 4;

    if (want_dnssec) {
        if (off + 11 > cap) return -1;
        buf[off++] = 0;
        write_u16(buf + off, 41);
        write_u16(buf + off + 2, 1232);
        write_u32(buf + off + 4, 0x00008000u);
        write_u16(buf + off + 8, 0);
        off += 10;
    }
    return (int)off;
}

static int connect_family(const char *server, const char *port,
                          int family, int socktype, int timeout_sec) {
    struct addrinfo hints;
    memset(&hints, 0, sizeof(hints));
    hints.ai_family = family;
    hints.ai_socktype = socktype;

    struct addrinfo *res = NULL;
    if (getaddrinfo(server, port, &hints, &res) != 0) return -1;

    int fd = -1;
    for (struct addrinfo *ai = res; ai != NULL; ai = ai->ai_next) {
        fd = socket(ai->ai_family, ai->ai_socktype, ai->ai_protocol);
        if (fd < 0) continue;
        struct timeval tv = { .tv_sec = timeout_sec, .tv_usec = 0 };
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof(tv));
        setsockopt(fd, SOL_SOCKET, SO_SNDTIMEO, &tv, sizeof(tv));
        if (connect(fd, ai->ai_addr, ai->ai_addrlen) == 0) break;
        close(fd);
        fd = -1;
    }
    freeaddrinfo(res);
    return fd;
}

static int connect_sock(const char *server, const char *port,
                        int socktype, int timeout_sec) {
    int fd = connect_family(server, port, AF_INET, socktype, timeout_sec);
    if (fd >= 0) return fd;
    return connect_family(server, port, AF_INET6, socktype, timeout_sec);
}

static int send_all(int fd, const uint8_t *buf, size_t len) {
    size_t sent = 0;
    while (sent < len) {
        ssize_t n = send(fd, buf + sent, len - sent, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        sent += (size_t)n;
    }
    return 0;
}

static int recv_all(int fd, uint8_t *buf, size_t len) {
    size_t got = 0;
    while (got < len) {
        ssize_t n = recv(fd, buf + got, len - got, 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            return -1;
        }
        if (n == 0) return -1;
        got += (size_t)n;
    }
    return 0;
}

static int parse_response(DnsResp *out) {
    if (out->len < 12) return -1;
    out->id      = read_u16(out->raw + 0);
    out->flags   = read_u16(out->raw + 2);
    out->rcode   = out->flags & 0x000F;
    out->qdcount = read_u16(out->raw + 4);
    out->ancount = read_u16(out->raw + 6);
    out->nscount = read_u16(out->raw + 8);
    out->arcount = read_u16(out->raw + 10);
    out->has_opt = 0;
    out->rr_count = 0;
    out->rr_truncated = 0;

    size_t off = 12;
    char name[MAX_NAME];

    for (uint16_t i = 0; i < out->qdcount; i++) {
        size_t next_off = 0;
        if (decode_name(out->raw, out->len, off, name, sizeof(name), &next_off) != 0 ||
            next_off + 4 > out->len) {
            return -1;
        }
        if (i == 0) {
            copy_str(out->q_rr.name, sizeof(out->q_rr.name), name);
            out->q_rr.type = read_u16(out->raw + next_off);
            out->q_rr.cls  = read_u16(out->raw + next_off + 2);
        }
        off = next_off + 4;
    }

    uint16_t counts[3] = { out->ancount, out->nscount, out->arcount };
    for (int s = 0; s < 3; s++) {
        for (uint16_t i = 0; i < counts[s]; i++) {
            size_t next_off = 0;
            if (decode_name(out->raw, out->len, off, name, sizeof(name), &next_off) != 0 ||
                next_off + 10 > out->len) {
                return -1;
            }
            uint16_t rr_type  = read_u16(out->raw + next_off);
            uint16_t rr_class = read_u16(out->raw + next_off + 2);
            uint32_t rr_ttl   = read_u32(out->raw + next_off + 4);
            uint16_t rdlen    = read_u16(out->raw + next_off + 8);
            size_t rdata_off  = next_off + 10;

            if (rdlen > out->len - rdata_off) return -1;

            if (s == 2 && rr_type == 41) {
                out->has_opt   = 1;
                out->opt_udp   = rr_class;
                out->opt_ver   = (uint8_t)((rr_ttl >> 16) & 0xFF);
                out->opt_flags = (uint16_t)(rr_ttl & 0xFFFF);
            } else if (out->rr_count < MAX_RECORDS) {
                DnsRR *rr = &out->rrs[out->rr_count++];
                copy_str(rr->name, sizeof(rr->name), name);
                rr->type      = rr_type;
                rr->cls       = rr_class;
                rr->ttl       = rr_ttl;
                rr->rdlen     = rdlen;
                rr->rdata_off = rdata_off;
                rr->section   = s;
            } else {
                out->rr_truncated = 1;
            }
            off = rdata_off + rdlen;
        }
    }
    return 0;
}

static int query_tcp(const char *server, const uint8_t *qbuf, size_t qlen,
                     uint16_t txid, int timeout_sec, DnsResp *out) {
    int fd = connect_sock(server, "53", SOCK_STREAM, timeout_sec);
    if (fd < 0) return -1;

    uint8_t len_prefix[2];
    write_u16(len_prefix, (uint16_t)qlen);
    if (send_all(fd, len_prefix, 2) != 0 || send_all(fd, qbuf, qlen) != 0) {
        close(fd);
        return -1;
    }

    if (recv_all(fd, len_prefix, 2) != 0) {
        close(fd);
        return -1;
    }
    uint16_t rlen = read_u16(len_prefix);
    if (rlen < 12 || rlen > MAX_PKT) {
        close(fd);
        return -1;
    }
    if (recv_all(fd, out->raw, rlen) != 0) {
        close(fd);
        return -1;
    }
    close(fd);

    if (read_u16(out->raw) != txid || (read_u16(out->raw + 2) & 0x8000) == 0) {
        return -1;
    }
    out->len = rlen;
    out->used_tcp = 1;
    return 0;
}

static int dns_query(const char *server, const char *domain, uint16_t qtype,
                     int want_dnssec, int rd, int timeout_sec,
                     DnsResp *out, HexCap *hcap) {
    char srv[MAX_NAME];
    normalize_domain(server, srv, sizeof(srv));

    uint16_t txid = random_txid();
    uint8_t qbuf[512];
    int qlen = build_query(qbuf, sizeof(qbuf), txid, domain, qtype, want_dnssec, rd);
    if (qlen < 0) return -1;

    if (hcap) {
        memcpy(hcap->qbuf, qbuf, (size_t)qlen);
        hcap->qlen = (size_t)qlen;
    }

    memset(out, 0, sizeof(*out));
    int fd = connect_sock(srv, "53", SOCK_DGRAM, timeout_sec);
    if (fd < 0) return -2;

    struct timespec t_start, t_end;
    clock_gettime(CLOCK_MONOTONIC, &t_start);

    if (send(fd, qbuf, (size_t)qlen, 0) != qlen) {
        close(fd);
        return -2;
    }

    ssize_t n = -1;
    for (int tries = 0; tries < 16; tries++) {
        n = recv(fd, out->raw, sizeof(out->raw), 0);
        if (n < 0) {
            if (errno == EINTR) continue;
            close(fd);
            return -2;
        }
        if (n >= 12 && read_u16(out->raw) == txid &&
            (read_u16(out->raw + 2) & 0x8000)) {
            break;
        }
        n = -1;
    }
    close(fd);

    if (n < 12) return -2;
    out->len = (size_t)n;
    out->used_tcp = 0;

    if (read_u16(out->raw + 2) & 0x0200) {
        (void)query_tcp(srv, qbuf, (size_t)qlen, txid, timeout_sec, out);
    }

    clock_gettime(CLOCK_MONOTONIC, &t_end);
    out->rtt_ms = elapsed_ms(&t_start, &t_end);

    if (parse_response(out) != 0) return -3;
    return 0;
}

static void print_hex_dump(const char *title, const uint8_t *buf, size_t len) {
    printf("\n;; %s (%zu byte)\n", title, len);
    for (size_t i = 0; i < len; i += 16) {
        printf("%04zx: ", i);
        for (size_t j = 0; j < 16; j++) {
            if (j == 8) putchar(' ');
            if (i + j < len) {
                printf("%02x ", buf[i + j]);
            } else {
                fputs("   ", stdout);
            }
        }
        fputs(" |", stdout);
        for (size_t j = 0; j < 16 && i + j < len; j++) {
            unsigned char c = buf[i + j];
            putchar(isprint(c) ? (char)c : '.');
        }
        puts("|");
    }
}

/* --- Ust bolge ve NS kesfi --- */

static size_t collect_ns_names(const DnsResp *r, char out[][MAX_NAME], size_t max_ns) {
    size_t count = 0;
    for (size_t i = 0; i < r->rr_count && count < max_ns; i++) {
        const DnsRR *rr = &r->rrs[i];
        if (rr->section == 0 && rr->type == 2) {
            char tmp[MAX_NAME];
            size_t end_off = 0;
            if (decode_name(r->raw, r->len, rr->rdata_off,
                            tmp, sizeof(tmp), &end_off) == 0) {
                normalize_domain(tmp, out[count], MAX_NAME);
                count++;
            }
        }
    }
    return count;
}

static int find_parent_zone(const char *resolver, const char *domain,
                            char *parent_out, size_t pcap,
                            char ns_out[][MAX_NAME], size_t max_ns,
                            size_t *ns_count) {
    DnsResp *tmp = calloc(1, sizeof(*tmp));
    if (!tmp) return -1;

    const char *p = strchr(domain, '.');
    while (p != NULL && p[1] != '\0') {
        const char *cand = p + 1;
        if (dns_query(resolver, cand, 2, 0, 1, 3, tmp, NULL) == 0 &&
            tmp->rcode == 0) {
            size_t n = collect_ns_names(tmp, ns_out, max_ns);
            if (n > 0) {
                copy_str(parent_out, pcap, cand);
                *ns_count = n;
                free(tmp);
                return 0;
            }
        }
        p = strchr(cand, '.');
    }

    free(tmp);
    return -1;
}

/* --- SPF / DMARC yardimcilari --- */

static int parse_dmarc_policy(const char *txt, char *out, size_t cap) {
    const char *p = txt;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t' || *p == ';') p++;
        if (strncasecmp(p, "p=", 2) == 0) {
            p += 2;
            size_t pos = 0;
            while (*p != '\0' && *p != ';' && *p != ' ' && *p != '\t' &&
                   pos + 1 < cap) {
                out[pos++] = (char)tolower((unsigned char)*p++);
            }
            out[pos] = '\0';
            return 0;
        }
        while (*p != '\0' && *p != ';') p++;
    }
    return -1;
}

static int spf_has_token(const char *txt, const char *tok) {
    size_t tlen = strlen(tok);
    const char *p = txt;
    while ((p = strstr(p, tok)) != NULL) {
        int left_ok  = (p == txt || p[-1] == ' ' || p[-1] == '\t');
        int right_ok = (p[tlen] == '\0' || p[tlen] == ' ' || p[tlen] == '\t');
        if (left_ok && right_ok) return 1;
        p += tlen;
    }
    return 0;
}

/* RFC 7208: tek SPF kaydindaki dogrudan DNS lookup mekanizmalarini say */
static int count_spf_lookups(const char *txt) {
    int lookups = 0;
    const char *p = txt;
    while (*p != '\0') {
        while (*p == ' ' || *p == '\t') p++;
        if (*p == '\0') break;
        const char *start = p;
        while (*p != '\0' && *p != ' ' && *p != '\t') p++;
        size_t len = (size_t)(p - start);
        if (len > 0 && (*start == '+' || *start == '-' || *start == '~' || *start == '?')) {
            start++;
            len--;
        }
        if ((len >= 8 && strncasecmp(start, "include:", 8) == 0) ||
            (len >= 7 && strncasecmp(start, "exists:", 7) == 0) ||
            (len >= 9 && strncasecmp(start, "redirect=", 9) == 0) ||
            (len == 1 && tolower((unsigned char)*start) == 'a') ||
            (len >= 2 && tolower((unsigned char)*start) == 'a' &&
                (start[1] == ':' || start[1] == '/')) ||
            (len == 2 && strncasecmp(start, "mx", 2) == 0) ||
            (len >= 3 && (strncasecmp(start, "mx:", 3) == 0 ||
                          strncasecmp(start, "mx/", 3) == 0)) ||
            (len == 3 && strncasecmp(start, "ptr", 3) == 0) ||
            (len >= 4 && strncasecmp(start, "ptr:", 4) == 0)) {
            lookups++;
        }
    }
    return lookups;
}

/* --- Mod 1: Standart sorgu --- */

static int cmd_query(const char *server, const char *domain, uint16_t qtype,
                     int want_dnssec, int short_mode, int show_hex) {
    DnsResp *resp = calloc(1, sizeof(*resp));
    if (!resp) {
        fprintf(stderr, "Hata: bellek ayrilamadi.\n");
        return 1;
    }

    HexCap hcap;
    memset(&hcap, 0, sizeof(hcap));
    int rc = dns_query(server, domain, qtype, want_dnssec, 1, 3,
                       resp, show_hex ? &hcap : NULL);
    if (rc != 0) {
        fprintf(stderr, "Hata: %s sorgusu basarisiz (%s).\n",
                server, (rc == -2) ? "baglanti / zaman asimi" : "bozuk paket");
        free(resp);
        return 1;
    }

    char rdata_buf[2048];
    if (short_mode) {
        for (size_t i = 0; i < resp->rr_count; i++) {
            const DnsRR *rr = &resp->rrs[i];
            if (rr->section == 0) {
                format_rdata(resp, rr, rdata_buf, sizeof(rdata_buf));
                puts(rdata_buf);
            }
        }
        int ret = (resp->rcode == 0) ? 0 : 1;
        free(resp);
        return ret;
    }

    printf(";; ->>HEADER<<- opcode: %u, status: %s, id: %u\n",
           (resp->flags >> 11) & 0x0F, rcode_to_str(resp->rcode), resp->id);
    printf(";; flags:%s%s%s%s%s%s%s; QUERY: %u, ANSWER: %u, AUTHORITY: %u, ADDITIONAL: %u\n",
           (resp->flags & 0x8000) ? " qr" : "",
           (resp->flags & 0x0400) ? " aa" : "",
           (resp->flags & 0x0200) ? " tc" : "",
           (resp->flags & 0x0100) ? " rd" : "",
           (resp->flags & 0x0080) ? " ra" : "",
           (resp->flags & 0x0020) ? " ad" : "",
           (resp->flags & 0x0010) ? " cd" : "",
           resp->qdcount, resp->ancount, resp->nscount, resp->arcount);
    if (resp->used_tcp) {
        puts(";; NOT: UDP yaniti kesildi (TC=1), otomatik TCP kullanildi.");
    } else if (resp->flags & 0x0200) {
        puts(";; UYARI: Yanit kesildi (TC=1) ve TCP fallback basarisiz oldu.");
    }

    if (resp->qdcount > 0) {
        printf("\n;; QUESTION SECTION:\n;%s\t\t%s\t%s\n",
               resp->q_rr.name,
               (resp->q_rr.cls == 1) ? "IN" : "CLASS?",
               type_to_str(resp->q_rr.type));
    }

    static const char *sec_names[3] = {
        "ANSWER SECTION", "AUTHORITY SECTION", "ADDITIONAL SECTION"
    };
    for (int s = 0; s < 3; s++) {
        int printed = 0;
        for (size_t i = 0; i < resp->rr_count; i++) {
            const DnsRR *rr = &resp->rrs[i];
            if (rr->section != s) continue;
            if (!printed) {
                printf("\n;; %s:\n", sec_names[s]);
                printed = 1;
            }
            format_rdata(resp, rr, rdata_buf, sizeof(rdata_buf));
            printf("%s\t%u\t%s\t%s\t%s\n",
                   rr->name, rr->ttl, (rr->cls == 1) ? "IN" : "?",
                   type_to_str(rr->type), rdata_buf);
        }
    }

    if (resp->rr_truncated) {
        puts(";; NOT: Cok fazla kayit geldi, ilk 128 kayit gosterildi.");
    }

    if (resp->has_opt) {
        printf("\n;; OPT PSEUDOSECTION:\n; EDNS: version: %u, flags:%s; udp: %u\n",
               resp->opt_ver, (resp->opt_flags & 0x8000) ? " do" : "", resp->opt_udp);
    }

    printf("\n;; Query time: %ld msec\n;; SERVER: %s#53 (%s)\n;; MSG SIZE rcvd: %zu\n",
           resp->rtt_ms, server, resp->used_tcp ? "TCP" : "UDP", resp->len);

    if (show_hex) {
        print_hex_dump("GONDERILEN PAKET", hcap.qbuf, hcap.qlen);
        print_hex_dump("GELEN PAKET", resp->raw, resp->len);
    }

    free(resp);
    return 0;
}

/* --- Mod 2: Tek komutta DNS & DNSSEC denetimi (audit) --- */

static int cmd_audit(const char *resolver, const char *raw_domain, int json_mode) {
    char domain[MAX_NAME];
    normalize_domain(raw_domain, domain, sizeof(domain));

    DnsResp *r  = calloc(1, sizeof(*r));
    DnsResp *r2 = calloc(1, sizeof(*r2));
    if (!r || !r2) {
        fprintf(stderr, "Hata: bellek ayrilamadi.\n");
        free(r);
        free(r2);
        return 2;
    }

    int errors = 0, warnings = 0, pending = 0;

    char     ns_names[MAX_NS][MAX_NAME];
    size_t   ns_count = 0;
    long     ns_rtt[MAX_NS];
    int      has_soa[MAX_NS] = {0};
    uint32_t soa_serial[MAX_NS] = {0};
    int      has_a_resp[MAX_NS] = {0};
    uint32_t ns_ips[MAX_NS][MAX_IPS];
    size_t   ns_ip_cnt[MAX_NS] = {0};
    int      soa_ok_cnt = 0, serial_mismatch = 0;
    uint32_t ref_serial = 0;
    size_t   a_ok_cnt = 0, ref_a_idx = 0;
    int      a_mismatch = 0;

    int        got_rrsig = 0;
    RrsigInfo  auth_rrsig;
    memset(&auth_rrsig, 0, sizeof(auth_rrsig));
    int64_t    rrsig_rem = 0, rrsig_warn_thresh = 0;
    const char *rrsig_status = "unsigned";

    DnskeyInfo keys[16];
    size_t     key_count = 0;

    char       parent[MAX_NAME];
    char       parent_ns[MAX_NS][MAX_NAME];
    size_t     parent_ns_cnt = 0;
    const char *used_parent_ns = NULL;
    DsInfo     ds_list[8];
    int        ds_tag_match[8] = {0};
    int        ds_crypto_ok[8] = {0};
    int        ds_crypto_fail[8] = {0};
    size_t     ds_count = 0;
    int        resolver_ad = 0, resolver_servfail = 0;

    char   aaaa_vals[16][128];
    size_t aaaa_cnt = 0;
    char   www_type[16] = "none";
    char   www_val[512] = "";
    char   spf_first[2048] = "";
    char   spf_policy[32] = "none";
    int    spf_count = 0, spf_lookups = 0;
    char   dmarc_val[2048] = "";
    char   dmarc_policy[32] = "none";
    char   mx_vals[16][512];
    size_t mx_cnt = 0;
    int    is_null_mx = 0;
    char   caa_vals[16][512];
    size_t caa_cnt = 0;

    parent[0] = '\0';
    for (size_t i = 0; i < MAX_NS; i++) ns_rtt[i] = -1;

    if (!json_mode) {
        printf("=== %s DNS & DNSSEC Denetimi ===\n", domain);
    }

    /* 1. NS listesi ve tutarlilik */
    if (dns_query(resolver, domain, 2, 0, 1, 3, r, NULL) != 0 || r->rcode != 0) {
        if (!json_mode) {
            printf("\n[HATA] %s icin NS kayitlari %s uzerinden alinamadi.\n",
                   domain, resolver);
        }
        errors++;
        goto finish;
    }
    ns_count = collect_ns_names(r, ns_names, MAX_NS);
    if (ns_count == 0) {
        if (!json_mode) {
            printf("\n[BILGI] %s icin kendi NS delegasyonu yok (alt alan adi olabilir).\n",
                   domain);
            puts("        Denetimi ana alan adi uzerinde calistir.");
        }
        pending++;
        goto finish;
    }

    if (!json_mode) puts("\n[NS & SOA Tutarliligi]");
    const char *first_ok_ns = NULL;

    for (size_t i = 0; i < ns_count; i++) {
        int soa_rc = dns_query(ns_names[i], domain, 6, 1, 0, 3, r, NULL);
        if (soa_rc == 0 && r->rcode == 0) {
            if (!first_ok_ns) first_ok_ns = ns_names[i];
            for (size_t j = 0; j < r->rr_count; j++) {
                const DnsRR *rr = &r->rrs[j];
                if (rr->section == 0 && rr->type == 6) {
                    if (extract_soa_serial(r, rr, &soa_serial[i]) == 0) {
                        has_soa[i] = 1;
                    }
                } else if (rr->section == 0 && rr->type == 46 && !got_rrsig) {
                    RrsigInfo tmp_sig;
                    if (extract_rrsig(r, rr, &tmp_sig) == 0 && tmp_sig.covered == 6) {
                        auth_rrsig = tmp_sig;
                        got_rrsig = 1;
                    }
                }
            }
        }

        int a_rc = dns_query(ns_names[i], domain, 1, 1, 0, 3, r2, NULL);
        ns_rtt[i] = (a_rc == 0) ? r2->rtt_ms : ((soa_rc == 0) ? r->rtt_ms : -1);
        if (a_rc == 0 && r2->rcode == 0) {
            has_a_resp[i] = 1;
            if (!first_ok_ns) first_ok_ns = ns_names[i];
            for (size_t j = 0; j < r2->rr_count; j++) {
                const DnsRR *rr = &r2->rrs[j];
                if (rr->section == 0 && rr->type == 1 &&
                    rr->rdlen == 4 && ns_ip_cnt[i] < MAX_IPS) {
                    uint32_t ip;
                    memcpy(&ip, r2->raw + rr->rdata_off, 4);
                    ns_ips[i][ns_ip_cnt[i]++] = ip;
                } else if (rr->section == 0 && rr->type == 46) {
                    RrsigInfo tmp_sig;
                    if (extract_rrsig(r2, rr, &tmp_sig) == 0 && tmp_sig.covered == 1) {
                        auth_rrsig = tmp_sig;
                        got_rrsig = 1;
                    }
                }
            }
            sort_u32(ns_ips[i], ns_ip_cnt[i]);
        }

        if (ns_rtt[i] < 0) {
            warnings++;
            if (!json_mode) printf("  %-24s yanit yok / zaman asimi\n", ns_names[i]);
        } else if (!json_mode) {
            if (has_soa[i]) {
                printf("  %-24s %3ld ms   SOA: %u   A sayisi: %zu\n",
                       ns_names[i], ns_rtt[i], soa_serial[i], ns_ip_cnt[i]);
            } else {
                printf("  %-24s %3ld ms   SOA: (yok)        A sayisi: %zu\n",
                       ns_names[i], ns_rtt[i], ns_ip_cnt[i]);
            }
        }
    }

    for (size_t i = 0; i < ns_count; i++) {
        if (!has_soa[i]) continue;
        if (soa_ok_cnt == 0) ref_serial = soa_serial[i];
        else if (soa_serial[i] != ref_serial) serial_mismatch = 1;
        soa_ok_cnt++;
    }
    if (soa_ok_cnt >= 2 && !serial_mismatch) {
        if (!json_mode) {
            printf("  [OK] Tum NS sunuculari ayni SOA serisini donuyor (%u).\n", ref_serial);
        }
    } else if (serial_mismatch) {
        warnings++;
        if (!json_mode) puts("  [UYARI] NS sunuculari arasinda SOA seri farki var.");
    } else if (!json_mode) {
        puts("  [BILGI] SOA tutarliligi icin yeterli NS yaniti alinamadi.");
    }

    for (size_t i = 0; i < ns_count; i++) {
        if (!has_a_resp[i]) continue;
        if (a_ok_cnt == 0) ref_a_idx = i;
        else if (ns_ip_cnt[i] != ns_ip_cnt[ref_a_idx] ||
                 memcmp(ns_ips[i], ns_ips[ref_a_idx],
                        ns_ip_cnt[i] * sizeof(uint32_t)) != 0) {
            a_mismatch = 1;
        }
        a_ok_cnt++;
    }
    if (a_ok_cnt >= 2 && !a_mismatch) {
        if (!json_mode) puts("  [OK] Tum NS sunuculari ayni A kayitlarini donuyor.");
    } else if (a_mismatch) {
        warnings++;
        if (!json_mode) puts("  [UYARI] NS sunuculari farkli A IP setleri donuyor (GeoDNS olabilir).");
    }

    /* 2. DNSSEC denetimi */
    if (!json_mode) puts("\n[DNSSEC]");
    time_t now = time(NULL);

    if (got_rrsig) {
        char exp_str[32], dur_str[64];
        format_utc_readable(auth_rrsig.exp_ts, exp_str, sizeof(exp_str));
        rrsig_rem = (int64_t)auth_rrsig.exp_ts - (int64_t)now;
        int64_t inc_diff = (int64_t)now - (int64_t)auth_rrsig.inc_ts;
        int64_t total_life = (int64_t)auth_rrsig.exp_ts - (int64_t)auth_rrsig.inc_ts;

        /* Akilli esik: toplam omrun %25'i (24 sa+ imzalarda en fazla 72 sa) */
        rrsig_warn_thresh = 48 * 3600;
        if (total_life > 0) {
            int64_t quarter = total_life / 4;
            if (total_life < 24 * 3600) {
                rrsig_warn_thresh = quarter;
            } else {
                rrsig_warn_thresh = (quarter < 72 * 3600) ? quarter : (72 * 3600);
            }
        }

        if (!json_mode) {
            printf("  [OK] Yetkili NS imzali (RRSIG %s, alg: %s, tag: %u)\n",
                   type_to_str(auth_rrsig.covered),
                   alg_to_str(auth_rrsig.alg),
                   auth_rrsig.key_tag);
        }

        if (inc_diff < 0) {
            rrsig_status = "not_yet_valid";
            errors++;
            if (!json_mode) puts("  [HATA] RRSIG baslangic tarihi henuz gelmemis!");
        } else if (rrsig_rem <= 0) {
            rrsig_status = "expired";
            errors++;
            if (!json_mode) printf("  [HATA] RRSIG suresi DOLMUS (%s)!\n", exp_str);
        } else if (rrsig_rem < rrsig_warn_thresh) {
            rrsig_status = "expiring_soon";
            warnings++;
            format_duration(rrsig_rem, dur_str, sizeof(dur_str));
            if (!json_mode) {
                printf("  [UYARI] RRSIG omrunun sonuna yaklasiyor: %s kaldi (%s)\n",
                       dur_str, exp_str);
            }
        } else {
            rrsig_status = "valid";
            format_duration(rrsig_rem, dur_str, sizeof(dur_str));
            if (!json_mode) {
                printf("  [OK] RRSIG gecerli: %s kaldi (bitis: %s)\n", dur_str, exp_str);
            }
        }
    } else if (!json_mode) {
        puts("  [BILGI] Yetkili NS uzerinde RRSIG gorunmedi (imzasiz).");
    }

    /* DNSKEY + RFC 4034 SHA-256 DS ozeti hesabi */
    uint8_t owner_wire[MAX_NAME];
    size_t  owner_wire_len = 0;
    int     have_wire = (encode_name(domain, owner_wire, sizeof(owner_wire),
                                     &owner_wire_len) == 0);

    if (first_ok_ns && dns_query(first_ok_ns, domain, 48, 1, 0, 3, r, NULL) == 0 &&
        r->rcode == 0) {
        for (size_t i = 0; i < r->rr_count && key_count < 16; i++) {
            const DnsRR *rr = &r->rrs[i];
            if (rr->section == 0 && rr->type == 48) {
                DnskeyInfo ki;
                if (extract_dnskey(r, rr, &ki) == 0) {
                    if (have_wire) {
                        Sha256Ctx sctx;
                        sha256_init(&sctx);
                        sha256_update(&sctx, owner_wire, owner_wire_len);
                        sha256_update(&sctx, r->raw + rr->rdata_off, rr->rdlen);
                        sha256_final(&sctx, ki.sha256_digest);
                        ki.has_sha256 = 1;
                    }
                    keys[key_count++] = ki;
                    if (!json_mode) {
                        const char *role = (ki.flags == 257) ? "KSK/CSK" :
                                           (ki.flags == 256) ? "ZSK" : "KEY";
                        printf("  [OK] DNSKEY bulundu (tag: %u, %s, alg: %s)\n",
                               ki.key_tag, role, alg_to_str(ki.alg));
                    }
                }
            }
        }
    }

    /* Ust bolgede onbelleksiz DS kontrolu + SHA-256 kriptografik dogrulama */
    if (find_parent_zone(resolver, domain, parent, sizeof(parent),
                         parent_ns, MAX_NS, &parent_ns_cnt) == 0) {
        for (size_t i = 0; i < parent_ns_cnt && i < 3; i++) {
            if (dns_query(parent_ns[i], domain, 43, 1, 0, 3, r, NULL) == 0 &&
                r->rcode == 0) {
                used_parent_ns = parent_ns[i];
                for (size_t j = 0; j < r->rr_count && ds_count < 8; j++) {
                    const DnsRR *rr = &r->rrs[j];
                    if (rr->section == 0 && rr->type == 43) {
                        DsInfo di;
                        if (extract_ds(r, rr, &di) == 0) {
                            ds_list[ds_count++] = di;
                        }
                    }
                }
                break;
            }
        }
    }

    if (!used_parent_ns) {
        warnings++;
        if (!json_mode) {
            puts("  [UYARI] Ust bolge yetkili sunucusuna ulasilamadi (DS kontrol edilemedi).");
        }
    } else if (ds_count > 0) {
        for (size_t d = 0; d < ds_count; d++) {
            for (size_t k = 0; k < key_count; k++) {
                if (keys[k].key_tag == ds_list[d].key_tag &&
                    keys[k].alg == ds_list[d].alg) {
                    ds_tag_match[d] = 1;
                    if (ds_list[d].digest_type == 2 &&
                        ds_list[d].digest_len == 32 &&
                        keys[k].has_sha256) {
                        if (memcmp(keys[k].sha256_digest,
                                   r->raw + ds_list[d].digest_off, 32) == 0) {
                            ds_crypto_ok[d] = 1;
                            break;
                        }
                    }
                }
            }
            if (ds_list[d].digest_type == 2 && ds_list[d].digest_len == 32 &&
                key_count > 0 && ds_tag_match[d] && !ds_crypto_ok[d]) {
                ds_crypto_fail[d] = 1;
            }

            if (ds_crypto_ok[d]) {
                if (!json_mode) {
                    printf("  [OK] Ust bolge (%s, %s) DS SHA-256 dogrulandi (tag: %u, alg: %s)\n",
                           parent, used_parent_ns, ds_list[d].key_tag,
                           alg_to_str(ds_list[d].alg));
                }
            } else if (ds_crypto_fail[d]) {
                errors++;
                if (!json_mode) {
                    printf("  [HATA] DS (tag: %u) SHA-256 ozeti DNSKEY ile ESLESMIYOR! (SERVFAIL riski)\n",
                           ds_list[d].key_tag);
                }
            } else if (ds_tag_match[d]) {
                if (!json_mode) {
                    printf("  [OK] Ust bolge (%s, %s) DS tag eslesti (tag: %u, digest tip: %u; yalnizca tag)\n",
                           parent, used_parent_ns, ds_list[d].key_tag,
                           ds_list[d].digest_type);
                }
            } else if (key_count > 0) {
                errors++;
                if (!json_mode) {
                    printf("  [HATA] Ust bolgedeki DS (tag: %u) DNSKEY kayitlariyla ESLESMIYOR!\n",
                           ds_list[d].key_tag);
                }
            } else if (!json_mode) {
                printf("  [BILGI] Ust bolge (%s) DS bulundu (tag: %u), DNSKEY alinamadi.\n",
                       parent, ds_list[d].key_tag);
            }
        }
    } else if (got_rrsig) {
        pending++;
        if (!json_mode) {
            printf("  [BEKLIYOR] Ust bolge (%s, %s) DS kaydi henuz yayinlanmamis.\n",
                   parent, used_parent_ns);
        }
    } else if (!json_mode) {
        printf("  [BILGI] Ust bolgede (%s) DS kaydi yok.\n", parent);
    }

    /* Resolver AD bayragi */
    if (dns_query(resolver, domain, 1, 1, 1, 3, r, NULL) == 0) {
        if (r->rcode == 2) {
            resolver_servfail = 1;
            errors++;
            if (!json_mode) {
                printf("  [HATA] Resolver (%s) SERVFAIL donuyor! DNSSEC zinciri kirik olabilir.\n",
                       resolver);
            }
        } else if (r->flags & 0x0020) {
            resolver_ad = 1;
            if (!json_mode) {
                printf("  [OK] Resolver (%s) uctan uca dogruladi ('ad' bayragi acik).\n",
                       resolver);
            }
        } else if (ds_count > 0) {
            pending++;
            if (!json_mode) {
                printf("  [BEKLIYOR] Resolver (%s) henuz 'ad' donmuyor (onbellek yenileniyor olabilir).\n",
                       resolver);
            }
        } else if (!json_mode) {
            printf("  [BILGI] Resolver (%s) 'ad' bayragi donmuyor.\n", resolver);
        }
    }

    /* 3. Kayitlar ve Hijyen Kontrolleri */
    if (!json_mode) puts("\n[Kayitlar & E-posta/Sertifika Hijyeni]");

    /* A */
    if (!json_mode) {
        fputs("  A      : ", stdout);
        if (a_ok_cnt > 0 && ns_ip_cnt[ref_a_idx] > 0) {
            char ip_str[INET_ADDRSTRLEN];
            for (size_t i = 0; i < ns_ip_cnt[ref_a_idx]; i++) {
                inet_ntop(AF_INET, &ns_ips[ref_a_idx][i], ip_str, sizeof(ip_str));
                printf("%s%s", (i > 0) ? ", " : "", ip_str);
            }
            putchar('\n');
        } else {
            puts("(yok)");
        }
    }

    /* AAAA */
    if (dns_query(resolver, domain, 28, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        for (size_t i = 0; i < r->rr_count && aaaa_cnt < 16; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 28) {
                format_rdata(r, &r->rrs[i], aaaa_vals[aaaa_cnt], sizeof(aaaa_vals[0]));
                aaaa_cnt++;
            }
        }
    }
    if (!json_mode) {
        fputs("  AAAA   : ", stdout);
        if (aaaa_cnt > 0) {
            for (size_t i = 0; i < aaaa_cnt; i++) {
                printf("%s%s", i ? ", " : "", aaaa_vals[i]);
            }
            putchar('\n');
        } else {
            puts("(yok)");
        }
    }

    /* www alt alan adi kontrolu */
    char www_name[MAX_NAME + 16];
    snprintf(www_name, sizeof(www_name), "www.%s", domain);
    if (dns_query(resolver, www_name, 5, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        for (size_t i = 0; i < r->rr_count; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 5) {
                copy_str(www_type, sizeof(www_type), "CNAME");
                format_rdata(r, &r->rrs[i], www_val, sizeof(www_val));
                break;
            }
        }
    }
    if (strcmp(www_type, "none") == 0) {
        if (dns_query(resolver, www_name, 1, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
            for (size_t i = 0; i < r->rr_count; i++) {
                if (r->rrs[i].section == 0 && r->rrs[i].type == 1) {
                    copy_str(www_type, sizeof(www_type), "A");
                    format_rdata(r, &r->rrs[i], www_val, sizeof(www_val));
                    break;
                }
            }
        }
    }
    if (strcmp(www_type, "none") == 0) {
        if (dns_query(resolver, www_name, 28, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
            for (size_t i = 0; i < r->rr_count; i++) {
                if (r->rrs[i].section == 0 && r->rrs[i].type == 28) {
                    copy_str(www_type, sizeof(www_type), "AAAA");
                    format_rdata(r, &r->rrs[i], www_val, sizeof(www_val));
                    break;
                }
            }
        }
    }
    if (!json_mode) {
        if (strcmp(www_type, "none") != 0) {
            printf("  WWW    : [OK] %s -> %s\n", www_type, www_val);
        } else {
            puts("  WWW    : [BILGI] Tanimli degil");
        }
    }

    /* SPF: coklu kayit + dogrudan lookup sayaci */
    if (dns_query(resolver, domain, 16, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        char txt[2048];
        for (size_t i = 0; i < r->rr_count; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 16 &&
                extract_txt_joined(r, &r->rrs[i], txt, sizeof(txt)) == 0 &&
                strncasecmp(txt, "v=spf1", 6) == 0 &&
                (txt[6] == ' ' || txt[6] == '\0')) {
                if (spf_count == 0) {
                    copy_str(spf_first, sizeof(spf_first), txt);
                    spf_lookups = count_spf_lookups(txt);
                    if (spf_has_token(txt, "-all")) {
                        copy_str(spf_policy, sizeof(spf_policy), "reject");
                    } else if (spf_has_token(txt, "~all")) {
                        copy_str(spf_policy, sizeof(spf_policy), "softfail");
                    } else if (spf_has_token(txt, "+all") || spf_has_token(txt, "?all")) {
                        copy_str(spf_policy, sizeof(spf_policy), "permissive");
                    } else {
                        copy_str(spf_policy, sizeof(spf_policy), "other");
                    }
                }
                spf_count++;
            }
        }
    }
    if (spf_count > 1) {
        errors++;
        if (!json_mode) {
            printf("  SPF    : [HATA] Birden fazla v=spf1 kaydi var (%d adet, RFC ihlali)!\n",
                   spf_count);
        }
    } else if (spf_count == 1) {
        int warn_spf = (spf_lookups > 10 ||
                        strcmp(spf_policy, "softfail") == 0 ||
                        strcmp(spf_policy, "permissive") == 0);
        if (warn_spf) warnings++;
        if (!json_mode) {
            const char *tag = warn_spf ? "[UYARI]" :
                              (strcmp(spf_policy, "reject") == 0 ? "[OK]" : "[BILGI]");
            printf("  SPF    : %s \"%s\" (policy: %s, dogrudan lookup: %d/10)\n",
                   tag, spf_first, spf_policy, spf_lookups);
        }
    } else if (!json_mode) {
        puts("  SPF    : [BILGI] Tanimli degil");
    }

    /* DMARC */
    char dmarc_name[MAX_NAME + 16];
    snprintf(dmarc_name, sizeof(dmarc_name), "_dmarc.%s", domain);
    if (dns_query(resolver, dmarc_name, 16, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        char txt[2048];
        for (size_t i = 0; i < r->rr_count; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 16 &&
                extract_txt_joined(r, &r->rrs[i], txt, sizeof(txt)) == 0 &&
                strncasecmp(txt, "v=DMARC1", 8) == 0 &&
                (txt[8] == ';' || txt[8] == ' ' || txt[8] == '\0')) {
                copy_str(dmarc_val, sizeof(dmarc_val), txt);
                if (parse_dmarc_policy(txt, dmarc_policy, sizeof(dmarc_policy)) != 0) {
                    copy_str(dmarc_policy, sizeof(dmarc_policy), "missing");
                }
                break;
            }
        }
    }
    if (dmarc_val[0] != '\0') {
        if (strcmp(dmarc_policy, "reject") == 0) {
            if (!json_mode) printf("  DMARC  : [OK] \"%s\" (p=reject)\n", dmarc_val);
        } else {
            warnings++;
            if (!json_mode) printf("  DMARC  : [UYARI] \"%s\" (p=%s)\n", dmarc_val, dmarc_policy);
        }
    } else if (!json_mode) {
        puts("  DMARC  : [BILGI] Tanimli degil");
    }

    /* MX */
    if (dns_query(resolver, domain, 15, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        for (size_t i = 0; i < r->rr_count && mx_cnt < 16; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 15) {
                format_rdata(r, &r->rrs[i], mx_vals[mx_cnt], sizeof(mx_vals[0]));
                mx_cnt++;
            }
        }
        if (mx_cnt == 1 && strcmp(mx_vals[0], "0 .") == 0) {
            is_null_mx = 1;
        }
    }
    if (!json_mode) {
        fputs("  MX     : ", stdout);
        if (is_null_mx) {
            puts("[OK] Null MX (0 .) - e-posta kabul edilmiyor");
        } else if (mx_cnt > 0) {
            for (size_t i = 0; i < mx_cnt; i++) {
                printf("%s%s", i ? ", " : "", mx_vals[i]);
            }
            putchar('\n');
        } else {
            puts("[BILGI] Tanimli degil (opsiyonel: Null MX 0 .)");
        }
    }

    /* CAA */
    if (dns_query(resolver, domain, 257, 0, 1, 3, r, NULL) == 0 && r->rcode == 0) {
        for (size_t i = 0; i < r->rr_count && caa_cnt < 16; i++) {
            if (r->rrs[i].section == 0 && r->rrs[i].type == 257) {
                format_rdata(r, &r->rrs[i], caa_vals[caa_cnt], sizeof(caa_vals[0]));
                caa_cnt++;
            }
        }
    }
    if (!json_mode) {
        fputs("  CAA    : ", stdout);
        if (caa_cnt > 0) {
            fputs("[OK] ", stdout);
            for (size_t i = 0; i < caa_cnt; i++) {
                printf("%s%s", i ? ", " : "", caa_vals[i]);
            }
            putchar('\n');
        } else {
            puts("[BILGI] Tanimli degil (opsiyonel)");
        }
    }

finish:
    if (json_mode) {
        puts("{");
        fputs("  \"domain\": ", stdout); print_json_str(domain); puts(",");
        fputs("  \"resolver\": ", stdout); print_json_str(resolver); puts(",");

        fputs("  \"ns\": [", stdout);
        for (size_t i = 0; i < ns_count; i++) {
            if (i > 0) fputs(", ", stdout);
            fputs("{\"name\": ", stdout);
            print_json_str(ns_names[i]);
            printf(", \"rtt_ms\": %ld, \"soa_serial\": %u, \"a_count\": %zu}",
                   ns_rtt[i], has_soa[i] ? soa_serial[i] : 0u, ns_ip_cnt[i]);
        }
        puts("],");

        printf("  \"soa_consistent\": %s,\n",
               (soa_ok_cnt >= 1 && !serial_mismatch) ? "true" : "false");
        printf("  \"a_consistent\": %s,\n",
               (a_ok_cnt >= 1 && !a_mismatch) ? "true" : "false");

        puts("  \"dnssec\": {");
        fputs("    \"rrsig\": {", stdout);
        if (got_rrsig) {
            fputs("\"present\": true, \"covered\": ", stdout);
            print_json_str(type_to_str(auth_rrsig.covered));
            fputs(", \"alg\": ", stdout);
            print_json_str(alg_to_str(auth_rrsig.alg));
            printf(", \"key_tag\": %u, \"status\": ", auth_rrsig.key_tag);
            print_json_str(rrsig_status);
            printf(", \"expires\": %u, \"remaining_sec\": %lld, \"warn_threshold_sec\": %lld",
                   auth_rrsig.exp_ts,
                   (long long)rrsig_rem,
                   (long long)rrsig_warn_thresh);
        } else {
            fputs("\"present\": false, \"status\": \"unsigned\"", stdout);
        }
        puts("},");

        fputs("    \"dnskeys\": [", stdout);
        for (size_t k = 0; k < key_count; k++) {
            if (k > 0) fputs(", ", stdout);
            const char *role = (keys[k].flags == 257) ? "KSK/CSK" :
                               (keys[k].flags == 256) ? "ZSK" : "KEY";
            printf("{\"key_tag\": %u, \"flags\": %u, \"alg\": ",
                   keys[k].key_tag, keys[k].flags);
            print_json_str(alg_to_str(keys[k].alg));
            fputs(", \"role\": ", stdout);
            print_json_str(role);
            putchar('}');
        }
        puts("],");

        fputs("    \"parent_zone\": ", stdout); print_json_str(parent); puts(",");
        fputs("    \"parent_ns\": ", stdout);
        print_json_str(used_parent_ns ? used_parent_ns : "");
        puts(",");

        fputs("    \"ds\": [", stdout);
        for (size_t d = 0; d < ds_count; d++) {
            if (d > 0) fputs(", ", stdout);
            printf("{\"key_tag\": %u, \"alg\": %u, \"digest_type\": %u, "
                   "\"tag_match\": %s, \"sha256_verified\": %s}",
                   ds_list[d].key_tag, ds_list[d].alg, ds_list[d].digest_type,
                   ds_tag_match[d] ? "true" : "false",
                   ds_crypto_ok[d] ? "true" : "false");
        }
        puts("],");

        printf("    \"resolver_ad\": %s,\n", resolver_ad ? "true" : "false");
        printf("    \"resolver_servfail\": %s\n", resolver_servfail ? "true" : "false");
        puts("  },");

        puts("  \"records\": {");
        fputs("    \"a\": [", stdout);
        if (a_ok_cnt > 0) {
            char ip_str[INET_ADDRSTRLEN];
            for (size_t i = 0; i < ns_ip_cnt[ref_a_idx]; i++) {
                if (i > 0) fputs(", ", stdout);
                inet_ntop(AF_INET, &ns_ips[ref_a_idx][i], ip_str, sizeof(ip_str));
                print_json_str(ip_str);
            }
        }
        puts("],");

        fputs("    \"aaaa\": [", stdout);
        for (size_t i = 0; i < aaaa_cnt; i++) {
            if (i > 0) fputs(", ", stdout);
            print_json_str(aaaa_vals[i]);
        }
        puts("],");

        fputs("    \"www\": {\"type\": ", stdout);
        print_json_str(www_type);
        fputs(", \"value\": ", stdout);
        print_json_str(www_val);
        puts("},");

        printf("    \"spf\": {\"count\": %d, \"policy\": ", spf_count);
        print_json_str(spf_policy);
        printf(", \"direct_lookups\": %d, \"value\": ", spf_lookups);
        print_json_str(spf_first);
        puts("},");

        fputs("    \"dmarc\": {\"policy\": ", stdout);
        print_json_str(dmarc_policy);
        fputs(", \"value\": ", stdout);
        print_json_str(dmarc_val);
        puts("},");

        printf("    \"mx\": {\"null_mx\": %s, \"values\": [", is_null_mx ? "true" : "false");
        for (size_t i = 0; i < mx_cnt; i++) {
            if (i > 0) fputs(", ", stdout);
            print_json_str(mx_vals[i]);
        }
        puts("]},");

        fputs("    \"caa\": [", stdout);
        for (size_t i = 0; i < caa_cnt; i++) {
            if (i > 0) fputs(", ", stdout);
            print_json_str(caa_vals[i]);
        }
        puts("]");
        puts("  },");

        printf("  \"summary\": {\"errors\": %d, \"warnings\": %d, \"pending\": %d}\n",
               errors, warnings, pending);
        puts("}");
    } else {
        printf("\nSonuc: %d hata, %d uyari, %d beklemede.\n",
               errors, warnings, pending);
    }

    free(r);
    free(r2);
    if (errors > 0) return 2;
    if (warnings > 0 || pending > 0) return 1;
    return 0;
}

/* --- Mod 3: Onbelleksiz yayilim izleyici (watch) --- */

static size_t build_answer_snapshot(const DnsResp *r, uint16_t qtype,
                                    char *out, size_t cap) {
    char items[32][2048];
    size_t cnt = 0;
    for (size_t i = 0; i < r->rr_count && cnt < 32; i++) {
        const DnsRR *rr = &r->rrs[i];
        if (rr->section == 0 && rr->type == qtype) {
            format_rdata(r, rr, items[cnt], sizeof(items[cnt]));
            cnt++;
        }
    }
    sort_strings(items, cnt);

    out[0] = '\0';
    size_t pos = 0;
    for (size_t i = 0; i < cnt; i++) {
        if (i > 0) pos = append_str(out, cap, pos, " | ");
        pos = append_str(out, cap, pos, items[i]);
    }
    return cnt;
}

static int cmd_watch(const char *explicit_server, const char *raw_domain,
                     uint16_t qtype, int interval_sec) {
    char domain[MAX_NAME];
    normalize_domain(raw_domain, domain, sizeof(domain));

    if (interval_sec < 5) {
        fprintf(stderr, "Not: yetkili sunuculari yormamak icin aralik 5 saniyeye cekildi.\n");
        interval_sec = 5;
    }

    char targets[MAX_NS][MAX_NAME];
    size_t target_cnt = 0;
    int direct_auth = 0;
    char zone_label[MAX_NAME + 32];

    if (explicit_server) {
        copy_str(targets[0], MAX_NAME, explicit_server);
        target_cnt = 1;
        direct_auth = 0;
        snprintf(zone_label, sizeof(zone_label), "ozel (%s)", explicit_server);
    } else if (qtype == 43) {
        char parent[MAX_NAME];
        if (find_parent_zone("1.1.1.1", domain, parent, sizeof(parent),
                             targets, MAX_NS, &target_cnt) != 0 ||
            target_cnt == 0) {
            fprintf(stderr, "Hata: %s icin ust bolge NS bulunamadi.\n", domain);
            return 1;
        }
        direct_auth = 1;
        snprintf(zone_label, sizeof(zone_label), "ust bolge (%s)", parent);
    } else {
        DnsResp *tmp = calloc(1, sizeof(*tmp));
        if (!tmp) return 1;
        if (dns_query("1.1.1.1", domain, 2, 0, 1, 3, tmp, NULL) == 0 &&
            tmp->rcode == 0) {
            target_cnt = collect_ns_names(tmp, targets, MAX_NS);
        }
        free(tmp);
        if (target_cnt == 0) {
            copy_str(targets[0], MAX_NAME, "1.1.1.1");
            target_cnt = 1;
            direct_auth = 0;
            copy_str(zone_label, sizeof(zone_label), "resolver (1.1.1.1)");
        } else {
            direct_auth = 1;
            copy_str(zone_label, sizeof(zone_label), "yetkili NS");
        }
    }

    DnsResp *r = calloc(1, sizeof(*r));
    if (!r) return 1;

    char prev_snap[4096];
    char cur_snap[4096];
    prev_snap[0] = '\0';
    int has_prev = 0;
    size_t idx = 0;
    char tbuf[16];

    printf("Izleniyor: %s %s [%s, aralik: %d sn, Ctrl+C ile cik]\n",
           domain, type_to_str(qtype), zone_label, interval_sec);
    fflush(stdout);

    for (;;) {
        const char *srv = targets[idx % target_cnt];
        idx++;
        format_local_hms(tbuf, sizeof(tbuf));

        int rc = dns_query(srv, domain, qtype, 1, direct_auth ? 0 : 1, 3, r, NULL);
        if (rc != 0) {
            printf("[%s] %s -> sorgu hatasi, sonraki denemede tekrar yoklanacak.\n",
                   tbuf, srv);
            fflush(stdout);
            sleep((unsigned)interval_sec);
            continue;
        }

        size_t cnt = build_answer_snapshot(r, qtype, cur_snap, sizeof(cur_snap));

        if (qtype == 43) {
            if (cnt > 0) {
                printf("[%s] %s -> BULUNDU! DS: %s\n", tbuf, srv, cur_snap);
                fflush(stdout);
                free(r);
                return 0;
            }
            printf("[%s] %s -> DS henuz yok (%s, bekliyor)\n",
                   tbuf, srv, rcode_to_str(r->rcode));
            fflush(stdout);
        } else {
            if (!has_prev) {
                copy_str(prev_snap, sizeof(prev_snap), cur_snap);
                has_prev = 1;
                printf("[%s] %s -> baslangic: %s\n",
                       tbuf, srv, cnt ? cur_snap : "(bos)");
                fflush(stdout);
            } else if (strcmp(cur_snap, prev_snap) != 0) {
                printf("[%s] %s -> DEGISTI!\n  eski: %s\n  yeni: %s\n",
                       tbuf, srv,
                       prev_snap[0] ? prev_snap : "(bos)",
                       cnt ? cur_snap : "(bos)");
                fflush(stdout);
                free(r);
                return 0;
            } else {
                printf("[%s] %s -> degisiklik yok (%s)\n",
                       tbuf, srv, cnt ? cur_snap : "(bos)");
                fflush(stdout);
            }
        }
        sleep((unsigned)interval_sec);
    }
}

/* --- CLI --- */

static void usage(const char *prog) {
    fprintf(stderr,
            "Kullanim:\n"
            "  %s [@sunucu] [+dnssec] [+short] [+hex] <domain> [TIP]\n"
            "  %s [@sunucu] audit [--json] <domain>\n"
            "  %s [@sunucu] watch <TIP> <domain> [saniye]\n"
            "\nOrnekler:\n"
            "  %s audit yontha.tr\n"
            "  %s audit --json cloudflare.com\n"
            "  %s watch DS yontha.tr 60\n"
            "  %s @1.1.1.1 +dnssec yontha.tr A\n"
            "  %s +hex yontha.tr A\n",
            prog, prog, prog, prog, prog, prog, prog, prog);
}

int main(int argc, char **argv) {
    if (argc < 2) {
        usage(argv[0]);
        return 1;
    }

    const char *explicit_server = NULL;
    const char *pos[8];
    size_t pos_cnt = 0;
    int want_dnssec = 0;
    int short_mode  = 0;
    int show_hex    = 0;
    int json_mode   = 0;

    for (int i = 1; i < argc; i++) {
        const char *arg = argv[i];
        if (arg[0] == '@') {
            if (arg[1] == '\0') { usage(argv[0]); return 1; }
            explicit_server = arg + 1;
        } else if (strcmp(arg, "+dnssec") == 0) {
            want_dnssec = 1;
        } else if (strcmp(arg, "+short") == 0) {
            short_mode = 1;
        } else if (strcmp(arg, "+hex") == 0) {
            show_hex = 1;
        } else if (strcmp(arg, "--json") == 0 || strcmp(arg, "+json") == 0) {
            json_mode = 1;
        } else if (strcmp(arg, "-h") == 0 || strcmp(arg, "--help") == 0) {
            usage(argv[0]);
            return 0;
        } else if (arg[0] == '+' || arg[0] == '-') {
            fprintf(stderr, "Bilinmeyen secenek: %s\n", arg);
            return 1;
        } else if (pos_cnt < 8) {
            pos[pos_cnt++] = arg;
        } else {
            usage(argv[0]);
            return 1;
        }
    }

    if (pos_cnt == 0) {
        usage(argv[0]);
        return 1;
    }

    if (strcmp(pos[0], "audit") == 0) {
        if (pos_cnt != 2) { usage(argv[0]); return 1; }
        return cmd_audit(explicit_server ? explicit_server : "1.1.1.1", pos[1], json_mode);
    }

    if (strcmp(pos[0], "watch") == 0) {
        const char *domain = NULL;
        uint16_t qtype = 0;
        int interval = 30;
        for (size_t i = 1; i < pos_cnt; i++) {
            if (qtype == 0 && str_to_type(pos[i]) != 0) {
                qtype = str_to_type(pos[i]);
            } else if (is_all_digits(pos[i])) {
                unsigned long v = strtoul(pos[i], NULL, 10);
                interval = (v > 3600) ? 3600 : (int)v;
            } else if (!domain) {
                domain = pos[i];
            } else {
                usage(argv[0]);
                return 1;
            }
        }
        if (!domain) { usage(argv[0]); return 1; }
        if (qtype == 0) qtype = 1;
        return cmd_watch(explicit_server, domain, qtype, interval);
    }

    const char *domain = NULL;
    uint16_t qtype = 1;
    int type_set = 0;
    for (size_t i = 0; i < pos_cnt; i++) {
        if (!type_set && str_to_type(pos[i]) != 0) {
            qtype = str_to_type(pos[i]);
            type_set = 1;
        } else if (!domain) {
            domain = pos[i];
        } else {
            usage(argv[0]);
            return 1;
        }
    }
    if (!domain) { usage(argv[0]); return 1; }

    return cmd_query(explicit_server ? explicit_server : "1.1.1.1",
                     domain, qtype, want_dnssec, short_mode, show_hex);
}
