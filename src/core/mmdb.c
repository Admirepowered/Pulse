#include "core/mmdb.h"
#include "core/platform.h"
#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

/*
 * Standard MaxMind DB v2 reader (RFC / MaxMind DB File Format Specification).
 * Supports GeoLite2-Country / Country.mmdb (IPv4 & IPv6, 24/28/32-bit records).
 */

#define MMDB_DATA_SEPARATOR_SIZE 16u
#define MMDB_META_MARKER_LEN 14u

static const uint8_t k_mmdb_meta_marker[MMDB_META_MARKER_LEN] = {
    0xab, 0xcd, 0xef, 'M', 'a', 'x', 'M', 'i', 'n', 'd', '.', 'c', 'o', 'm'
};

struct mmdb_s {
    uint8_t*  data;
    size_t    file_size;
    uint32_t  data_section_start; /* Start of data section (after 16-byte separator) */
    uint32_t  data_section_size;
    uint32_t  node_count;
    uint32_t  record_size;
    uint32_t  node_size_bytes;
    int       ip_version;
};

static uint32_t read_be_u32(const uint8_t* p, uint32_t nbytes) {
    uint32_t v = 0;
    for (uint32_t i = 0; i < nbytes && i < 4; ++i) {
        v = (v << 8) | p[i];
    }
    return v;
}

static uint32_t tree_read_record(const mmdb* db, uint32_t node, int right) {
    if (db->record_size == 24) {
        const uint8_t* p = db->data + (size_t)node * 6u + (right ? 3u : 0u);
        return ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
    }
    if (db->record_size == 28) {
        const uint8_t* p = db->data + (size_t)node * 7u;
        if (!right) {
            return (((uint32_t)(p[3] >> 4)) << 24) | ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2];
        } else {
            return (((uint32_t)(p[3] & 0x0Fu)) << 24) | ((uint32_t)p[4] << 16) | ((uint32_t)p[5] << 8) | p[6];
        }
    }
    if (db->record_size == 32) {
        const uint8_t* p = db->data + (size_t)node * 8u + (right ? 4u : 0u);
        return read_be_u32(p, 4);
    }
    return 0;
}

typedef enum {
    MMDB_T_EXTENDED = 0,
    MMDB_T_POINTER  = 1,
    MMDB_T_UTF8     = 2,
    MMDB_T_DOUBLE   = 3,
    MMDB_T_BYTES    = 4,
    MMDB_T_UINT16   = 5,
    MMDB_T_UINT32   = 6,
    MMDB_T_MAP      = 7,
    MMDB_T_INT32    = 8,
    MMDB_T_UINT64   = 9,
    MMDB_T_UINT128  = 10,
    MMDB_T_ARRAY    = 11,
    MMDB_T_CACHE    = 12,
    MMDB_T_END      = 13,
    MMDB_T_BOOL     = 14,
    MMDB_T_FLOAT    = 15
} MmdbType;

typedef struct {
    int            type;
    uint32_t       size;
    uint32_t       ptr_offset;
    const uint8_t* payload;
    size_t         next_off; /* offset in base buffer after this header (+ scalar payload, NOT map/array children) */
} MmdbHeader;

static int decode_header(const uint8_t* base, size_t limit, size_t off, MmdbHeader* out) {
    if (off >= limit) return -1;
    memset(out, 0, sizeof(*out));
    uint8_t ctrl = base[off++];
    int type = (ctrl >> 5) & 7;

    if (type == MMDB_T_POINTER) {
        int ptr_size = ((ctrl >> 3) & 3);
        uint32_t v = ctrl & 7u;
        if (off + (size_t)ptr_size + 1u > limit) return -1;
        if (ptr_size == 0) {
            out->ptr_offset = (v << 8) | base[off++];
        } else if (ptr_size == 1) {
            uint32_t b = ((uint32_t)base[off] << 8) | base[off + 1];
            off += 2;
            out->ptr_offset = ((v << 16) | b) + 2048u;
        } else if (ptr_size == 2) {
            uint32_t b = ((uint32_t)base[off] << 16) | ((uint32_t)base[off + 1] << 8) | base[off + 2];
            off += 3;
            out->ptr_offset = ((v << 24) | b) + 526336u;
        } else {
            out->ptr_offset = read_be_u32(base + off, 4);
            off += 4;
        }
        out->type = MMDB_T_POINTER;
        out->next_off = off;
        return 0;
    }

    if (type == MMDB_T_EXTENDED) {
        if (off >= limit) return -1;
        type = (int)base[off++] + 7;
    }

    uint32_t sz = ctrl & 0x1Fu;
    if (type != MMDB_T_BOOL) {
        if (sz == 29) {
            if (off + 1 > limit) return -1;
            sz = 29u + base[off++];
        } else if (sz == 30) {
            if (off + 2 > limit) return -1;
            sz = 285u + (((uint32_t)base[off] << 8) | base[off + 1]);
            off += 2;
        } else if (sz == 31) {
            if (off + 3 > limit) return -1;
            sz = 65821u + (((uint32_t)base[off] << 16) | ((uint32_t)base[off + 1] << 8) | base[off + 2]);
            off += 3;
        }
    }

    out->type = type;
    out->size = sz;
    out->payload = base + off;

    switch (type) {
        case MMDB_T_MAP:
        case MMDB_T_ARRAY:
        case MMDB_T_BOOL:
            out->next_off = off;
            return 0;
        default:
            if (off + sz > limit) return -1;
            out->next_off = off + sz;
            return 0;
    }
}

/* Recursively skip one complete MMDB value (including nested maps & arrays). */
static int skip_value(const uint8_t* base, size_t limit, size_t off, size_t* out_next, int depth) {
    if (depth > 32) return -1;
    MmdbHeader h;
    if (decode_header(base, limit, off, &h) != 0) return -1;
    size_t cur = h.next_off;
    if (h.type == MMDB_T_MAP) {
        for (uint32_t i = 0; i < h.size; ++i) {
            if (skip_value(base, limit, cur, &cur, depth + 1) != 0) return -1; /* key */
            if (skip_value(base, limit, cur, &cur, depth + 1) != 0) return -1; /* value */
        }
    } else if (h.type == MMDB_T_ARRAY) {
        for (uint32_t i = 0; i < h.size; ++i) {
            if (skip_value(base, limit, cur, &cur, depth + 1) != 0) return -1;
        }
    }
    *out_next = cur;
    return 0;
}

static int decode_deref(const uint8_t* base, size_t limit, size_t off, MmdbHeader* out, int depth) {
    if (depth > 8) return -1;
    if (decode_header(base, limit, off, out) != 0) return -1;
    if (out->type == MMDB_T_POINTER) {
        return decode_deref(base, limit, out->ptr_offset, out, depth + 1);
    }
    return 0;
}

static int map_find_key_offset(const uint8_t* ds, size_t ds_len, size_t map_off,
                               const char* key_name, size_t* out_val_off) {
    MmdbHeader mh;
    if (decode_deref(ds, ds_len, map_off, &mh, 0) != 0) return -1;
    if (mh.type != MMDB_T_MAP) return -1;

    size_t key_len = strlen(key_name);
    size_t cur = mh.next_off;
    for (uint32_t i = 0; i < mh.size; ++i) {
        MmdbHeader kh_raw, kh_val;
        if (decode_header(ds, ds_len, cur, &kh_raw) != 0) return -1;
        if (decode_deref(ds, ds_len, cur, &kh_val, 0) != 0) return -1;

        size_t val_off = kh_raw.next_off;
        size_t after_val = 0;
        if (skip_value(ds, ds_len, val_off, &after_val, 0) != 0) return -1;

        if (kh_val.type == MMDB_T_UTF8 && kh_val.size == key_len &&
            memcmp(kh_val.payload, key_name, key_len) == 0) {
            *out_val_off = val_off;
            return 0;
        }
        cur = after_val;
    }
    return -1;
}

static int parse_metadata_at(mmdb* db, size_t meta_start) {
    const uint8_t* meta = db->data + meta_start;
    size_t meta_len = db->file_size - meta_start;

    MmdbHeader mh;
    if (decode_header(meta, meta_len, 0, &mh) != 0 || mh.type != MMDB_T_MAP) {
        return -1;
    }

    size_t cur = mh.next_off;
    for (uint32_t i = 0; i < mh.size; ++i) {
        MmdbHeader kh, vh;
        if (decode_header(meta, meta_len, cur, &kh) != 0) return -1;
        size_t val_off = kh.next_off;
        if (decode_header(meta, meta_len, val_off, &vh) != 0) return -1;

        size_t after_val = 0;
        if (skip_value(meta, meta_len, val_off, &after_val, 0) != 0) return -1;

        if (kh.type == MMDB_T_UTF8 &&
            (vh.type == MMDB_T_UINT16 || vh.type == MMDB_T_UINT32)) {
            uint32_t num = read_be_u32(vh.payload, vh.size);
            if (kh.size == 10 && memcmp(kh.payload, "node_count", 10) == 0) {
                db->node_count = num;
            } else if (kh.size == 11 && memcmp(kh.payload, "record_size", 11) == 0) {
                db->record_size = num;
            } else if (kh.size == 10 && memcmp(kh.payload, "ip_version", 10) == 0) {
                db->ip_version = (int)num;
            }
        }
        cur = after_val;
    }

    if (db->node_count == 0 ||
        (db->record_size != 24 && db->record_size != 28 && db->record_size != 32)) {
        return -1;
    }
    if (db->ip_version != 4 && db->ip_version != 6) {
        db->ip_version = 6;
    }
    db->node_size_bytes = db->record_size * 2u / 8u;
    size_t tree_bytes = (size_t)db->node_count * (size_t)db->node_size_bytes;
    if (tree_bytes + MMDB_DATA_SEPARATOR_SIZE >= meta_start) {
        return -1;
    }
    db->data_section_start = (uint32_t)(tree_bytes + MMDB_DATA_SEPARATOR_SIZE);
    db->data_section_size = (uint32_t)(meta_start - db->data_section_start);
    return 0;
}

int mmdb_open(const char* path, mmdb** out) {
    if (!path || !out) return -1;
    *out = NULL;

    FILE* fp = fopen(path, "rb");
    if (!fp) return -1;

    fseek(fp, 0, SEEK_END);
    long sz_l = ftell(fp);
    fseek(fp, 0, SEEK_SET);
    if (sz_l < 32 || sz_l > 256L * 1024L * 1024L) {
        fclose(fp);
        return -1;
    }
    size_t file_len = (size_t)sz_l;

    mmdb* db = (mmdb*)calloc(1, sizeof(*db));
    if (!db) { fclose(fp); return -1; }
    db->data = (uint8_t*)malloc(file_len);
    db->file_size = file_len;
    if (!db->data) { free(db); fclose(fp); return -1; }

    if (fread(db->data, 1, file_len, fp) != file_len) {
        fclose(fp);
        mmdb_close(db);
        return -1;
    }
    fclose(fp);

    /* Search backwards within last 128 KB for "\xab\xcd\xefMaxMind.com" */
    size_t search_min = file_len > 131072u ? (file_len - 131072u) : 0u;
    size_t meta_start = 0;
    bool found = false;
    for (size_t pos = file_len - MMDB_META_MARKER_LEN; pos >= search_min; --pos) {
        if (memcmp(db->data + pos, k_mmdb_meta_marker, MMDB_META_MARKER_LEN) == 0) {
            meta_start = pos + MMDB_META_MARKER_LEN;
            found = true;
            break;
        }
        if (pos == 0) break;
    }
    if (!found) {
        mmdb_close(db);
        return -1;
    }

    if (parse_metadata_at(db, meta_start) != 0) {
        mmdb_close(db);
        return -1;
    }

    *out = db;
    return 0;
}

void mmdb_close(mmdb* db) {
    if (!db) return;
    free(db->data);
    free(db);
}

static int lookup_tree_record(const mmdb* db, const uint8_t* bits, int bit_count, uint32_t* out_rec) {
    uint32_t node = 0;
    for (int i = 0; i < bit_count && node < db->node_count; ++i) {
        int bit = (bits[i / 8] >> (7 - (i % 8))) & 1;
        uint32_t rec = tree_read_record(db, node, bit);
        if (rec == db->node_count) {
            return -1; /* Not found */
        }
        if (rec > db->node_count) {
            *out_rec = rec;
            return 0;
        }
        node = rec;
    }
    return -1;
}

int mmdb_lookup_country_code(mmdb* db, int family, const void* addr,
                             char* code, size_t code_size) {
    if (!db || !addr || !code || code_size == 0) return -1;
    code[0] = '\0';

    uint8_t ip[16];
    memset(ip, 0, sizeof(ip));
    uint32_t rec = 0;
    int found = -1;

    if (family == AF_INET) {
        if (db->ip_version == 6) {
            /* Standard MMDB IPv4-in-IPv6 subtree lives at ::/96 first, fallback ::ffff:0:0/96 */
            memcpy(ip + 12, addr, 4);
            found = lookup_tree_record(db, ip, 128, &rec);
            if (found != 0) {
                ip[10] = 0xFF;
                ip[11] = 0xFF;
                found = lookup_tree_record(db, ip, 128, &rec);
            }
        } else {
            memcpy(ip, addr, 4);
            found = lookup_tree_record(db, ip, 32, &rec);
        }
    } else if (family == AF_INET6 && db->ip_version == 6) {
        memcpy(ip, addr, 16);
        found = lookup_tree_record(db, ip, 128, &rec);
    }

    if (found != 0 || rec < db->node_count + MMDB_DATA_SEPARATOR_SIZE) {
        return -1;
    }

    size_t dsoff = (size_t)(rec - db->node_count - MMDB_DATA_SEPARATOR_SIZE);
    const uint8_t* ds = db->data + db->data_section_start;
    size_t ds_len = db->data_section_size;
    if (dsoff >= ds_len) return -1;

    /* Look for country.iso_code, or registered_country.iso_code */
    size_t country_off = 0;
    if (map_find_key_offset(ds, ds_len, dsoff, "country", &country_off) != 0) {
        if (map_find_key_offset(ds, ds_len, dsoff, "registered_country", &country_off) != 0) {
            return -1;
        }
    }

    size_t iso_off = 0;
    if (map_find_key_offset(ds, ds_len, country_off, "iso_code", &iso_off) != 0) {
        return -1;
    }

    MmdbHeader iso;
    if (decode_deref(ds, ds_len, iso_off, &iso, 0) != 0 || iso.type != MMDB_T_UTF8 || iso.size < 2) {
        return -1;
    }
    size_t n = iso.size < code_size - 1 ? iso.size : code_size - 1;
    memcpy(code, iso.payload, n);
    code[n] = '\0';
    return 0;
}
