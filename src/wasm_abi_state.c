typedef __UINT8_TYPE__ u8;
typedef __UINT32_TYPE__ u32;
typedef __UINT64_TYPE__ u64;
typedef __SIZE_TYPE__ usize;

static u32 g_result_ptr = 0u;
static u32 g_result_len = 0u;
static u32 g_result_cap = 0u;

#if __SIZEOF_POINTER__ == 4

extern void *malloc(usize size);
extern void free(void *ptr);

static u64 mem_limit_bytes(void) {
    return (u64)__builtin_wasm_memory_size(0) * 65536ULL;
}

static u8 *ptr_at(u32 off) {
    return (u8 *)(usize)off;
}

static u32 raw_alloc(u32 len) {
    if (len == 0u) {
        return 0u;
    }
    void *p = malloc((usize)len);
    return p ? (u32)(usize)p : 0u;
}

static void raw_free(u32 ptr, u32 len) {
    (void)len;
    if (ptr == 0u) {
        return;
    }
    free((void *)(usize)ptr);
}

#else

#define WIREGLASS_NATIVE_MEM_BYTES (4u * 1024u * 1024u)
#define WIREGLASS_HDR_BYTES 16u

typedef struct {
    u32 size;
    u32 used;
    u64 _pad;
} block_hdr_t;

static __attribute__((aligned(16))) u8 g_native_mem[WIREGLASS_NATIVE_MEM_BYTES];
static u32 g_native_init = 0u;

static void ensure_native_init(void) {
    if (g_native_init != 0u) {
        return;
    }
    block_hdr_t *first = (block_hdr_t *)&g_native_mem[WIREGLASS_HDR_BYTES];
    first->size = WIREGLASS_NATIVE_MEM_BYTES - (2u * WIREGLASS_HDR_BYTES);
    first->used = 0u;
    first->_pad = 0ULL;
    g_native_init = 1u;
}

static u64 mem_limit_bytes(void) {
    ensure_native_init();
    return (u64)WIREGLASS_NATIVE_MEM_BYTES;
}

static u8 *ptr_at(u32 off) {
    ensure_native_init();
    return &g_native_mem[off];
}

static u32 raw_alloc(u32 len) {
    ensure_native_init();
    if (len == 0u || len > WIREGLASS_NATIVE_MEM_BYTES - (2u * WIREGLASS_HDR_BYTES)) {
        return 0u;
    }
    u32 need = (len + 15u) & ~15u;
    u32 off = WIREGLASS_HDR_BYTES;
    while (off + WIREGLASS_HDR_BYTES <= WIREGLASS_NATIVE_MEM_BYTES) {
        block_hdr_t *blk = (block_hdr_t *)&g_native_mem[off];
        if (blk->used == 0u && blk->size >= need) {
            if (blk->size >= need + WIREGLASS_HDR_BYTES + 16u) {
                u32 next_off = off + WIREGLASS_HDR_BYTES + need;
                block_hdr_t *rem = (block_hdr_t *)&g_native_mem[next_off];
                rem->size = blk->size - need - WIREGLASS_HDR_BYTES;
                rem->used = 0u;
                rem->_pad = 0ULL;
                blk->size = need;
            }
            blk->used = 1u;
            return off + WIREGLASS_HDR_BYTES;
        }
        off += WIREGLASS_HDR_BYTES + blk->size;
    }
    return 0u;
}

static void raw_free(u32 ptr, u32 len) {
    (void)len;
    ensure_native_init();
    if (ptr < 2u * WIREGLASS_HDR_BYTES || ptr >= WIREGLASS_NATIVE_MEM_BYTES || (ptr & 15u) != 0u) {
        return;
    }
    u32 off = WIREGLASS_HDR_BYTES;
    u32 found = 0u;
    while (off + WIREGLASS_HDR_BYTES <= WIREGLASS_NATIVE_MEM_BYTES) {
        block_hdr_t *blk = (block_hdr_t *)&g_native_mem[off];
        if (off + WIREGLASS_HDR_BYTES == ptr) {
            if (blk->used == 0u) {
                return;
            }
            blk->used = 0u;
            found = 1u;
            break;
        }
        off += WIREGLASS_HDR_BYTES + blk->size;
    }
    if (!found) {
        return;
    }
    off = WIREGLASS_HDR_BYTES;
    while (off + WIREGLASS_HDR_BYTES <= WIREGLASS_NATIVE_MEM_BYTES) {
        block_hdr_t *blk = (block_hdr_t *)&g_native_mem[off];
        u32 next_off = off + WIREGLASS_HDR_BYTES + blk->size;
        if (blk->used == 0u && next_off + WIREGLASS_HDR_BYTES <= WIREGLASS_NATIVE_MEM_BYTES) {
            block_hdr_t *next_blk = (block_hdr_t *)&g_native_mem[next_off];
            if (next_blk->used == 0u) {
                blk->size += WIREGLASS_HDR_BYTES + next_blk->size;
                continue;
            }
        }
        off = next_off;
    }
}

#endif

static u32 valid_span(u32 ptr, u32 len) {
    if (ptr == 0u || len == 0u) {
        return 0u;
    }
    u64 limit = mem_limit_bytes();
    return ((u64)ptr <= limit && (u64)len <= limit - (u64)ptr) ? 1u : 0u;
}

u32 wireglass_rt_alloc(u32 len) {
    return raw_alloc(len);
}

void wireglass_rt_dealloc(u32 ptr, u32 len) {
    if (ptr == 0u || len == 0u) {
        return;
    }
    if (ptr == g_result_ptr) {
        g_result_ptr = 0u;
        g_result_len = 0u;
        g_result_cap = 0u;
    }
    raw_free(ptr, len);
}

u64 wireglass_rt_read_magic_le(u32 ptr, u32 len) {
    if (!valid_span(ptr, len)) {
        return 0ULL;
    }
    if (len < 4u) {
        return 2ULL << 32;
    }
    const u8 *p = ptr_at(ptr);
    u32 magic = (u32)p[0] | ((u32)p[1] << 8) | ((u32)p[2] << 16) | ((u32)p[3] << 24);
    return (1ULL << 32) | (u64)magic;
}

u32 wireglass_rt_copy_in(u32 src_ptr, u8 *dst, u32 len) {
    if (dst == (u8 *)0 || !valid_span(src_ptr, len)) {
        return 0u;
    }
    __builtin_memmove(dst, ptr_at(src_ptr), (usize)len);
    return 1u;
}

#if __SIZEOF_POINTER__ != 4
// Native 64-bit `blood test` helper only; omitted completely from wasm32 cdylib builds.
u32 wireglass_rt_write_span(u32 dst_ptr, const u8 *src, u32 len) {
    if (src == (const u8 *)0 || !valid_span(dst_ptr, len)) {
        return 0u;
    }
    __builtin_memmove(ptr_at(dst_ptr), src, (usize)len);
    return 1u;
}
#endif

extern u32 wireglass_rt_parse_slice(const u8 *data, usize len);
extern u32 wireglass_rt_dissect_slice(const u8 *data, usize len);

u32 wireglass_rt_with_slice(u32 ptr, u32 len, u32 mode) {
    if (!valid_span(ptr, len)) {
        return 8u;
    }
    const u8 *data = ptr_at(ptr);
    if (mode == 0u) {
        return wireglass_rt_parse_slice(data, (usize)len);
    }
    return wireglass_rt_dissect_slice(data, (usize)len);
}

u32 wireglass_rt_publish_result(const u8 *src, u32 len) {
    if (src == (const u8 *)0 || len == 0u) {
        if (g_result_ptr != 0u) {
            u32 old_p = g_result_ptr;
            u32 old_c = g_result_cap;
            g_result_ptr = 0u;
            g_result_len = 0u;
            g_result_cap = 0u;
            raw_free(old_p, old_c);
        }
        return 0u;
    }
    if (g_result_ptr == 0u || len > g_result_cap) {
        if (g_result_ptr != 0u) {
            u32 old_p = g_result_ptr;
            u32 old_c = g_result_cap;
            g_result_ptr = 0u;
            g_result_len = 0u;
            g_result_cap = 0u;
            raw_free(old_p, old_c);
        }
        u32 out_ptr = raw_alloc(len);
        if (out_ptr == 0u) {
            return 0u;
        }
        g_result_ptr = out_ptr;
        g_result_cap = len;
    }
    __builtin_memmove(ptr_at(g_result_ptr), src, (usize)len);
    g_result_len = len;
    return 1u;
}

u32 wireglass_rt_result_ptr(void) {
    return g_result_ptr;
}

u32 wireglass_rt_result_len(void) {
    return g_result_len;
}
