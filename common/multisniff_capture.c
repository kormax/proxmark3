//-----------------------------------------------------------------------------
// Copyright (C) Proxmark3 contributors. See AUTHORS.md for details.
//
// This program is free software: you can redistribute it and/or modify
// it under the terms of the GNU General Public License as published by
// the Free Software Foundation, either version 3 of the License, or
// (at your option) any later version.
//
// This program is distributed in the hope that it will be useful,
// but WITHOUT ANY WARRANTY; without even the implied warranty of
// MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
// GNU General Public License for more details.
//
// See LICENSE.txt for the text of the license.
//-----------------------------------------------------------------------------
// Multi sniff slot capture, see multisniff_capture.h
//-----------------------------------------------------------------------------
#include "multisniff_capture.h"

#include <string.h>

#define MSC_RUN_MAX     64
#define MSC_EXT         0x40
#define MSC_EXT_H0_SHIFT 4
#define MSC_EXT_H1_SHIFT 2
#define MSC_EXT_W6      0x02
#define MSC_EXT_W7      0x01

#define MSC_F_FIELD     0x40
#define MSC_F_W0        0x20
#define MSC_F_W3        0x10
#define MSC_I_SHIFT     2
#define MSC_CODE_SAME   0
#define MSC_CODE_SMALL  1
#define MSC_CODE_FULL   2

#define MSC_MV_ESC      0x80
#define MSC_MV_MAX      0xFFFFFF

// a slot's words as stored: no marker bits, no sequence
static void msc_key(const uint16_t w[MSC_SLOT_WORDS], uint16_t k[MSC_SLOT_WORDS]) {
    k[0] = w[0] & 0x0FFE;
    k[1] = w[1] >> 2;
    k[2] = w[2] >> 2;
    k[3] = w[3];
    k[4] = w[4] >> 2;
    k[5] = w[5] >> 2;
    k[6] = w[6];
    k[7] = w[7];
}

static void msc_words(const uint16_t k[MSC_SLOT_WORDS], uint16_t w[MSC_SLOT_WORDS]) {
    w[0] = 0x8000 | k[0];
    w[1] = (uint16_t)(k[1] << 2) | 0x2;
    w[2] = (uint16_t)(k[2] << 2) | 0x1;
    w[3] = k[3];
    w[4] = (uint16_t)(k[4] << 2) | 0x3;
    w[5] = (uint16_t)(k[5] << 2) | 0x3;
    w[6] = k[6];
    w[7] = k[7];
}

// w6 and w7 as a version 1 capture reads them, and where a version 2 one starts
static void msc_prev_init(uint16_t k[MSC_SLOT_WORDS]) {
    k[6] = 0x0003;
    k[7] = 0x0003;
}

// a 7 bit field's change, as a signed nibble if it fits
static bool msc_nibble(uint16_t from, uint16_t to, uint8_t *n) {
    int8_t d = (int8_t)((uint8_t)((to - from) & 0x7F) << 1) >> 1;
    if (d < -8 || d > 7) {
        return false;
    }
    *n = d & 0xF;
    return true;
}

static uint16_t msc_add7(uint16_t v, uint8_t n) {
    int8_t d = (int8_t)(n << 4) >> 4;
    return (v + d) & 0x7F;
}

// an I/Q word's change: MSC_CODE_SMALL with the nibbles in *small, or as whole
static uint8_t msc_iq_code(uint16_t from, uint16_t to, uint8_t *small) {
    if (from == to) {
        return MSC_CODE_SAME;
    }
    uint8_t ni, nq;
    if (msc_nibble(from >> 7, to >> 7, &ni) && msc_nibble(from & 0x7F, to & 0x7F, &nq)) {
        *small = (ni << 4) | nq;
        return MSC_CODE_SMALL;
    }
    return MSC_CODE_FULL;
}

static uint16_t msc_iq_apply(uint16_t v, uint8_t code, const uint8_t **q) {
    if (code == MSC_CODE_SMALL) {
        uint16_t i = msc_add7(v >> 7, **q >> 4);
        uint16_t qv = msc_add7(v & 0x7F, **q & 0xF);
        (*q)++;
        return (i << 7) | qv;
    }
    if (code == MSC_CODE_FULL) {
        v = (*q)[0] | ((*q)[1] << 8);
        *q += 2;
    }
    return v;
}

static void msc_put16(msc_enc_t *e, uint16_t v) {
    e->buf[e->len++] = v & 0xFF;
    e->buf[e->len++] = v >> 8;
}

static void msc_put_iq(msc_enc_t *e, uint8_t code, uint8_t small, uint16_t v) {
    if (code == MSC_CODE_SMALL) {
        e->buf[e->len++] = small;
    } else if (code == MSC_CODE_FULL) {
        msc_put16(e, v);
    }
}

static void msc_flush(msc_enc_t *e) {
    if (e->run) {
        e->buf[e->len++] = e->run - 1;
        e->run = 0;
    }
}

void MscEncInit(msc_enc_t *e, uint8_t *buf, uint32_t size) {
    memset(e, 0, sizeof(*e));
    e->buf = buf;
    e->size = size;
    msc_prev_init(e->prev);
}

bool MscEncSlot(msc_enc_t *e, const uint16_t w[MSC_SLOT_WORDS], bool field, uint32_t mv) {
    // room for this token, w4 to w7's and a run before them
    if ((e->len + MSC_TOKEN_MAX + MSC_TOKEN_EXT_MAX + 1) > e->size) {
        return false;
    }
    e->slot_count++;

    uint16_t k[MSC_SLOT_WORDS];
    msc_key(w, k);
    if (mv > MSC_MV_MAX) {
        mv = MSC_MV_MAX;
    }
    bool new_mv = field && (e->mv_valid == false || mv != e->mv);
    bool same_lo = memcmp(k, e->prev, 4 * sizeof(uint16_t)) == 0;
    bool same_hi = memcmp(k + 4, e->prev + 4, 4 * sizeof(uint16_t)) == 0;

    if (same_lo && same_hi && new_mv == false) {
        if (++e->run == MSC_RUN_MAX) {
            msc_flush(e);
        }
        return true;
    }
    msc_flush(e);

    if (same_hi == false) {
        uint8_t s0 = 0, s1 = 0;
        uint8_t c0 = msc_iq_code(e->prev[4], k[4], &s0);
        uint8_t c1 = msc_iq_code(e->prev[5], k[5], &s1);
        uint8_t ext = MSC_EXT | (c0 << MSC_EXT_H0_SHIFT) | (c1 << MSC_EXT_H1_SHIFT);
        if (k[6] != e->prev[6]) {
            ext |= MSC_EXT_W6;
        }
        if (k[7] != e->prev[7]) {
            ext |= MSC_EXT_W7;
        }
        e->buf[e->len++] = ext;
        msc_put_iq(e, c0, s0, k[4]);
        msc_put_iq(e, c1, s1, k[5]);
        if (ext & MSC_EXT_W6) {
            msc_put16(e, k[6]);
        }
        if (ext & MSC_EXT_W7) {
            msc_put16(e, k[7]);
        }
        memcpy(e->prev + 4, k + 4, 4 * sizeof(uint16_t));
        if (same_lo && new_mv == false) {
            // the slot itself is the last one's again
            e->run = 1;
            return true;
        }
    }

    uint8_t i_small = 0;
    uint8_t i_code = msc_iq_code(e->prev[1], k[1], &i_small);
    uint8_t v_code = MSC_CODE_SAME;
    int16_t v_d = (int16_t)((uint16_t)((k[2] - e->prev[2]) & 0x3FFF) << 2) >> 2;
    if (k[2] != e->prev[2]) {
        v_code = (v_d >= -128 && v_d <= 127) ? MSC_CODE_SMALL : MSC_CODE_FULL;
    }

    uint8_t tok = 0x80 | (i_code << MSC_I_SHIFT) | v_code;
    if (new_mv) {
        tok |= MSC_F_FIELD;
    }
    if (k[0] != e->prev[0]) {
        tok |= MSC_F_W0;
    }
    if (k[3] != e->prev[3]) {
        tok |= MSC_F_W3;
    }
    e->buf[e->len++] = tok;

    if (tok & MSC_F_W0) {
        msc_put16(e, k[0]);
    }
    msc_put_iq(e, i_code, i_small, k[1]);
    if (v_code == MSC_CODE_SMALL) {
        e->buf[e->len++] = (uint8_t)v_d;
    } else if (v_code == MSC_CODE_FULL) {
        msc_put16(e, k[2]);
    }
    if (tok & MSC_F_W3) {
        msc_put16(e, k[3]);
    }
    if (new_mv) {
        int32_t d = (int32_t)mv - (int32_t)e->mv;
        if (e->mv_valid && d >= -127 && d <= 127) {
            e->buf[e->len++] = (uint8_t)d;
        } else {
            e->buf[e->len++] = MSC_MV_ESC;
            e->buf[e->len++] = mv & 0xFF;
            e->buf[e->len++] = (mv >> 8) & 0xFF;
            e->buf[e->len++] = (mv >> 16) & 0xFF;
        }
        e->mv = mv;
        e->mv_valid = true;
    }
    memcpy(e->prev, k, 4 * sizeof(uint16_t));
    return true;
}

bool MscEncGap(msc_enc_t *e, uint32_t n) {
    if ((e->len + 6 + 1) > e->size) {
        return false;
    }
    msc_flush(e);
    e->buf[e->len++] = MSC_ESC;
    e->buf[e->len++] = MSC_ESC_GAP;
    e->buf[e->len++] = n & 0xFF;
    e->buf[e->len++] = (n >> 8) & 0xFF;
    e->buf[e->len++] = (n >> 16) & 0xFF;
    e->buf[e->len++] = (n >> 24) & 0xFF;
    e->slot_count += n;
    return true;
}

void MscEncEnd(msc_enc_t *e) {
    msc_flush(e);
}

uint32_t MscTokenLen(const uint8_t *p, uint32_t avail, uint8_t version) {
    if (avail == 0) {
        return 0;
    }
    uint8_t tok = p[0];
    if (tok < ((version == MSC_VERSION_1) ? 0x80 : MSC_EXT)) {
        return 1;
    }
    if (tok < 0x80) {
        uint8_t c0 = (tok >> MSC_EXT_H0_SHIFT) & 0x3;
        uint8_t c1 = (tok >> MSC_EXT_H1_SHIFT) & 0x3;
        if (c0 > MSC_CODE_FULL || c1 > MSC_CODE_FULL) {
            return 0;
        }
        uint32_t n = 1 + c0 + c1 + ((tok & MSC_EXT_W6) ? 2 : 0) + ((tok & MSC_EXT_W7) ? 2 : 0);
        return (n <= avail) ? n : 0;
    }
    if (tok == MSC_ESC) {
        return ((avail >= 2) && (p[1] == MSC_ESC_GAP) && (avail >= 6)) ? 6 : 0;
    }
    uint8_t i_code = (tok >> MSC_I_SHIFT) & 0x3;
    uint8_t v_code = tok & 0x3;
    if (i_code > MSC_CODE_FULL || v_code > MSC_CODE_FULL) {
        return 0;
    }
    uint32_t n = 1;
    n += (tok & MSC_F_W0) ? 2 : 0;
    n += i_code;
    n += v_code;
    n += (tok & MSC_F_W3) ? 2 : 0;
    if (tok & MSC_F_FIELD) {
        if (avail < n + 1) {
            return 0;
        }
        n += (p[n] == MSC_MV_ESC) ? 4 : 1;
    }
    return (n <= avail) ? n : 0;
}

void MscDecInit(msc_dec_t *d, const uint8_t *buf, uint32_t len, uint32_t first_slot, uint8_t version) {
    memset(d, 0, sizeof(*d));
    d->buf = buf;
    d->len = len;
    d->slot = first_slot;
    d->version = version;
    msc_prev_init(d->prev);
}

void MscDecFeed(msc_dec_t *d, const uint8_t *buf, uint32_t len) {
    d->buf = buf;
    d->len = len;
    d->pos = 0;
}

static uint16_t msc_get16(const uint8_t *p) {
    return p[0] | (p[1] << 8);
}

static void msc_out(msc_dec_t *d, msc_slot_t *out) {
    msc_words(d->prev, out->w);
    out->slot = d->slot++;
    out->field = d->mv_valid && ((out->slot % MSC_FIELD_SLOTS) == 0);
    out->mv = d->mv;
    out->gap = 0;
}

msc_item_t MscDecNext(msc_dec_t *d, msc_slot_t *out) {
    if (d->run) {
        d->run--;
        msc_out(d, out);
        return MSC_SLOT;
    }

    for (;;) {
        if (d->pos >= d->len) {
            return MSC_END;
        }

        const uint8_t *p = d->buf + d->pos;
        uint32_t n = MscTokenLen(p, d->len - d->pos, d->version);
        if (n == 0) {
            return MSC_ERROR;
        }
        d->pos += n;

        uint8_t tok = p[0];
        if (tok < ((d->version == MSC_VERSION_1) ? 0x80 : MSC_EXT)) {
            d->run = tok;
            msc_out(d, out);
            return MSC_SLOT;
        }
        if (tok < 0x80) {
            // w4 to w7, then the slot's own token
            const uint8_t *q = p + 1;
            d->prev[4] = msc_iq_apply(d->prev[4], (tok >> MSC_EXT_H0_SHIFT) & 0x3, &q);
            d->prev[5] = msc_iq_apply(d->prev[5], (tok >> MSC_EXT_H1_SHIFT) & 0x3, &q);
            if (tok & MSC_EXT_W6) {
                d->prev[6] = msc_get16(q);
                q += 2;
            }
            if (tok & MSC_EXT_W7) {
                d->prev[7] = msc_get16(q);
            }
            continue;
        }
        if (tok == MSC_ESC) {
            out->gap = p[2] | (p[3] << 8) | (p[4] << 16) | ((uint32_t)p[5] << 24);
            d->slot += out->gap;
            return MSC_GAP;
        }

        const uint8_t *q = p + 1;
        if (tok & MSC_F_W0) {
            d->prev[0] = msc_get16(q);
            q += 2;
        }
        d->prev[1] = msc_iq_apply(d->prev[1], (tok >> MSC_I_SHIFT) & 0x3, &q);
        uint8_t v_code = tok & 0x3;
        if (v_code == MSC_CODE_SMALL) {
            d->prev[2] = (d->prev[2] + (int8_t)*q) & 0x3FFF;
            q++;
        } else if (v_code == MSC_CODE_FULL) {
            d->prev[2] = msc_get16(q);
            q += 2;
        }
        if (tok & MSC_F_W3) {
            d->prev[3] = msc_get16(q);
            q += 2;
        }
        if (tok & MSC_F_FIELD) {
            if (*q == MSC_MV_ESC) {
                d->mv = q[1] | (q[2] << 8) | ((uint32_t)q[3] << 16);
            } else {
                d->mv += (int8_t)*q;
            }
            d->mv_valid = true;
        }
        msc_out(d, out);
        return MSC_SLOT;
    }
}
