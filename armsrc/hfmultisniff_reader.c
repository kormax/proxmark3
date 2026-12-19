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
// Multi sniff: one decoder for every protocol's modulation of the field.
//
// The FPGA's latch gives the field's level: modulated or not. Each protocol's
// sub decoder hunts for its own frame start in the same edges, at every rate,
// and drops out at the first edge its coding does not allow. The first one to
// finish a frame resets the others. Timings are the standards' own, not any
// one reader's: ISO14443-2, ISO15693-2, JIS X 6319-4.
//
// A FeliCa card modulates the field the same way as its reader, so its
// answers come out here too; the command code tells them apart.
//-----------------------------------------------------------------------------

#include "hfmultisniff_reader.h"

#include <string.h>
#include "protocols.h"

#define MSR_MAX_FRAME       256

static msr_emit_t s_emit;
static uint32_t s_dropped_inside[4];    // by MULTISNIFF_TECH, its A to F
static uint8_t s_level;     // after the last edge, 1 is modulated
static uint32_t s_now;

enum { MSR_A106, MSR_A212, MSR_A424, MSR_B, MSR_F, MSR_V, MSR_COUNT };

static void msr_reset_others(int owner);
static bool msr_locked(int owner, uint32_t *since);

static bool msr_emit(int owner, const msr_frame_t *f) {
    // a reader sends one frame at a time: one that starts inside another
    // technology's, locked before it, is made of that frame's edges
    uint32_t since;
    if (msr_locked(owner, &since) && (int32_t)(f->start - since) > 0) {
        uint8_t tech = MULTISNIFF_TECH(f->mod) - 1;
        if (tech < (sizeof(s_dropped_inside) / sizeof(s_dropped_inside[0]))) {
            s_dropped_inside[tech]++;
        }
        return true;
    }
    bool ok = s_emit(f);
    msr_reset_others(owner);
    return ok;
}

static inline uint32_t msr_absdiff(uint32_t a, uint32_t b) {
    return (a > b) ? (a - b) : (b - a);
}

//-----------------------------------------------------------------------------
// ISO14443A, modified Miller: pauses on a half bit grid
//-----------------------------------------------------------------------------
typedef struct {
    uint16_t tb;            // bit time
    uint8_t mod;
    bool active;
    bool in_pause;
    uint32_t t0;            // first pause, the start of communication
    int32_t err_sum;        // the pauses' offsets from t0's grid
    uint16_t err_n;
    int16_t adj;            // their mean, the grid's move from t0
    uint32_t pause_start;
    uint32_t pause_end;
    uint16_t cell;          // last bit cell decoded, the start is cell 0
    uint8_t last;           // last bit
    uint8_t zeros;          // in a row
    uint16_t bits;
    uint8_t out[MSR_MAX_FRAME];
    uint8_t par[MSR_MAX_FRAME / 8];
} msr_a_t;

static msr_a_t s_a[3];

// odd parity puts a 1 in each byte with its parity bit, so 16 zeros in a row
// at most, as in 01 00
#define MSR_A_MAX_ZEROS     16

// valid Miller bits before a pause sequence counts as a frame
#define MSR_A_LOCK_BITS     4

static void ZWFUNC msr_a_reset(msr_a_t *a) {
    a->active = false;
}

static void ZWFUNC msr_a_start(msr_a_t *a, uint32_t t) {
    a->active = true;
    a->in_pause = true;
    a->t0 = t;
    a->err_sum = 0;
    a->err_n = 1;
    a->adj = 0;
    a->pause_start = t;
    a->cell = 0;
    a->last = 0;
    a->zeros = 0;
    a->bits = 0;
}

static bool ZWFUNC msr_a_bit(msr_a_t *a, uint8_t b) {
    if (a->bits >= (MSR_MAX_FRAME * 9)) {
        return false;
    }
    uint16_t byte = a->bits / 9;
    uint8_t pos = a->bits % 9;
    // cleared as they start: the faster rates restart on most pauses
    if (pos == 0) {
        a->out[byte] = 0;
        if ((byte % 8) == 0) {
            a->par[byte / 8] = 0;
        }
    }
    if (b) {
        if (pos < 8) {
            a->out[byte] |= (1 << pos);
        } else {
            a->par[byte / 8] |= (0x80 >> (byte % 8));
        }
        a->zeros = 0;
    } else if (++a->zeros > MSR_A_MAX_ZEROS) {
        return false;
    }
    a->bits++;
    a->last = b;
    return true;
}

// pauses longest at this rate, measured: ISO's t1 plus the latch's granularity
static uint16_t ZWFUNC msr_a_max_pause(const msr_a_t *a) {
    return (a->tb == 128) ? 64 : (a->tb / 2) + 8;
}

// a pause's usual length, the longest less the grid's tolerance: 44 at 106
static uint16_t ZWFUNC msr_a_pause(const msr_a_t *a) {
    return msr_a_max_pause(a) - ((a->tb / 8) + 4);
}

static bool msr_a_end(int id, msr_a_t *a);

// at t the end of communication has passed: a cell without a pause after a 0
static bool ZWFUNC msr_a_ended(const msr_a_t *a, uint32_t t) {
    uint16_t eoc = a->cell + ((a->last == 1) ? 2 : 1);
    return ((t - (a->t0 + a->adj)) + (a->tb / 8) + 4) >= ((uint32_t)(eoc + 1) * a->tb);
}

// a pause is decoded at its end, once it is known to be one
static bool ZWFUNC msr_a_edge(int id, msr_a_t *a, uint32_t t, uint8_t level) {
    if (level) {
        if (a->active == false) {
            msr_a_start(a, t);
        } else if (a->in_pause == false) {
            a->in_pause = true;
            a->pause_start = t;
        }
        return true;
    }
    if (a->active == false || a->in_pause == false) {
        return true;
    }
    a->in_pause = false;
    if ((t - a->pause_start) > msr_a_max_pause(a)) {
        // not a pause, but one ends with it: a field step left the latch set.
        // Mid frame only at 106 kbit/s, faster runs this long are FeliCa's.
        if (a->pause_start == a->t0 || a->tb != 128) {
            bool res = true;
            if (msr_a_ended(a, a->pause_start)) {
                res = msr_a_end(id, a);
            }
            msr_a_start(a, t - msr_a_pause(a));
            a->in_pause = false;
            a->pause_end = t;
            return res;
        }
        a->pause_start = t - msr_a_pause(a);
    }
    if (a->pause_start == a->t0) {
        a->pause_end = t;
        return true;
    }
    if (msr_a_ended(a, a->pause_start)) {
        // the frame before is whole, this pause may start the next
        uint32_t start = a->pause_start;
        bool res = msr_a_end(id, a);
        msr_a_start(a, start);
        a->in_pause = false;
        a->pause_end = t;
        return res;
    }

    uint16_t half = a->tb / 2;
    uint16_t tol = (a->tb / 8) + 4;
    uint32_t pos = a->pause_start - (a->t0 + a->adj);
    uint32_t h = (pos + (half / 2)) / half;
    uint16_t n = h / 2;
    bool ok = (msr_absdiff(pos, h * half) <= tol) && (n > a->cell);

    // cells without a pause: 0 after a 1, or the end of communication,
    // which a pause this soon after cannot follow
    for (uint16_t c = a->cell + 1; ok && c < n; c++) {
        ok = (a->last == 1) && msr_a_bit(a, 0);
    }
    if (ok) {
        // a pause mid cell is a 1, one at its start a 0, only after a 0
        ok = (h & 1) ? msr_a_bit(a, 1) : ((a->last == 0) && msr_a_bit(a, 0));
    }
    if (ok == false) {
        msr_a_start(a, a->pause_start);
        a->in_pause = false;
        a->pause_end = t;
        return true;
    }
    a->cell = n;
    a->pause_end = t;
    // the reader's carrier clocks the grid: it only moves by the mean of the
    // pauses' jitter, as the first one set it
    if (a->err_n < UINT16_MAX) {
        a->err_sum += (int32_t)(a->pause_start - a->t0) - (int32_t)(h * half);
        a->err_n++;
        int32_t half_n = a->err_n / 2;
        a->adj = (a->err_sum >= 0) ? ((a->err_sum + half_n) / a->err_n) : -((half_n - a->err_sum) / a->err_n);
    }
    return true;
}

// a REQA, the shortest reader frame
#define MSR_A_MIN_BITS      7

static bool msr_a_end(int id, msr_a_t *a) {
    a->active = false;

    // the end of communication is a 0 and a cell without a pause; after a
    // 1 that 0 is a cell without one too, so it was never decoded
    uint16_t bits = a->bits;
    if (bits > 0 && a->last == 0) {
        bits--;
    }
    if (bits < MSR_A_MIN_BITS) {
        return true;
    }
    // a slower rate's frame under way since this one's start: its pauses
    // are on this rate's grid too, they were its
    for (int i = MSR_A106; i < id; i++) {
        if (s_a[i].active && s_a[i].bits >= MSR_A_LOCK_BITS && (int32_t)(a->t0 - s_a[i].t0) >= 0) {
            s_dropped_inside[MULTISNIFF_TECH_A - 1]++;
            return true;
        }
    }

    msr_frame_t f = {
        .mod = a->mod,
        .reader2tag = true,
        .data = a->out,
        .parity = a->par,
        .start = a->t0,
        .end = a->pause_end,
    };
    if (bits == 7) {
        f.len = 1;
        f.last_bits = 7;
    } else {
        f.len = bits / 9;
        uint8_t rest = bits % 9;
        if (rest) {
            f.len++;
            f.last_bits = (rest < 8) ? rest : 0;
        }
    }
    return msr_emit(id, &f);
}

static bool ZWFUNC msr_a_tick(int id, msr_a_t *a) {
    if (a->active == false) {
        return true;
    }
    if (a->in_pause) {
        if (a->bits > 0 && (s_now - a->pause_start) > msr_a_max_pause(a)) {
            // at 106 kbit/s the fall may end a pause of this frame, until even that comes too late
            bool mid = (a->tb == 128);
            if (mid && msr_a_ended(a, s_now - msr_a_pause(a)) == false) {
                return true;
            }
            bool res = true;
            if (mid || msr_a_ended(a, a->pause_start)) {
                res = msr_a_end(id, a);
            }
            msr_a_start(a, a->pause_start);
            return res;
        }
        return true;
    }
    if ((s_now - (a->t0 + a->adj)) <= ((uint32_t)(a->cell + 3) * a->tb)) {
        return true;
    }
    return msr_a_end(id, a);
}

//-----------------------------------------------------------------------------
// ISO14443B, NRZ: SOF of 10-11 etu low and 2-3 high, characters, EOF
//-----------------------------------------------------------------------------
typedef enum { MSR_B_IDLE, MSR_B_SOF_LOW, MSR_B_SOF_HIGH, MSR_B_DATA } msr_b_state_t;

typedef struct {
    msr_b_state_t state;
    uint16_t etu;
    uint32_t t0;
    uint32_t t_run;         // start of the current run
    uint32_t sof_low;
    uint8_t pos;            // in the character, 0 is waiting for a start bit
    uint8_t egt;            // guard bits since the stop bit
    uint8_t byte;
    uint16_t len;
    uint8_t out[MSR_MAX_FRAME];
} msr_b_t;

static msr_b_t s_b;

static void ZWFUNC msr_b_reset(void) {
    s_b.state = MSR_B_IDLE;
}

static void ZWFUNC msr_b_start(uint32_t t) {
    s_b.state = MSR_B_SOF_LOW;
    s_b.t0 = t;
}

// low and high of the SOF, with the latch's granularity
static bool ZWFUNC msr_b_in(uint32_t run, uint16_t lo_etu, uint16_t hi_etu, uint16_t etu) {
    uint16_t margin = (etu / 8) + 8;
    return (run + margin >= (uint32_t)lo_etu * etu) && (run <= (uint32_t)hi_etu * etu + margin);
}

// the FPGA's latch lets go of a rise without a fall after this, in carrier periods
#define MSR_LATCH_HOLD      2032

static const uint16_t s_b_etus[] = { 128, 64, 32 };

// the SOF's low, or longer: a field step the latch still held runs into it
static bool ZWFUNC msr_b_sof_low(uint32_t run, uint16_t etu) {
    return msr_b_in(run, 10, 11 + ((MSR_LATCH_HOLD + etu - 1) / etu), etu);
}

static bool msr_b_done(bool eof, uint32_t end) {
    s_b.state = MSR_B_IDLE;
    if (s_b.len == 0) {
        return true;
    }
    uint8_t mod = (s_b.etu == 128) ? MULTISNIFF_MOD_B_106 : (s_b.etu == 64) ? MULTISNIFF_MOD_B_212 : MULTISNIFF_MOD_B_424;
    if (eof == false) {
        mod |= MULTISNIFF_MOD_B_NO_EOF;
    }
    msr_frame_t f = {
        .mod = mod,
        .reader2tag = true,
        .data = s_b.out,
        .len = s_b.len,
        .start = s_b.t0,
        .end = end,
    };
    return msr_emit(MSR_B, &f);
}

// guard time between characters, PCD to PICC: 57 us
#define MSR_B_MAX_EGT       6

// a run of n bits at level, 1 modulated, run long; false on a framing error
static bool ZWFUNC msr_b_run(uint8_t level, uint32_t n, uint32_t run, bool *eof) {
    uint8_t b = level ? 0 : 1;
    if (s_b.pos == 0 && b == 0 && n >= 10) {
        // EOF, as long as the SOF's low
        *eof = msr_b_in(run, 10, 11, s_b.etu);
        return *eof;
    }
    while (n--) {
        if (s_b.pos == 0) {
            // extra guard time before a start bit
            if (b == 0) {
                s_b.pos = 1;
                s_b.byte = 0;
                s_b.egt = 0;
            } else if (++s_b.egt > MSR_B_MAX_EGT) {
                return false;
            }
            continue;
        }
        if (s_b.pos <= 8) {
            s_b.byte |= (b << (s_b.pos - 1));
            s_b.pos++;
            continue;
        }
        // stop bit
        if (b == 0 || s_b.len >= MSR_MAX_FRAME) {
            return false;
        }
        s_b.out[s_b.len++] = s_b.byte;
        s_b.pos = 0;
    }
    return true;
}

static bool ZWFUNC msr_b_edge(uint32_t t, uint8_t level) {
    switch (s_b.state) {
        case MSR_B_IDLE:
            if (level) {
                msr_b_start(t);
            }
            return true;

        case MSR_B_SOF_LOW: {
            // the etu follows from the high, the low can be too long for one
            s_b.sof_low = t - s_b.t0;
            s_b.state = MSR_B_IDLE;
            for (int i = 0; i < 3; i++) {
                if (msr_b_sof_low(s_b.sof_low, s_b_etus[i])) {
                    s_b.state = MSR_B_SOF_HIGH;
                    s_b.t_run = t;
                    break;
                }
            }
            return true;
        }

        case MSR_B_SOF_HIGH: {
            uint32_t run = t - s_b.t_run;
            s_b.etu = 0;
            for (int i = 0; i < 3; i++) {
                if (msr_b_in(run, 2, 3, s_b_etus[i]) && msr_b_sof_low(s_b.sof_low, s_b_etus[i])) {
                    s_b.etu = s_b_etus[i];
                    break;
                }
            }
            if (s_b.etu == 0) {
                msr_b_start(t);
                return true;
            }
            // its start is lost in the step: the shortest low
            if (msr_b_in(s_b.sof_low, 10, 11, s_b.etu) == false) {
                s_b.t0 = s_b.t_run - (10 * s_b.etu);
            }
            s_b.state = MSR_B_DATA;
            s_b.t_run = t;
            s_b.pos = 0;
            s_b.egt = 0;
            s_b.len = 0;
            return true;
        }

        case MSR_B_DATA: {
            uint32_t run = t - s_b.t_run;
            uint32_t n = (run + (s_b.etu / 2)) / s_b.etu;
            bool eof = false;
            // bit boundaries within 1/8 etu, ISO14443-3, plus the latch's granularity
            bool on_grid = msr_absdiff(run, n * s_b.etu) <= (uint32_t)(s_b.etu / 8) + 4;
            // the run that just ended has the other level
            if (n == 0 || on_grid == false || msr_b_run(level ^ 1, n, run, &eof) == false) {
                s_b.state = MSR_B_IDLE;
                if (level) {
                    msr_b_start(t);
                }
                return true;
            }
            s_b.t_run = t;
            if (eof) {
                return msr_b_done(true, t);
            }
            return true;
        }
    }
    return true;
}

static bool ZWFUNC msr_b_tick(void) {
    if (s_b.state != MSR_B_DATA || s_level) {
        return true;
    }
    // unmodulated past any guard time: a frame without EOF
    if ((s_now - s_b.t_run) <= (uint32_t)12 * s_b.etu) {
        return true;
    }
    bool eof = false;
    if (s_b.pos != 0 || msr_b_run(0, 1, s_b.etu, &eof) == false) {
        s_b.state = MSR_B_IDLE;
        return true;
    }
    return msr_b_done(false, s_b.t_run);
}

//-----------------------------------------------------------------------------
// FeliCa, Manchester at 212 or 424 kbit/s: preamble, sync B24D, length, CRC
//-----------------------------------------------------------------------------
typedef enum { MSR_F_IDLE, MSR_F_PREAMBLE, MSR_F_SYNC, MSR_F_DATA } msr_f_state_t;

typedef struct {
    msr_f_state_t state;
    uint32_t t0;
    uint32_t t_edge;
    uint16_t runs;
    uint32_t run_sum;
    uint32_t edge_sum;      // the preamble's edges, from the first
    uint16_t run_min;
    uint16_t run_max;
    uint16_t h;             // half bit, 32 or 16
    uint32_t next;          // centre of the next half bit
    int32_t err_sum;        // edges' distances from the preamble's grid
    uint16_t err_n;
    int16_t adj;            // next's move from that grid
    uint8_t level;
    uint32_t halves;        // the newest in bit 0
    uint16_t nhalves;
    uint8_t pol;
    uint16_t bits;
    uint16_t len;           // bytes due, sync included
    uint8_t out[MSR_MAX_FRAME + 4];
} msr_f_t;

static msr_f_t s_f;

// preamble runs to measure the half bit on
#define MSR_F_RUNS          16
// a longer preamble than any, before the sync
#define MSR_F_MAX_HALVES    600
#define MSR_F_SYNC_CODE     0xB24D

static uint32_t s_f_sync_halves[2];

static void msr_f_init(void) {
    for (int pol = 0; pol < 2; pol++) {
        uint32_t p = 0;
        for (int i = 15; i >= 0; i--) {
            uint8_t b = ((MSR_F_SYNC_CODE >> i) & 1) ^ pol;
            p = (p << 2) | (b ? 0x2 : 0x1);
        }
        s_f_sync_halves[pol] = p;
    }
}

static void ZWFUNC msr_f_reset(void) {
    s_f.state = MSR_F_IDLE;
}

static void ZWFUNC msr_f_start(uint32_t t) {
    s_f.state = MSR_F_PREAMBLE;
    s_f.t0 = t;
    s_f.t_edge = t;
    s_f.runs = 0;
    s_f.run_sum = 0;
    s_f.edge_sum = 0;
    s_f.run_min = UINT16_MAX;
    s_f.run_max = 0;
}

static bool ZWFUNC msr_f_half(uint8_t v) {
    s_f.halves = (s_f.halves << 1) | v;
    s_f.nhalves++;

    if (s_f.state == MSR_F_SYNC) {
        for (uint8_t pol = 0; pol < 2; pol++) {
            if (s_f.nhalves >= 32 && s_f.halves == s_f_sync_halves[pol]) {
                s_f.state = MSR_F_DATA;
                // the frame starts at the sync, as its data does
                s_f.t0 = s_f.next - (31 * s_f.h) - (s_f.h / 2);
                s_f.pol = pol;
                s_f.nhalves = 0;
                s_f.bits = 0;
                s_f.len = 0;
                memset(s_f.out, 0, sizeof(s_f.out));
                s_f.out[0] = MSR_F_SYNC_CODE >> 8;
                s_f.out[1] = MSR_F_SYNC_CODE & 0xFF;
                return true;
            }
        }
        if (s_f.nhalves > MSR_F_MAX_HALVES) {
            s_f.state = MSR_F_IDLE;
        }
        return true;
    }

    // MSR_F_DATA: a bit each two halves, they differ
    if (s_f.nhalves & 1) {
        return true;
    }
    uint8_t first = (s_f.halves >> 1) & 1;
    if (first == (s_f.halves & 1)) {
        s_f.state = MSR_F_IDLE;
        return true;
    }
    uint16_t byte = 2 + (s_f.bits / 8);
    if (first ^ s_f.pol) {
        s_f.out[byte] |= (0x80 >> (s_f.bits % 8));
    }
    s_f.bits++;
    if ((s_f.bits % 8) != 0) {
        return true;
    }

    // the length counts itself, the CRC follows
    if (byte == 2) {
        s_f.len = 2 + s_f.out[2] + 2;
        if (s_f.out[2] < 2 || s_f.len > sizeof(s_f.out)) {
            s_f.state = MSR_F_IDLE;
        }
        return true;
    }
    if ((uint16_t)(byte + 1) < s_f.len) {
        return true;
    }

    s_f.state = MSR_F_IDLE;
    msr_frame_t f = {
        .mod = (s_f.h == 32) ? MULTISNIFF_MOD_F_212 : MULTISNIFF_MOD_F_424,
        // commands are even, answers odd
        .reader2tag = ((s_f.out[3] & 1) == 0),
        .data = s_f.out,
        .len = s_f.len,
        .start = s_f.t0,
        .end = s_f.next + (s_f.h / 2),
    };
    return msr_emit(MSR_F, &f);
}

// the halves whose centres are before t, at the level until t
static bool ZWFUNC msr_f_sample(uint32_t t) {
    bool ok = true;
    while (ok && (s_f.state == MSR_F_SYNC || s_f.state == MSR_F_DATA) && (int32_t)(t - s_f.next) > 0) {
        ok = msr_f_half(s_f.level);
        s_f.next += s_f.h;
    }
    return ok;
}

static bool ZWFUNC msr_f_edge(uint32_t t, uint8_t level) {
    switch (s_f.state) {
        case MSR_F_IDLE:
            if (level) {
                msr_f_start(t);
            }
            return true;

        case MSR_F_PREAMBLE: {
            uint32_t run = t - s_f.t_edge;
            s_f.t_edge = t;
            if (run < 8 || run > 48) {
                s_f.state = MSR_F_IDLE;
                if (level) {
                    msr_f_start(t);
                }
                return true;
            }
            s_f.run_sum += run;
            s_f.edge_sum += t - s_f.t0;
            s_f.run_min = MIN(s_f.run_min, run);
            s_f.run_max = MAX(s_f.run_max, run);
            if (++s_f.runs < MSR_F_RUNS) {
                return true;
            }
            uint32_t mean = s_f.run_sum / MSR_F_RUNS;
            s_f.h = (mean >= 26 && mean <= 38) ? 32 : (mean >= 12 && mean <= 20) ? 16 : 0;
            if (s_f.h == 0 || s_f.run_min < s_f.h / 2 || s_f.run_max > s_f.h + s_f.h / 2) {
                s_f.state = MSR_F_IDLE;
                if (level) {
                    msr_f_start(t);
                }
                return true;
            }
            // the preamble's edges are on half bit boundaries, one each: their
            // mean offset from that grid, as the latch delays rises and falls
            // differently
            int32_t off = ((int32_t)s_f.edge_sum - (int32_t)(s_f.h * ((MSR_F_RUNS * (MSR_F_RUNS + 1)) / 2))) / MSR_F_RUNS;
            s_f.state = MSR_F_SYNC;
            s_f.next = s_f.t0 + off + (MSR_F_RUNS * s_f.h) + (s_f.h / 2);
            // which counts as that many edges on the grid
            s_f.err_sum = 0;
            s_f.err_n = MSR_F_RUNS;
            s_f.adj = 0;
            s_f.level = level;
            s_f.halves = 0;
            s_f.nhalves = 0;
            return true;
        }

        case MSR_F_SYNC:
        case MSR_F_DATA: {
            bool ok = msr_f_sample(t);
            // an edge is on a half bit boundary. The reader's carrier clocks
            // the grid, so it only moves by the mean of the edges' jitter.
            if (s_f.err_n < UINT16_MAX) {
                s_f.err_sum += (int32_t)(t - (s_f.next - (s_f.h / 2))) + s_f.adj;
                s_f.err_n++;
                int32_t half_n = s_f.err_n / 2;
                int16_t adj = (s_f.err_sum >= 0) ? ((s_f.err_sum + half_n) / s_f.err_n) : -((half_n - s_f.err_sum) / s_f.err_n);
                s_f.next += adj - s_f.adj;
                s_f.adj = adj;
            }
            s_f.level = level;
            s_f.t_edge = t;
            if (s_f.state == MSR_F_IDLE && level) {
                msr_f_start(t);
            }
            return ok;
        }
    }
    return true;
}

static bool ZWFUNC msr_f_tick(void) {
    if (s_f.state != MSR_F_SYNC && s_f.state != MSR_F_DATA) {
        if (s_f.state == MSR_F_PREAMBLE && (s_now - s_f.t_edge) > 64) {
            s_f.state = MSR_F_IDLE;
        }
        return true;
    }
    bool ok = msr_f_sample(s_now);
    // Manchester has an edge each bit at least
    if ((s_f.state == MSR_F_SYNC || s_f.state == MSR_F_DATA) && (s_now - s_f.t_edge) > (uint32_t)4 * s_f.h) {
        s_f.state = MSR_F_IDLE;
    }
    return ok;
}

//-----------------------------------------------------------------------------
// ISO15693, pulse position: 9.44 us pauses in 18.88 us slots
//-----------------------------------------------------------------------------
typedef enum { MSR_V_IDLE, MSR_V_SOF1, MSR_V_SOF_GAP, MSR_V_SOF2, MSR_V_DATA } msr_v_state_t;

typedef struct {
    msr_v_state_t state;
    uint32_t t0;
    uint32_t t_down;
    bool held;              // a rise off the frame's grid, judged at its fall
    bool one_of_four;
    uint32_t data_start;
    uint16_t sym;           // next symbol
    uint16_t vals;
    uint16_t len;
    uint8_t out[MSR_MAX_FRAME];
} msr_v_t;

static msr_v_t s_v;

#define MSR_V_SLOT          128
#define MSR_V_MIN_PAUSE     56
#define MSR_V_MAX_PAUSE     184
#define MSR_V_TOL           48

static void ZWFUNC msr_v_reset(void) {
    s_v.state = MSR_V_IDLE;
}

static void ZWFUNC msr_v_start(uint32_t t) {
    s_v.state = MSR_V_SOF1;
    s_v.held = false;
    s_v.t0 = t;
    s_v.t_down = t;
}

static bool ZWFUNC msr_v_edge(uint32_t t, uint8_t level) {
    if (level == 0) {
        uint32_t w = t - s_v.t_down;
        if (s_v.state == MSR_V_IDLE) {
            return true;
        }
        if (w > MSR_V_MAX_PAUSE) {
            // a field step left the latch set: a pause ends with the run
            s_v.held = false;
            bool res = msr_v_edge(t - MSR_V_SLOT, 1);
            if (s_v.state == MSR_V_IDLE) {
                return res;
            }
            w = t - s_v.t_down;
        }
        if (s_v.held) {
            // a pause off the grid starts a frame
            msr_v_start(s_v.t_down);
        }
        if (w < MSR_V_MIN_PAUSE || w > MSR_V_MAX_PAUSE) {
            s_v.state = MSR_V_IDLE;
            return true;
        }
        if (s_v.state == MSR_V_SOF1) {
            s_v.state = MSR_V_SOF_GAP;
        } else if (s_v.state == MSR_V_SOF2) {
            s_v.state = MSR_V_DATA;
            s_v.data_start = s_v.t0 + 8 * MSR_V_SLOT;
            s_v.sym = 0;
            s_v.vals = 0;
            s_v.len = 0;
            memset(s_v.out, 0, sizeof(s_v.out));
        }
        return true;
    }

    switch (s_v.state) {
        case MSR_V_IDLE:
        case MSR_V_SOF1:
        case MSR_V_SOF2:
            msr_v_start(t);
            return true;

        case MSR_V_SOF_GAP: {
            // second SOF pause: slot 5 for 1 out of 4, slot 7 for 1 out of 256
            uint32_t p = t - s_v.t0;
            if (msr_absdiff(p, 5 * MSR_V_SLOT) <= MSR_V_TOL) {
                s_v.one_of_four = true;
            } else if (msr_absdiff(p, 7 * MSR_V_SLOT) <= MSR_V_TOL) {
                s_v.one_of_four = false;
            } else {
                s_v.held = true;
                s_v.t_down = t;
                return true;
            }
            s_v.state = MSR_V_SOF2;
            s_v.t_down = t;
            return true;
        }

        case MSR_V_DATA: {
            s_v.t_down = t;
            if ((int32_t)(t - s_v.data_start) < 0) {
                s_v.held = true;
                return true;
            }
            uint32_t s = ((t - s_v.data_start) + (MSR_V_SLOT / 2)) / MSR_V_SLOT;
            uint16_t per = s_v.one_of_four ? 8 : 512;
            uint32_t n = s / per;
            uint16_t p = s % per;
            if (p == 2 && n == s_v.sym) {
                // EOF
                s_v.state = MSR_V_IDLE;
                if (s_v.len == 0 || (s_v.one_of_four && (s_v.vals % 4) != 0)) {
                    return true;
                }
                msr_frame_t f = {
                    .mod = s_v.one_of_four ? MULTISNIFF_MOD_V_1OF4 : MULTISNIFF_MOD_V_1OF256,
                    .reader2tag = true,
                    .data = s_v.out,
                    .len = s_v.len,
                    .start = s_v.t0,
                    .end = t + MSR_V_SLOT,
                };
                return msr_emit(MSR_V, &f);
            }
            if ((p & 1) == 0 || n != s_v.sym || s_v.len >= MSR_MAX_FRAME) {
                s_v.held = true;
                return true;
            }
            uint8_t v = (p - 1) / 2;
            if (s_v.one_of_four) {
                s_v.out[s_v.vals / 4] |= (v << (2 * (s_v.vals % 4)));
                s_v.vals++;
                s_v.len = (s_v.vals + 3) / 4;
            } else {
                s_v.out[s_v.len++] = v;
            }
            s_v.sym++;
            return true;
        }
    }
    return true;
}

static bool ZWFUNC msr_v_tick(void) {
    if (s_v.state == MSR_V_IDLE) {
        return true;
    }
    uint32_t limit = (s_v.state == MSR_V_DATA) ? (s_v.one_of_four ? 16 : 1024) * MSR_V_SLOT : 8 * MSR_V_SLOT;
    if ((s_now - s_v.t_down) > limit) {
        s_v.state = MSR_V_IDLE;
    }
    return true;
}

//-----------------------------------------------------------------------------

// a frame under way since *since, of another technology than owner's
static bool ZWFUNC msr_locked(int owner, uint32_t *since) {
    if (owner < MSR_A106 || owner > MSR_A424) {
        for (int i = MSR_A106; i <= MSR_A424; i++) {
            if (s_a[i].active && s_a[i].bits >= MSR_A_LOCK_BITS) {
                *since = s_a[i].t0;
                return true;
            }
        }
    }
    if (owner != MSR_B && s_b.state == MSR_B_DATA) {
        *since = s_b.t0;
        return true;
    }
    if (owner != MSR_V && s_v.state == MSR_V_DATA) {
        *since = s_v.t0;
        return true;
    }
    // past the command code, an even one
    if (owner != MSR_F && s_f.state == MSR_F_DATA && s_f.bits >= 16 && (s_f.out[3] & 1) == 0) {
        *since = s_f.t0;
        return true;
    }
    return false;
}

bool ZWFUNC MsrLocked(uint32_t *since) {
    return msr_locked(MSR_COUNT, since);
}

bool ZWFUNC MsrFelicaLocked(void) {
    return (s_f.state == MSR_F_SYNC) || (s_f.state == MSR_F_DATA);
}

static void msr_reset_others(int owner) {
    for (int i = MSR_A106; i <= MSR_A424; i++) {
        if (i != owner) {
            msr_a_reset(&s_a[i]);
        }
    }
    if (owner != MSR_B) {
        msr_b_reset();
    }
    if (owner != MSR_F) {
        msr_f_reset();
    }
    if (owner != MSR_V) {
        msr_v_reset();
    }
}

void MsrReset(void) {
    msr_reset_others(MSR_COUNT);
    s_level = 0;
}

void MsrDrop(void) {
    msr_reset_others(MSR_COUNT);
}

uint32_t MsrDroppedInside(uint8_t tech) {
    return ((tech >= 1) && (tech <= (sizeof(s_dropped_inside) / sizeof(s_dropped_inside[0])))) ? s_dropped_inside[tech - 1] : 0;
}

void MsrInit(msr_emit_t emit) {
    s_emit = emit;
    memset(s_dropped_inside, 0, sizeof(s_dropped_inside));
    const uint16_t tb[] = { 128, 64, 32 };
    const uint8_t mod[] = { MULTISNIFF_MOD_A_106, MULTISNIFF_MOD_A_212, MULTISNIFF_MOD_A_424 };
    for (int i = 0; i < 3; i++) {
        s_a[i].tb = tb[i];
        s_a[i].mod = mod[i];
    }
    msr_f_init();
    MsrReset();
}

static bool ZWFUNC msr_edge(uint32_t t, uint8_t level) {
    bool ok = true;
    for (int i = MSR_A106; i <= MSR_A424; i++) {
        ok = msr_a_edge(i, &s_a[i], t, level) && ok;
    }
    ok = msr_b_edge(t, level) && ok;
    ok = msr_f_edge(t, level) && ok;
    ok = msr_v_edge(t, level) && ok;
    return ok;
}

bool ZWFUNC MsrSlot(uint16_t map, uint32_t t) {
    bool ok = true;
    uint16_t same = s_level ? 0xFFFF : 0x0000;
    if (map != same) {
        for (int k = 0; k < 16; k++) {
            uint8_t level = (map >> (15 - k)) & 1;
            if (level != s_level) {
                s_level = level;
                s_now = t + 4 * k;
                ok = msr_edge(s_now, level) && ok;
            }
        }
    }

    s_now = t + 64;
    for (int i = MSR_A106; i <= MSR_A424; i++) {
        ok = msr_a_tick(i, &s_a[i]) && ok;
    }
    ok = msr_b_tick() && ok;
    ok = msr_f_tick() && ok;
    ok = msr_v_tick() && ok;
    return ok;
}
