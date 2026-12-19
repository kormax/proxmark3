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
// Multi sniff: ISO14443 A and B card answers at 212 and 424 kbit/s, BPSK on
// the 848 kHz subcarrier, one I/Q word per bit: a slot's 64 carrier periods,
// or at 424 kbit/s a half slot's 32. The word counts below are of 64.
//
// A word sums a bit's carrier periods, so it straddles two bits: x is
// the later one's share, set from the first phase flip after the lead-in.
// A Viterbi decoder then takes the bits from the levels each pair gives. For
// A a third state, no subcarrier, is the frame's end; B ones end at their EOF.
// ISO14443-2: an A frame is 32 subcarrier periods of logic 1, a start bit 0,
// then 8 data bits and parity a byte; a B one TR1, SOF, characters, EOF.
// At 424 kbit/s an A frame needs a phase flip inside a pair of bits from its
// start bit: a 212 kbit/s one read at 424 has its bits in pairs. B ones differ
// in their SOF.
//-----------------------------------------------------------------------------

#include "hfmultisniff_bpsk.h"

#include <string.h>

// a word under this share of the lead-in's level, in 1/64, is the first flip
#define MSB_FLIP            48
// lead-in words before a flip counts: A sends 8, B a TR1 of 4 or more
#define MSB_MIN_LEAD_A      6
#define MSB_MAX_LEAD_A      10
#define MSB_MIN_LEAD_B      3
// quiet words an A lead-in follows: a card waits 1113/fc, 17 words, inside a
// reader frame the I/Q word drops for 2 at most
#define MSB_MIN_QUIET_A     8
// words a decision lags behind
#define MSB_DEPTH           8
// words of no subcarrier that end an A frame
#define MSB_END_WORDS       3
// a 424 kbit/s A frame's phase flips inside pairs of bits: at least this many,
// and more than this share of those between, 1/n. A 212 kbit/s frame read at
// 424 has them only where a bit was decided wrong.
#define MSB_UNPAIRED_MIN    2
#define MSB_UNPAIRED_SHARE  2
#define MSB_INF             (1u << 24)

// B framing
enum { MSB_SOF_LOW, MSB_SOF_HIGH, MSB_CHAR, MSB_EGT };
// path states
enum { MSB_0, MSB_1, MSB_OFF };
// a decided bit's outcome
enum { MSB_GO, MSB_STOP, MSB_FRAME };

void MsBpskInit(ms_bpsk_t *d, bool nfc_a, uint8_t word) {
    memset(d, 0, sizeof(*d));
    d->nfc_a = nfc_a;
    d->word = word;
    d->k = 64 / word;
}

void ZWFUNC MsBpskReset(ms_bpsk_t *d) {
    d->state = MSB_IDLE;
    d->quiet = 0;
}

bool ZWFUNC MsBpskLeading(const ms_bpsk_t *d) {
    return (d->state == MSB_LEAD);
}

bool ZWFUNC MsBpskLocked(const ms_bpsk_t *d, uint32_t *start) {
    if (d->state != MSB_DATA || (d->nfc_a ? (d->len == 0) : (d->frame < MSB_CHAR))) {
        return false;
    }
    *start = d->start;
    return true;
}

bool ZWFUNC MsBpskUnpaired(const ms_bpsk_t *d) {
    return (d->state == MSB_DATA) && (d->flips_in >= MSB_UNPAIRED_MIN) &&
           ((d->flips_in * MSB_UNPAIRED_SHARE) > d->flips_between);
}

static uint32_t msb_isqrt(uint32_t v) {
    uint32_t r = 0;
    for (uint32_t b = 1u << 30; b; b >>= 2) {
        if (v >= r + b) {
            v -= r + b;
            r = (r >> 1) + b;
        } else {
            r >>= 1;
        }
    }
    return r;
}

// a word's level against the lead-in, 64 for its own
static int32_t ZWFUNC msb_level(const ms_bpsk_t *d, int ci, int cq) {
    int32_t p = ((ci * d->ui) + (cq * d->uq)) >> 8;
    int32_t v = (p * d->inv_amp) >> 16;
    return (v > 127) ? 127 : (v < -127) ? -127 : v;
}

// A: the start bit, then 8 data bits and parity a byte, until no subcarrier
static uint8_t ZWFUNC msb_bit_a(ms_bpsk_t *d, uint8_t b) {
    if (d->done == 1) {
        return (b == 0) ? MSB_GO : MSB_STOP;
    }
    if (d->pos < 8) {
        d->byte |= (b << d->pos);
        d->pos++;
        return MSB_GO;
    }
    if (d->len >= MSB_MAX_FRAME) {
        return MSB_STOP;
    }
    if ((d->len % 8) == 0) {
        d->parity[d->len / 8] = 0;
    }
    d->parity[d->len / 8] |= (b << (7 - (d->len % 8)));
    d->out[d->len++] = d->byte;
    d->pos = 0;
    d->byte = 0;
    return MSB_GO;
}

// B: SOF 10-11 bits 0 and 2-3 bits 1, characters of a start bit, 8 data bits
// and a stop bit with up to 6 bits 1 between them, EOF ten bits 0
static uint8_t ZWFUNC msb_bit_b(ms_bpsk_t *d, uint8_t b) {
    switch (d->frame) {
        case MSB_SOF_LOW:
            if (b == 0) {
                return (++d->run <= 11) ? MSB_GO : MSB_STOP;
            }
            if (d->run < 10) {
                return MSB_STOP;
            }
            d->frame = MSB_SOF_HIGH;
            d->run = 1;
            return MSB_GO;
        case MSB_SOF_HIGH:
            if (b) {
                return (++d->run <= 3) ? MSB_GO : MSB_STOP;
            }
            if (d->run < 2) {
                return MSB_STOP;
            }
            d->frame = MSB_CHAR;
            d->pos = 1;
            d->byte = 0;
            return MSB_GO;
        case MSB_CHAR:
            if (d->pos <= 8) {
                d->byte |= (b << (d->pos - 1));
                d->pos++;
                return MSB_GO;
            }
            if (b == 0) {
                // ten bits 0 from a character's start: the EOF
                if (d->byte == 0 && d->len > 0) {
                    d->end = d->start + (d->done * d->word);
                    return MSB_FRAME;
                }
                return MSB_STOP;
            }
            if (d->len >= MSB_MAX_FRAME) {
                return MSB_STOP;
            }
            d->out[d->len++] = d->byte;
            d->frame = MSB_EGT;
            d->run = 0;
            return MSB_GO;
        case MSB_EGT:
            if (b) {
                return (++d->run <= 6) ? MSB_GO : MSB_STOP;
            }
            d->frame = MSB_CHAR;
            d->pos = 1;
            d->byte = 0;
            return MSB_GO;
    }
    return MSB_STOP;
}

static uint8_t ZWFUNC msb_bit(ms_bpsk_t *d, uint8_t b) {
    d->done++;
    if (b != d->last && d->done > 1) {
        // the second of a pair, the start bit first
        if ((d->done & 1) == 0) {
            d->flips_in++;
        } else {
            d->flips_between++;
        }
    }
    d->last = b;
    return d->nfc_a ? msb_bit_a(d, b) : msb_bit_b(d, b);
}

// the subcarrier stopped: an A frame ends, a B one before its EOF is lost
static uint8_t ZWFUNC msb_end(ms_bpsk_t *d) {
    if (d->nfc_a == false || d->len == 0 || (d->word < 64 && MsBpskUnpaired(d) == false)) {
        return MSB_STOP;
    }
    d->end = d->start + ((1 + (d->len * 9)) * d->word);
    return MSB_FRAME;
}

// the lead-in's steady phase, until its first flip
static void ZWFUNC msb_lead(ms_bpsk_t *d, int ci, int cq, int amp_w, uint32_t t) {
    uint8_t min_lead = (d->nfc_a ? MSB_MIN_LEAD_A : MSB_MIN_LEAD_B) * d->k;
    // past the lead-in a word near 0 is a flip mid word, its two bits cancel
    if (amp_w <= MSB_THRESHOLD && d->n < min_lead) {
        d->state = MSB_IDLE;
        return;
    }
    // A: 32 subcarrier periods, no longer
    if (d->nfc_a && d->n > (MSB_MAX_LEAD_A * d->k)) {
        d->state = MSB_QUIET;
        d->weak = 0;
        return;
    }
    // 32 words of at most 128: the sums fit in 31 bits, the products not
    int32_t dot = (ci * d->ri) + (cq * d->rq);
    int32_t r2 = (d->ri * d->ri) + (d->rq * d->rq);
    bool flip = ((int64_t)dot * d->n * 64) < ((int64_t)r2 * MSB_FLIP);
    // too soon: not a steady lead-in, an on-off keyed 106 kbit/s answer say
    if (flip && d->n < min_lead) {
        d->state = MSB_IDLE;
        return;
    }
    if (flip == false) {
        // the envelope past the first word, which may be partial
        if (d->n >= 1 && d->n < (16 * d->k)) {
            d->amin = (d->n == 1) ? amp_w : MIN(d->amin, amp_w);
            d->amax = (d->n == 1) ? amp_w : MAX(d->amax, amp_w);
        }
        if (d->n < (16 * d->k)) {
            d->ri += ci;
            d->rq += cq;
            d->n++;
        }
        return;
    }
    // A: a steady envelope, without the on-off keying of 106 kbit/s
    if (d->nfc_a && (d->amax > (2 * d->amin))) {
        d->state = MSB_QUIET;
        d->weak = 0;
        return;
    }
    uint32_t r = msb_isqrt((uint32_t)r2);
    int32_t amp = r / d->n;
    if (amp == 0) {
        d->state = MSB_QUIET;
        d->weak = 0;
        return;
    }
    d->ui = (d->ri * 256) / (int32_t)r;
    d->uq = (d->rq * 256) / (int32_t)r;
    d->inv_amp = (64 << 16) / amp;
    // a 1 then the first 0: 64 - 2x
    int32_t v = msb_level(d, ci, cq);
    d->x = (64 - v) / 2;
    d->x = (d->x < 4) ? 4 : (d->x > 64) ? 64 : d->x;
    d->start = t - ((d->x * d->word) / 64);
    d->state = MSB_DATA;
    d->frame = MSB_SOF_LOW;
    d->run = 0;
    d->pos = 0;
    d->byte = 0;
    d->len = 0;
    d->done = 0;
    d->last = 1;
    d->flips_in = 0;
    d->flips_between = 0;
    // a 1 before, so only the later bit's metrics
    int32_t e0 = v - (64 - (2 * d->x));
    int32_t e1 = v - 64;
    d->m[MSB_0] = e0 * e0;
    d->m[MSB_1] = e1 * e1;
    d->m[MSB_OFF] = MSB_INF;
    d->hist[MSB_0] = 0;
    d->hist[MSB_1] = 1;
    d->nbits[MSB_0] = 1;
    d->nbits[MSB_1] = 1;
    d->nbits[MSB_OFF] = 0;
    d->off = 0;
}

// one word of a frame: true once one is whole
static bool ZWFUNC msb_data(ms_bpsk_t *d, int32_t v) {
    static const int8_t lv[3] = { -64, 64, 0 };
    uint32_t m[3] = { 0, 0, MSB_INF };
    uint32_t h[3] = { 0, 0, 0 };
    uint16_t nb[3] = { 0, 0, 0 };
    uint8_t off = 0;
    int states = d->nfc_a ? 3 : 2;
    for (int c = 0; c < states; c++) {
        uint32_t best = UINT32_MAX;
        int from = MSB_0;
        for (int p = 0; p < 3; p++) {
            // no way back from no subcarrier, which starts after whole bytes
            if ((p == MSB_OFF && c != MSB_OFF) ||
                    (c == MSB_OFF && p != MSB_OFF && (d->nbits[p] < 10 || (d->nbits[p] % 9) != 1))) {
                continue;
            }
            int32_t e = v - ((((64 - d->x) * lv[p]) + (d->x * lv[c])) / 64);
            uint32_t cost = d->m[p] + (uint32_t)(e * e);
            if (cost < best) {
                best = cost;
                from = p;
            }
        }
        m[c] = best;
        if (c == MSB_OFF) {
            h[c] = d->hist[from];
            nb[c] = d->nbits[from];
            off = (from == MSB_OFF) ? (d->off + 1) : 1;
        } else {
            h[c] = (d->hist[from] << 1) | c;
            nb[c] = d->nbits[from] + 1;
        }
    }
    uint32_t low = MIN(m[MSB_0], MIN(m[MSB_1], m[MSB_OFF]));
    for (int c = 0; c < 3; c++) {
        d->m[c] = MIN(m[c] - low, MSB_INF);
        d->hist[c] = h[c];
        d->nbits[c] = nb[c];
    }
    d->off = off;

    uint8_t r = MSB_GO;
    // a path that stopped words ago, not one that just left the bits
    if (d->m[MSB_OFF] == 0 && d->off >= MSB_END_WORDS) {
        // the rest of the path that stopped
        while (r == MSB_GO && d->done < d->nbits[MSB_OFF]) {
            r = msb_bit(d, (d->hist[MSB_OFF] >> (d->nbits[MSB_OFF] - 1 - d->done)) & 1);
        }
        if (r == MSB_GO) {
            r = msb_end(d);
        }
    } else {
        int b = (d->m[MSB_1] < d->m[MSB_0]) ? MSB_1 : MSB_0;
        while (r == MSB_GO && (d->nbits[b] - d->done) > MSB_DEPTH) {
            r = msb_bit(d, (d->hist[b] >> (d->nbits[b] - 1 - d->done)) & 1);
        }
    }
    if (r == MSB_GO) {
        return false;
    }
    d->state = MSB_QUIET;
    d->weak = 0;
    return (r == MSB_FRAME);
}

bool ZWFUNC MsBpskStepOn(ms_bpsk_t *d, int ci, int cq, uint32_t t) {
    int amp = MSB_AMPLITUDE(ci, cq);
    bool on = amp > MSB_THRESHOLD;
    switch (d->state) {
        case MSB_QUIET:
            if (on) {
                d->weak = 0;
            } else if (++d->weak >= 2) {
                d->state = MSB_IDLE;
            }
            break;
        case MSB_IDLE:
            if (on == false) {
                if (d->quiet < 255) {
                    d->quiet++;
                }
                break;
            }
            if (d->nfc_a == false || d->quiet >= (MSB_MIN_QUIET_A * d->k)) {
                d->state = MSB_LEAD;
                d->ri = ci;
                d->rq = cq;
                d->n = 1;
            }
            d->quiet = 0;
            break;
        case MSB_LEAD:
            msb_lead(d, ci, cq, amp, t);
            break;
        case MSB_DATA:
            return msb_data(d, msb_level(d, ci, cq));
    }
    return false;
}
