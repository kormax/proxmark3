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
// Multi sniff: ISO14443 A and B card answers at 212 and 424 kbit/s
//-----------------------------------------------------------------------------

#ifndef HFMULTISNIFF_BPSK_H__
#define HFMULTISNIFF_BPSK_H__

#include "common.h"

#define MSB_MAX_FRAME       256
// subcarrier on, above this amplitude
#define MSB_THRESHOLD       16
#define MSB_AMPLITUDE(i, q) (MAX(ABS(i), ABS(q)) + (MIN(ABS(i), ABS(q)) / 2))

enum { MSB_IDLE, MSB_QUIET, MSB_LEAD, MSB_DATA };

typedef struct {
    bool nfc_a;             // A framing, else B
    uint8_t word;           // carrier periods a word, one bit: 64, or 32 at 424 kbit/s
    uint8_t k;              // 64 / word
    uint8_t state;
    int32_t ri, rq;         // the lead-in's sum
    uint8_t n;              // its words
    int16_t amin, amax;     // their amplitudes, past the first
    uint8_t weak;
    uint8_t quiet;          // words without subcarrier, in a row
    int16_t ui, uq;         // unit reference, 1 = 256
    int32_t inv_amp;        // a projection to 1/64 of the lead-in's level, << 16
    int16_t x;              // the later bit's share of a word, 1/64
    uint32_t m[3];          // path metrics, by the later bit: 0, 1, no subcarrier (A)
    uint32_t hist[3];       // their bits, the latest in bit 0
    uint16_t nbits[3];      // their bits since the first flip
    uint8_t off;            // words on the no subcarrier path since it left the bits
    uint16_t done;          // bits decided
    uint8_t last;           // the last of them
    uint16_t flips_in;      // phase flips inside a pair of bits from the start bit
    uint16_t flips_between; // and between pairs
    uint8_t frame;
    uint8_t run;
    uint8_t pos;
    uint8_t byte;
    // the frame
    uint16_t len;
    uint32_t start;         // carrier periods
    uint32_t end;
    uint8_t out[MSB_MAX_FRAME];
    uint8_t parity[MSB_MAX_FRAME / 8];  // A only, as 14a traces keep them
} ms_bpsk_t;

// word: carrier periods each I/Q word sums, 64 or 32
void MsBpskInit(ms_bpsk_t *d, bool nfc_a, uint8_t word);
void MsBpskReset(ms_bpsk_t *d);
bool MsBpskStepOn(ms_bpsk_t *d, int ci, int cq, uint32_t t);
// One I/Q word, one bit's carrier periods, ending at t (carrier periods).
// True once a whole frame is in d: SOF and EOF for B, any whole bytes for A.
// Idle with no subcarrier, the common case, it is counted here without a call.
static inline __attribute__((always_inline)) bool MsBpskStep(ms_bpsk_t *d, int ci, int cq, uint32_t t) {
    if (d->state == MSB_IDLE && MSB_AMPLITUDE(ci, cq) <= MSB_THRESHOLD) {
        if (d->quiet < 255) {
            d->quiet++;
        }
        return false;
    }
    return MsBpskStepOn(d, ci, cq, t);
}
// in a lead-in, before the first phase flip
bool MsBpskLeading(const ms_bpsk_t *d);
// past a B frame's SOF or an A frame's first byte, and its start
bool MsBpskLocked(const ms_bpsk_t *d, uint32_t *start);
// in an A frame whose bits are not in pairs: not a 212 kbit/s one read at 424
bool MsBpskUnpaired(const ms_bpsk_t *d);

#endif
