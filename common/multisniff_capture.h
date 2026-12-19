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
// Multi sniff slot capture: the FPGA's eight words of each 64 carrier period
// slot and the reader field readings, packed without loss. Replayed through
// the multi sniff decoders, it gives the trace a live sniff would have.
//
// The stream is a series of tokens, each about the slot after the last:
//   0x00-0x3F  the last slot's words again, for n + 1 slots
//   0x40-0x7F  0 1 H0 H0 H1 H1 W6 W7: w4 to w7 changed, as I below, then u16
//              each, and the next token gives the slot
//   0xFF t ..  escape: t = MSC_ESC_GAP, then u32 slots lost, the decoders
//              start over
//   others     1 R A Z I1 I0 V1 V0, then what changed, in this order:
//              A   w0 without its marker and sequence bits, u16
//              I   w1 >> 2: 1 two signed nibbles adding to I and Q (7 bits
//                  each), 2 u16
//              V   w2 >> 2: 1 a signed byte adding to it (14 bits), 2 u16
//              Z   w3, u16
//              R   the field reading in mV: a signed byte adding to it, or
//                  0x80 and u24
// Multi byte values are little endian. A field reading belongs to every
// MSC_FIELD_SLOTS th slot once the first one came, and R only tells a new one.
// Version 1 has four words a slot and runs up to 0x7F; its w4 and w5 read as
// no subcarrier.
//-----------------------------------------------------------------------------
#ifndef MULTISNIFF_CAPTURE_H__
#define MULTISNIFF_CAPTURE_H__

#include "common.h"

#define MSC_MAGIC           "PM3MSC"
#define MSC_VERSION         2
// four words a slot, still read
#define MSC_VERSION_1       1
// words a slot
#define MSC_SLOT_WORDS      8
// a field reading every this many slots
#define MSC_FIELD_SLOTS     8
// the longest token, and with w4 to w7's before it
#define MSC_TOKEN_MAX       13
#define MSC_TOKEN_EXT_MAX   9

#define MSC_ESC             0xFF
#define MSC_ESC_GAP         0x01

typedef struct {
    char magic[6];          // MSC_MAGIC
    uint8_t version;        // MSC_VERSION
    uint8_t thr;            // the FPGA's reader latch threshold
    uint32_t first_slot;    // number of the first slot
    uint32_t slot_count;    // slots the stream covers, gaps included
    uint32_t len;           // stream bytes after the header
} PACKED msc_header_t;

typedef struct {
    uint8_t *buf;
    uint32_t size;
    uint32_t len;
    uint16_t prev[MSC_SLOT_WORDS];
    uint32_t mv;
    bool mv_valid;
    uint8_t run;
    uint32_t slot_count;
} msc_enc_t;

typedef struct {
    const uint8_t *buf;
    uint32_t len;
    uint32_t pos;
    uint16_t prev[MSC_SLOT_WORDS];
    uint32_t mv;
    bool mv_valid;
    uint8_t run;
    uint32_t slot;
    uint8_t version;
} msc_dec_t;

typedef enum {
    MSC_SLOT,       // a slot: w, and the field reading if field is set
    MSC_GAP,        // slots lost before the next, the decoders start over
    MSC_END,
    MSC_ERROR,
} msc_item_t;

typedef struct {
    uint16_t w[MSC_SLOT_WORDS];     // as the FPGA sent them, sequence bits 0
    uint32_t slot;
    bool field;         // a field reading belongs to this slot
    uint32_t mv;
    uint32_t gap;       // MSC_GAP: slots lost
} msc_slot_t;

void MscEncInit(msc_enc_t *e, uint8_t *buf, uint32_t size);
// a slot's words, and the field reading if field: false once the buffer is full
bool MscEncSlot(msc_enc_t *e, const uint16_t w[MSC_SLOT_WORDS], bool field, uint32_t mv);
// slots lost: false once the buffer is full
bool MscEncGap(msc_enc_t *e, uint32_t n);
void MscEncEnd(msc_enc_t *e);

void MscDecInit(msc_dec_t *d, const uint8_t *buf, uint32_t len, uint32_t first_slot, uint8_t version);
// more of the stream, starting at a token
void MscDecFeed(msc_dec_t *d, const uint8_t *buf, uint32_t len);
msc_item_t MscDecNext(msc_dec_t *d, msc_slot_t *out);

// bytes of the token at p, 0 if it is cut short or not one
uint32_t MscTokenLen(const uint8_t *p, uint32_t avail, uint8_t version);

#endif
