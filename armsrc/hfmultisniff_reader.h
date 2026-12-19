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
// Multi sniff: one decoder for every protocol's modulation of the field
//-----------------------------------------------------------------------------

#ifndef HFMULTISNIFF_READER_H__
#define HFMULTISNIFF_READER_H__

#include "common.h"

typedef struct {
    uint8_t mod;            // MULTISNIFF_MOD_
    bool reader2tag;
    const uint8_t *data;
    uint16_t len;
    uint8_t last_bits;      // bits of a short last byte, 0 for a whole one
    const uint8_t *parity;  // 14a only
    uint32_t start;         // carrier periods
    uint32_t end;
} msr_frame_t;

// false stops the decoder: the trace is full
typedef bool (*msr_emit_t)(const msr_frame_t *frame);

void MsrInit(msr_emit_t emit);
void MsrReset(void);
// drop what the decoders started: a tag's load modulation, not a reader's
void MsrDrop(void);
// One slot of the reader latch: a bit each 4 carrier periods, the oldest in
// bit 15. t is when the slot starts, in carrier periods.
bool MsrSlot(uint16_t map, uint32_t t);
// inside a reader frame, and since when
bool MsrLocked(uint32_t *since);
// past a FeliCa preamble: a frame strong enough for the latch
bool MsrFelicaLocked(void);
// frames of a MULTISNIFF_TECH_ dropped as made of another one's edges
uint32_t MsrDroppedInside(uint8_t tech);

#endif
