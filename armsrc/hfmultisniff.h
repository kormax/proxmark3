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
// Sniff ISO14443A, ISO14443B, ISO15693 and FeliCa at once (PM5 only)
//-----------------------------------------------------------------------------
#ifndef __HFMULTISNIFF_H
#define __HFMULTISNIFF_H

#include "common.h"
#include "pm3_cmd.h"

// thr is the reader latch threshold, in steps of 8 ADC counts
int HfMultiSniff(uint8_t thr);
// Raw ADC bytes into BigBuf, eight a slot, oldest first; len gets how many
int HfMultiSniffRaw(uint8_t raw, bool trigger, uint8_t thr, uint32_t *len);
// The FPGA's slot words packed into a capture at the top of BigBuf, until it is full
int HfMultiSniffCapture(bool trigger, uint8_t thr, hf_multisniff_capture_t *info);
// A capture's stream through the decoders into the trace, in pieces of whole tokens
int HfMultiSniffReplay(uint8_t flags, uint32_t first_slot, const uint8_t *data, uint16_t len);

// Whether a decoded tag answer of mod's technology, started at start (carrier
// periods), is one: false when it is noise or another technology's modulation.
bool MultiSniffAccept(uint8_t mod, uint32_t start);

// Logs a frame tagged with its modulation, a MULTISNIFF_MOD_ of protocols.h.
// Times are in carrier periods. Returns false once the trace is full.
bool MultiSniffLog(uint8_t mod, const uint8_t *data, uint16_t len, uint32_t start, uint32_t end,
                   const uint8_t *parity, bool reader2tag);

#endif
