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
// Sniff ISO14443A, ISO14443B, ISO15693 and FeliCa at once (PM5 only).
//
// The FPGA (fpga/pm5/hi_multisniff.v) sends four 16 bit words per slot of 64
// carrier periods: a latch on the field's modulation, and the tag side
// demodulators' outputs. One decoder (hfmultisniff_reader.c) makes the reader
// frames of every protocol and rate out of the latch, and FeliCa answers too,
// a card modulating the field the way its reader does. The tag side decoders
// take the subcarrier answers. Each logged frame ends with the bits of its last
// byte and its MULTISNIFF_MOD_, see `trace list -t multi`. The first record
// marks the trace as such; reader field changes are records too.
//
// No CRC and no polling order decide what is logged. Whatever a tag side
// decoder makes of another technology's modulation is dropped on the rules of
// the air:
// - a tag answers the reader frame just before it, of its own technology
// - frames do not overlap: one that ends inside a frame another technology
//   has synced on (SOF, FeliCa preamble and sync) since before it began is noise
// - no ISO14443A answer is shorter than 4 bits
//-----------------------------------------------------------------------------
#include "hfmultisniff.h"
#include "hfmultisniff_reader.h"
#include "hfmultisniff_bpsk.h"
#include "multisniff_capture.h"

#include <string.h>
#include "proxmark3_arm.h"
#include "appmain.h"
#include "BigBuf.h"
#include "cmd.h"
#include "crc16.h"
#include "dbprint.h"
#include "fpga_apis.h"
#include "fpga_loader.h"
#include "rssi_apis.h"
#include "protocols.h"
#include "ticks_apis.h"
#include "usb_read_ng.h"
#include "util.h"
#include "iso14443a.h"
#include "iso14443b.h"
#include "iso15693.h"
#include "felica.h"
#include "iso18.h"

#ifdef PM5

#define MS_SLOT_WORDS       MSC_SLOT_WORDS
#define MS_DMA_WORDS        8192    // 1024 slots, 4.8 ms
#define MS_DMA_MASK         (MS_DMA_WORDS - 1)
// fewer free words than this and the DMA is about to overwrite unread data
#define MS_DMA_GUARD        512

// w0 = 1, seq[2:0], n14a[1:0], fel212, 14a tag nibble 0, nibble 1, 0
// w1 = 0x0002 (version 1: I[6:0], Q[6:0], 10)    w2 = 15693 word[15:2], 01
// w3 = reader latch    w4, w5 = I[6:0], Q[6:0], 11 over the slot's halves
// w6, w7 = the envelope, eight 4 bit values (version 1: 0x0003)
#define MS_W0_SEQ(w)        (((w) >> 12) & 0x7)
#define MS_W0_N14A(w)       (((w) >> 10) & 0x3)
#define MS_W0_FEL212(w)     (((w) >> 9) & 0x1)
#define MS_W0_A_TAG0(w)     (((w) >> 5) & 0xF)
#define MS_W0_A_TAG1(w)     (((w) >> 1) & 0xF)
// an I/Q word's 7 bit I and Q, as the high and low signed bytes
#define MS_IQ(w)            (((w) & 0xFE00) | (((w) & 0x01FC) >> 1))


// Reader field from the HF RSSI, which is DC coupled; the FPGA's ADC is not,
// it reads the same with the field on and off. Hysteresis in mV, and the
// slots a level must hold: long enough that no modulation pause reads as off.
// Off reads 0.4-0.75 V, a reader's low power field (and its polls) 1.0-1.25 V.
#define MS_FIELD_ON_MV      900
#define MS_FIELD_OFF_MV     700
#define MS_FIELD_ON_SLOTS   8       // 38 us
#define MS_FIELD_OFF_SLOTS  64      // 300 us

// longest frame of all four, an ISO15693 response
#define MS_LOG_MAX          2116

// no stream from the FPGA this long after start: its image lacks the mode
#define MS_NO_STREAM_MS     200

// housekeeping (button, USB) every this many slots, 2.4 ms, or idle loops
#define MS_HOUSEKEEPING     512
#define MS_IDLE_LOOPS       20000

// slots the clock starts at, keeps times counted back from the first frames positive
#define MS_FIRST_SLOT       1024

// how long before a decoder is past its sync the frame began, in carrier periods
#define MS_LEAD_B           (13 * 128)      // SOF
#define MS_LEAD_V           1024            // reader SOF, tag SOF at the high rate
#define MS_LEAD_F           (32 * 64)       // 16 bits of preamble, the sync

#define MS_TECHS            5               // MULTISNIFF_TECH_ is the index

static uint8_t *s_log_buf;
static uint8_t *s_log_par;

// technology of the last reader frame, 0 for none, and its end
static uint8_t s_reader_tech;
static uint32_t s_reader_end;
// per technology: a reader frame went by, and the end of the last one
static bool s_reader_seen[MS_TECHS];
static uint32_t s_reader_tech_end[MS_TECHS];
// a reader may poll others while it waits: FeliCa's 16 polling slots and then some
#define MS_ANSWER_WINDOW    (40 * 13560)    // 40 ms
// how far a tag decoder's start, counted back from its end, may be off
#define MS_ANSWER_MARGIN    256
// per technology: inside a frame past its sync, and since when (carrier periods)
static bool s_locked[MS_TECHS];
static uint32_t s_locked_since[MS_TECHS];
// per technology: locked while a reader frame was, on that reader's own field steps
static bool s_locked_in_reader[MS_TECHS];
// frames dropped, per technology
static uint32_t s_dropped_overlap[MS_TECHS];
static uint32_t s_dropped_unasked[MS_TECHS];
static uint32_t s_dropped_short;

// a tag answers its own technology's reader, other ones' frames only in its window
static bool ZWFUNC ms_unasked(uint8_t tech, uint32_t start) {
    return tech != s_reader_tech &&
           (s_reader_seen[tech] == false || (start - s_reader_tech_end[tech]) > MS_ANSWER_WINDOW);
}

bool MultiSniffAccept(uint8_t mod, uint32_t start) {
    uint8_t tech = MULTISNIFF_TECH(mod);

    // no tag answers before its reader is done
    uint32_t since;
    if ((int32_t)(start - (s_reader_end - MS_ANSWER_MARGIN)) < 0 ||
            (MsrLocked(&since) && (int32_t)(start - since) > 0)) {
        s_dropped_overlap[tech]++;
        return false;
    }
    for (uint8_t i = 1; i < MS_TECHS; i++) {
        if (i != tech && s_locked[i] && (int32_t)(start - s_locked_since[i]) > 0) {
            s_dropped_overlap[tech]++;
            return false;
        }
    }
    if (ms_unasked(tech, start)) {
        s_dropped_unasked[tech]++;
        return false;
    }
    return true;
}

static bool ms_trace(uint8_t mod, uint8_t last_bits, const uint8_t *data, uint16_t len, uint32_t start, uint32_t end,
                     const uint8_t *parity, bool reader2tag) {
    memcpy(s_log_buf, data, len);
    s_log_buf[len] = last_bits;
    s_log_buf[len + 1] = mod;

    const uint8_t *par = NULL;
    if (parity != NULL) {
        memset(s_log_par, 0, ((len + 1) / 8) + 1);
        memcpy(s_log_par, parity, ((len - 1) / 8) + 1);
        // the two bytes at the end have no parity
        s_log_par[len / 8] &= ~(0x80 >> (len & 7));
        par = s_log_par;
    }

    if (MULTISNIFF_TECH(mod) == MULTISNIFF_TECH_V) {
        LogTrace_ISO15693(s_log_buf, len + 2, start, end, par, reader2tag);
    } else {
        LogTrace(s_log_buf, len + 2, start, end, par, reader2tag);
    }
    // LogTrace turns tracing off once the trace is full
    return get_tracing();
}

// A B answer without SOF has no sync to tell it from another reader's modulation:
// held until the next record, dropped if that one is the reader's and starts before it ends.
static uint8_t *s_hold_buf;
static uint16_t s_hold_len;
static uint8_t s_hold_mod;
static uint32_t s_hold_start;
static uint32_t s_hold_end;

static bool ms_hold_flush(void) {
    if (s_hold_len == 0) {
        return true;
    }
    uint16_t len = s_hold_len;
    s_hold_len = 0;
    return ms_trace(s_hold_mod, 0, s_hold_buf, len, s_hold_start, s_hold_end, NULL, false);
}

static bool ms_log(uint8_t mod, uint8_t last_bits, const uint8_t *data, uint16_t len, uint32_t start, uint32_t end,
                   const uint8_t *parity, bool reader2tag) {
    if (len == 0 || len > MS_LOG_MAX) {
        return true;
    }

    if (s_hold_len > 0) {
        // a reader frame, or a B answer with its SOF, that starts inside the
        // held one: the held one was made of its signal
        bool sof = (MULTISNIFF_TECH(mod) == MULTISNIFF_TECH_B) && ((mod & MULTISNIFF_MOD_B_NO_SOF) == 0);
        if ((reader2tag || sof) && (int32_t)(start - s_hold_end) < 0) {
            s_dropped_overlap[MULTISNIFF_TECH_B]++;
            s_hold_len = 0;
        } else if (ms_hold_flush() == false) {
            return false;
        }
    }

    if ((mod == MULTISNIFF_MOD_B_106_NO_SOF || mod == MULTISNIFF_MOD_B_106_NO_SOF_EOF) && len <= MAX_FRAME_SIZE) {
        memcpy(s_hold_buf, data, len);
        s_hold_len = len;
        s_hold_mod = mod;
        s_hold_start = start;
        s_hold_end = end;
        return true;
    }
    return ms_trace(mod, last_bits, data, len, start, end, parity, reader2tag);
}

bool MultiSniffLog(uint8_t mod, const uint8_t *data, uint16_t len, uint32_t start, uint32_t end,
                   const uint8_t *parity, bool reader2tag) {
    return ms_log(mod, 0, data, len, start, end, parity, reader2tag);
}

//-----------------------------------------------------------------------------
// ISO14443A answers, the same decoding as SniffIso14443a
//-----------------------------------------------------------------------------
static uint8_t s_a_prev;
static bool s_a_odd;
static ms_bpsk_t s_a212;        // answers at 212 kbit/s
static ms_bpsk_t s_a424;        // and at 424
static bool s_a_bpsk_expect;    // after an A reader frame

static void ms14a_tag_reset(void) {
    Demod14aReset();
}

// the shortest answer, an ACK / NAK
#define MS14A_MIN_TAG_BITS      4

// bit_count is what the decoder left: the bits of a short last byte, 0 for a whole one
static bool ms14a_log(const uint8_t *data, uint16_t len, uint16_t bit_count, const uint8_t *parity,
                      uint32_t start, uint32_t end) {
    uint32_t bits = (len * 8) - ((bit_count > 0) ? (8 - bit_count) : 0);
    if (bits < MS14A_MIN_TAG_BITS) {
        s_dropped_short++;
        return true;
    }
    if (MultiSniffAccept(MULTISNIFF_MOD_A_106, start) == false) {
        return true;
    }
    // answered at 106 kbit/s
    s_a_bpsk_expect = false;
    return ms_log(MULTISNIFF_MOD_A_106, bit_count, data, len, start, end, parity, false);
}

// one nibble of tag samples; t16 is its time, in 16 carrier periods
static bool ZWFUNC ms14a_nibble(uint8_t n, uint32_t t16) {
    bool ok = true;

    // two nibbles (8 samples) per call, as SniffIso14443a pairs them
    if (s_a_odd) {
        uint8_t tagdata = (s_a_prev << 4) | n;
        tDemod14a *demod = GetDemod14a();
        if (ManchesterDecoding(tagdata, 0, t16 - 4)) {
            LED_B_ON();
            ok = ms14a_log(demod->output, demod->len, demod->bitCount, demod->parity,
                           demod->startTime * 16 - DELAY_TAG_AIR2ARM_AS_SNIFFER,
                           demod->endTime * 16 - DELAY_TAG_AIR2ARM_AS_SNIFFER);
            Demod14aReset();
            LED_B_OFF();
        }
    }

    s_a_prev = n;
    s_a_odd = !s_a_odd;
    return ok;
}

// past an answer's SOF, and its start
static bool ZWFUNC ms14a_synced(uint32_t *start) {
    tDemod14a *demod = GetDemod14a();
    if (demod->state != DEMOD_14A_MANCHESTER_DATA) {
        return false;
    }
    *start = demod->startTime * 16 - DELAY_TAG_AIR2ARM_AS_SNIFFER;
    return true;
}

// past an answer's first byte, and its start
static bool ZWFUNC ms14a_answering(uint32_t *start) {
    return ms14a_synced(start) && (GetDemod14a()->len > 0);
}

// answers at 212 and 424 kbit/s, BPSK in the I/Q words as B ones are
static bool ZWFUNC ms14a_bpsk_answering(uint32_t *start) {
    return s_a_bpsk_expect && (MsBpskLocked(&s_a212, start) || MsBpskLocked(&s_a424, start));
}

static void ZWFUNC ms14a_bpsk_reset(void) {
    MsBpskReset(&s_a212);
    MsBpskReset(&s_a424);
}

// one I/Q word for d, its frames as mod
static inline __attribute__((always_inline)) bool ms14a_bpsk_word(ms_bpsk_t *d, uint8_t mod, uint16_t iq, uint32_t t) {
    // a 106 kbit/s answer under way: a close card's can look like a lead-in
    uint32_t start;
    if (MsBpskLeading(d) && ms14a_synced(&start)) {
        MsBpskReset(d);
        return true;
    }
    if (MsBpskStep(d, (int8_t)(iq >> 8), (int8_t)(iq & 0xFF), t) == false) {
        return true;
    }
    // a 424 kbit/s answer read at 212
    if (d == &s_a212 && MsBpskUnpaired(&s_a424)) {
        return true;
    }
    // the other decoders only made noise of it
    Demod14aReset();
    MsBpskReset((d == &s_a212) ? &s_a424 : &s_a212);
    if (MultiSniffAccept(mod, d->start) == false) {
        return true;
    }
    return ms_log(mod, 0, d->out, d->len, d->start, d->end, d->parity, false);
}

//-----------------------------------------------------------------------------
// FeliCa answers at 212 kbit/s from the FPGA's own FeliCa demodulator, for a
// card too weak for the latch: the same decoding as felica_sniff
//-----------------------------------------------------------------------------
static felica_frame_t s_ff;
static uint8_t s_f_byte;
static uint8_t s_f_bits;
static uint32_t s_f_byte_start;
// the last 32 bits, the newest in bit 0
static uint32_t s_f_hist;

#define MS_FELICA_SYNC          0xB24D

// the last FeliCa answer logged, from either decoder
static uint32_t s_f_last_start;
static uint32_t s_f_last_end;
static bool s_f_last_valid;
// an answer both decoders got
#define MS_FELICA_SAME_MARGIN   1024

static bool msfelica_seen(uint32_t start, uint32_t end) {
    if (s_f_last_valid &&
            (int32_t)(start - (s_f_last_end + MS_FELICA_SAME_MARGIN)) < 0 &&
            (int32_t)((end + MS_FELICA_SAME_MARGIN) - s_f_last_start) > 0) {
        return true;
    }
    s_f_last_start = start;
    s_f_last_end = end;
    s_f_last_valid = true;
    return false;
}

static void msfelica_reset(void) {
    FelicaFrameReset(&s_ff);
    s_f_byte = 0;
    s_f_bits = 0;
}

// past the sync, receiving the length, data or CRC
static bool ZWFUNC msfelica_locked(void) {
    return (s_ff.state >= STATE_GET_LENGTH) && (s_ff.state < STATE_FULL);
}

// one bit per slot, slot is its time in 64 carrier periods
static bool ZWFUNC msfelica_bit(uint8_t bit, uint32_t slot) {
    // Only a preamble and sync start a frame, the decoder would take a sync
    // anywhere. They also start one over, if a frame is cut short.
    // The preamble reads as all 0s or all 1s, by the phase the slicer took it at.
    s_f_hist = (s_f_hist << 1) | bit;
    uint16_t preamble = s_f_hist >> 16;
    uint16_t sync = s_f_hist & 0xFFFF;
    bool inverted = (sync == (uint16_t)~MS_FELICA_SYNC);
    if ((preamble == 0x0000 || preamble == 0xFFFF) && (sync == MS_FELICA_SYNC || inverted)) {
        FelicaFrameReset(&s_ff);
        s_ff.state = STATE_GET_LENGTH;
        s_ff.framebytes[0] = 0xB2;
        s_ff.framebytes[1] = 0x4D;
        s_ff.framebytes[2] = 0x00;
        s_ff.byte_offset = 0;
        s_ff.posCnt = 1;
        s_ff.polarity = inverted ? FELICA_POLARITY_INVERTED : FELICA_POLARITY_NORMAL;
        s_ff.startTime = slot - 15;
        s_ff.endTime = s_ff.startTime;
        s_f_byte = 0;
        s_f_bits = 0;
        return true;
    }

    if (msfelica_locked() == false) {
        return true;
    }

    if (s_f_bits == 0) {
        s_f_byte_start = slot;
    }
    // LSB first, as the SSC delivers it in FeliCa mode
    s_f_byte |= (bit << s_f_bits);
    if (++s_f_bits < 8) {
        return true;
    }

    uint8_t b = s_f_byte;
    s_f_byte = 0;
    s_f_bits = 0;

    Process18092Byte(&s_ff, b, s_f_byte_start);
    if (s_ff.state != STATE_FULL) {
        return true;
    }

    bool ok = true;
    // all reader frames are even, all tag frames odd; the latch has the reader's
    bool reader = ((s_ff.framebytes[3] % 2) == 0);
    uint32_t start = felica_timer_to_carrier_periods(s_ff.startTime, false) - DELAY_AIR2ARM_AS_READER;
    uint32_t end = felica_timer_to_carrier_periods(s_ff.endTime, false) - DELAY_AIR2ARM_AS_READER;
    if (reader == false && MultiSniffAccept(MULTISNIFF_MOD_F_212, start) && msfelica_seen(start, end) == false) {
        ok = MultiSniffLog(MULTISNIFF_MOD_F_212, s_ff.framebytes, s_ff.len, start, end, NULL, false);
    }
    FelicaFrameReset(&s_ff);
    return ok;
}

//-----------------------------------------------------------------------------
// FeliCa answers at 424 kbit/s from the envelope words, for a card too weak
// for the latch: four values a bit, a Manchester bit the first half's sum less
// the second's. A frame starts at preamble and sync, on whichever of the four
// phases has them, in either polarity.
//-----------------------------------------------------------------------------
#define MS_FENV_VALUES      4       // values a bit
// a preamble's |half difference| below this, x16 as s_fe_mag holds it: noise
#define MS_FENV_MIN_MAG     32
// nibbles -2 to +1: the envelope's noise
#define MS_FENV_QUIET       0x6666

static uint16_t s_fe_prev;              // the last slot's w7: its last values
static uint32_t s_fe_hist[MS_FENV_VALUES];  // bits by phase, the newest in bit 0
static uint16_t s_fe_mag[MS_FENV_VALUES];   // |half difference| by phase, x16, leaky
static bool s_fe_active;                // a preamble's magnitude or a frame: every slot counts
static bool s_fe_locked;
static uint32_t s_fe_lock_t;            // the sync's end
static uint8_t s_fe_phase;
static bool s_fe_inv;
static uint8_t s_fe_byte;
static uint8_t s_fe_bits;
static uint16_t s_fe_len;               // bytes so far, sync included
static uint16_t s_fe_want;              // the frame's bytes, sync and CRC included
static uint32_t s_fe_start;
static uint32_t s_fe_end;
static uint8_t s_fe_buf[2 + 255 + 2];
static bool s_fe_held;                  // a frame waiting for the latch to finish one

static void msfenv_reset(void) {
    s_fe_prev = 0;
    memset(s_fe_hist, 0x55, sizeof(s_fe_hist));
    memset(s_fe_mag, 0, sizeof(s_fe_mag));
    s_fe_active = false;
    s_fe_locked = false;
    s_fe_held = false;
}

// the frame, unless the latch logged it
static bool ZWFUNC msfenv_log(void) {
    s_fe_held = false;
    if (msfelica_seen(s_fe_start, s_fe_end)) {
        return true;
    }
    return MultiSniffLog(MULTISNIFF_MOD_F_424, s_fe_buf, s_fe_len, s_fe_start, s_fe_end, NULL, false);
}

// nothing for the decoder in this slot and none in progress: the envelope
// quiet or flat, which no Manchester bit is, or no FeliCa answer starting
// now would be kept
static inline __attribute__((always_inline)) bool msfenv_idle(uint16_t w6, uint16_t w7, uint32_t t) {
    if (s_fe_active) {
        return false;
    }
    if ((((w6 ^ (w6 >> 1)) | (w7 ^ (w7 >> 1))) & MS_FENV_QUIET) == 0) {
        return true;
    }
    if ((w6 == w7) && (w6 == (uint16_t)((w6 >> 4) | (w6 << 12)))) {
        return true;
    }
    uint32_t since;
    return ms_unasked(MULTISNIFF_TECH_F, t) || MsrLocked(&since);
}

// phase p's newest bit, of a frame or a sync; t is the carrier period it ends at
static bool ZWFUNC msfenv_event(uint8_t p, uint32_t t) {
    uint32_t h = s_fe_hist[p];
    bool inv = (h == (0xFFFF0000u | (uint16_t)~MS_FELICA_SYNC));
    // neighbouring phases see the sync too: within its bit, the strongest wins
    if ((h == MS_FELICA_SYNC || inv) && s_fe_mag[p] >= MS_FENV_MIN_MAG &&
            (s_fe_locked == false ||
             ((t - s_fe_lock_t) < (8 * MS_FENV_VALUES) && s_fe_mag[p] > s_fe_mag[s_fe_phase]))) {
        bool ok = s_fe_held ? msfenv_log() : true;
        s_fe_locked = true;
        s_fe_lock_t = t;
        s_fe_phase = p;
        s_fe_inv = inv;
        s_fe_buf[0] = 0xB2;
        s_fe_buf[1] = 0x4D;
        s_fe_len = 2;
        s_fe_want = 0;
        s_fe_byte = 0;
        s_fe_bits = 0;
        s_fe_start = t - (16 * 8 * MS_FENV_VALUES);
        return ok;
    }
    if (s_fe_locked == false || p != s_fe_phase) {
        return true;
    }

    // MSB first
    s_fe_byte = (s_fe_byte << 1) | ((h & 1) ^ s_fe_inv);
    if (++s_fe_bits < 8) {
        return true;
    }
    s_fe_bits = 0;
    s_fe_buf[s_fe_len++] = s_fe_byte;
    if (s_fe_len == 3) {
        // the length counts itself; then two bytes of CRC
        if (s_fe_byte < 2) {
            s_fe_locked = false;
            return true;
        }
        s_fe_want = 2 + s_fe_byte + 2;
    }
    if (s_fe_len < s_fe_want) {
        return true;
    }
    s_fe_locked = false;

    // all reader frames are even, all tag frames odd; the latch has the reader's
    if ((s_fe_buf[3] % 2) == 0 || MultiSniffAccept(MULTISNIFF_MOD_F_424, s_fe_start) == false) {
        return true;
    }
    s_fe_end = t;
    // of a frame both have, the latch's copy is the better one
    if (MsrFelicaLocked()) {
        s_fe_held = true;
        return true;
    }
    return msfenv_log();
}

// a slot's envelope words, the slot ending at slot * 64
static bool ZWFUNC msfenv_slot(uint16_t w6, uint16_t w7, uint32_t slot) {
    // the last slot's last values, then this slot's, oldest first
    int8_t v[MS_FENV_VALUES - 1 + 8];
    uint32_t w = ((uint32_t)s_fe_prev << 20) | ((uint32_t)w6 << 4) | (w7 >> 12);
    for (uint8_t i = 0; i < 8; i++) {
        v[i] = (int8_t)((int32_t)(w << (4 * i)) >> 28);
    }
    v[8] = (int8_t)((int32_t)((uint32_t)w7 << 20) >> 28);
    v[9] = (int8_t)((int32_t)((uint32_t)w7 << 24) >> 28);
    v[10] = (int8_t)((int32_t)((uint32_t)w7 << 28) >> 28);

    bool ok = true;
    if (s_fe_held && MsrFelicaLocked() == false) {
        ok = msfenv_log();
    }
    bool locked = s_fe_locked;
    uint32_t t = (slot - 1) * 64;
    for (uint8_t i = 0; i < 8; i++) {
        // the bit ending at value i: its first half less its second
        uint8_t p = i & (MS_FENV_VALUES - 1);
        int m = v[i] + v[i + 1] - v[i + 2] - v[i + 3];
        uint32_t h = (s_fe_hist[p] << 1) | (m > 0);
        s_fe_hist[p] = h;
        s_fe_mag[p] = s_fe_mag[p] - (s_fe_mag[p] >> 4) + ABS(m);
        t += 8;
        uint16_t sync = (uint16_t)h ^ MS_FELICA_SYNC;
        if ((locked && p == s_fe_phase) || sync == 0 || sync == 0xFFFF) {
            ok = msfenv_event(p, t) && ok;
            locked = s_fe_locked;
        }
    }
    s_fe_prev = w7;

    s_fe_active = s_fe_locked || s_fe_held ||
                  s_fe_mag[0] >= MS_FENV_MIN_MAG || s_fe_mag[1] >= MS_FENV_MIN_MAG ||
                  s_fe_mag[2] >= MS_FENV_MIN_MAG || s_fe_mag[3] >= MS_FENV_MIN_MAG;
    return ok;
}

//-----------------------------------------------------------------------------
// Frames of the latch decoder
//-----------------------------------------------------------------------------
static uint32_t s_latch_frames[MS_TECHS];

static bool ms_latch_frame(const msr_frame_t *f) {
    uint8_t tech = MULTISNIFF_TECH(f->mod);
    if (tech < MS_TECHS) {
        s_latch_frames[tech]++;
    }

    bool ok = true;
    if (f->reader2tag == false) {
        // a FeliCa answer, which the FeliCa demodulator may have had first
        if (MultiSniffAccept(f->mod, f->start) == false || msfelica_seen(f->start, f->end)) {
            return true;
        }
    } else {
        // the latch follows a close card's load modulation: not a command, its answer
        uint32_t answer;
        if ((ms14a_synced(&answer) || ms14a_bpsk_answering(&answer)) &&
                (int32_t)(f->start - (answer - MS_ANSWER_MARGIN)) > 0) {
            s_dropped_overlap[tech]++;
            return true;
        }
        // a new command: no tag answers before it ends, this technology's waits for its answer
        s_reader_tech = tech;
        s_reader_end = f->end;
        s_reader_seen[tech] = true;
        s_reader_tech_end[tech] = f->end;
        ms14a_tag_reset();
        ms14a_bpsk_reset();
        s_a_bpsk_expect = (tech == MULTISNIFF_TECH_A);
        msfelica_reset();
        // the envelope's frame the latch was thought to have: this is a command
        if (s_fe_held) {
            ok = msfenv_log();
        }
        msfenv_reset();
        if (tech == MULTISNIFF_TECH_B) {
            MultiSniff14bReaderFrame();
        } else {
            MultiSniff14bTagReset();
        }
        if (tech == MULTISNIFF_TECH_V) {
            MultiSniff15ReaderFrame(f->data[0]);
        } else {
            MultiSniff15TagReset();
        }
    }
    return ms_log(f->mod, f->last_bits, f->data, f->len, f->start, f->end, f->parity, f->reader2tag) && ok;
}

static void ms_reset_all(void) {
    MsrReset();
    ms14a_tag_reset();
    ms14a_bpsk_reset();
    s_a_bpsk_expect = false;
    MultiSniff14bReset();
    MultiSniff15Reset();
    msfelica_reset();
    msfenv_reset();
    s_a_odd = false;
    s_reader_tech = 0;
    s_reader_end = 0;
    memset(s_reader_seen, 0, sizeof(s_reader_seen));
    s_f_last_valid = false;
    memset(s_locked, 0, sizeof(s_locked));
    memset(s_locked_in_reader, 0, sizeof(s_locked_in_reader));
}

static void ZWFUNC ms_lock(uint8_t tech, bool locked, uint32_t now, uint32_t lead) {
    if (locked && s_locked[tech] == false) {
        s_locked_since[tech] = now - lead;
        uint32_t since;
        s_locked_in_reader[tech] = MsrLocked(&since);
    }
    s_locked[tech] = locked;
}

// a tag answer under way, and its start: A past its first byte, B and V past
// their SOF but not locked inside a reader frame, as their channels take its
// field steps too. Not FeliCa, whose demodulator takes a reader's polls too.
static bool ZWFUNC ms_answering(uint32_t *start) {
    if (ms14a_answering(start) || ms14a_bpsk_answering(start)) {
        return true;
    }
    const uint8_t techs[] = { MULTISNIFF_TECH_B, MULTISNIFF_TECH_V };
    for (uint8_t i = 0; i < ARRAYLEN(techs); i++) {
        if (s_locked[techs[i]] && s_locked_in_reader[techs[i]] == false) {
            *start = s_locked_since[techs[i]];
            return true;
        }
    }
    return false;
}

static bool ms_dma_start(uint16_t *buf, uint16_t words) {
    if (FpgaSetupSscRxDmaSingle(buf, words) == false) {
        return false;
    }
    // AT32's Repeat helper rearms a single transfer; use the native ring
    FPGA_SSC_DMA_RX_Disable();
    DMA_CHANNEL_SSC->ctrl_bit.lm = 1;
    uint32_t primask = __get_PRIMASK();
    __disable_irq();
    spi_i2s_flag_clear(SPI_SSC, SPI_I2S_ROERR_FLAG);
    FPGA_SSC_DMA_RX_Refresh_Single(buf, words);
    __set_PRIMASK(primask);
    return true;
}

// the marker bits of a slot's first six words
static bool ZWFUNC ms_is_slot(const uint16_t *dma, uint32_t rd) {
    return ((dma[rd] & 0x8001) == 0x8000) &&
           ((dma[(rd + 1) & MS_DMA_MASK] & 0x3) == 0x2) &&
           ((dma[(rd + 2) & MS_DMA_MASK] & 0x3) == 0x1) &&
           ((dma[(rd + 4) & MS_DMA_MASK] & 0x3) == 0x3) &&
           ((dma[(rd + 5) & MS_DMA_MASK] & 0x3) == 0x3);
}

// reader field, from one RSSI reading in mV taken at slot
static bool s_field_on;
static bool s_field_run;
static uint32_t s_field_run_start;

static bool ZWFUNC ms_field(uint32_t mv, uint32_t slot) {
    bool other = s_field_on ? (mv <= MS_FIELD_OFF_MV) : (mv >= MS_FIELD_ON_MV);
    if (other == false) {
        s_field_run = false;
        return true;
    }
    if (s_field_run == false) {
        s_field_run = true;
        s_field_run_start = slot;
    }
    if ((slot - s_field_run_start) < (s_field_on ? MS_FIELD_OFF_SLOTS : MS_FIELD_ON_SLOTS)) {
        return true;
    }

    s_field_on = !s_field_on;
    s_field_run = false;
    if (s_field_on) {
        LED_D_ON();
    } else {
        LED_D_OFF();
        // nothing carries over a field reset
        ms_reset_all();
    }
    uint8_t state = s_field_on;
    uint32_t t = s_field_run_start * 64;
    return MultiSniffLog(MULTISNIFF_MOD_FIELD, &state, 1, t, t, NULL, true);
}

// true when the user asked to stop
static bool ms_housekeeping(void) {
    WDT_HIT();
    if (BUTTON_PRESS()) {
        return true;
    }
    return (usb_read_ng_has_buffered_data() || data_available_fast()) && data_available();
}

// the FPGA takes the client's raw mode as is
PM3_STATIC_ASSERT(MULTISNIFF_RAW_MEAN == FPGA_HF_MULTISNIFF_RAW_MEAN, multisniff_raw_mean);
PM3_STATIC_ASSERT(MULTISNIFF_RAW_MINMAX == FPGA_HF_MULTISNIFF_RAW_MINMAX, multisniff_raw_minmax);
PM3_STATIC_ASSERT(MULTISNIFF_RAW_READER == FPGA_HF_MULTISNIFF_RAW_READER, multisniff_raw_reader);

// waits for the reader field to come on, PM3_EOPABORTED when the user stops
static int ms_trigger(void) {
    bool was_off = false;
    uint16_t housekeeping = 0;
    for (;;) {
        if (AdcRssiDataReady(ADC_RSSI_CH_HF)) {
            uint32_t mv = AdcRssiDataToMilliVolt(AdcRssiDataRead(ADC_RSSI_CH_HF), ADC_RSSI_CH_HF);
            AdcSetupRssiChannel(ADC_RSSI_CH_HF);
            if (mv <= MS_FIELD_OFF_MV) {
                was_off = true;
            } else if (was_off && mv >= MS_FIELD_ON_MV) {
                return PM3_SUCCESS;
            }
        }
        if (++housekeeping >= MS_HOUSEKEEPING) {
            housekeeping = 0;
            if (ms_housekeeping()) {
                return PM3_EOPABORTED;
            }
        }
    }
}

int HfMultiSniffRaw(uint8_t raw, bool trigger, uint8_t thr, uint32_t *len) {
    *len = 0;
    if (raw < FPGA_HF_MULTISNIFF_RAW_MEAN || raw > FPGA_HF_MULTISNIFF_RAW_READER || thr > 15) {
        return PM3_EINVARG;
    }

    LEDsoff();
    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);
    BigBuf_free();
    BigBuf_Clear_ext(false);

    // from the top of BigBuf, where the client looks for it
    uint32_t size = BigBuf_max_traceLen() & ~1;
    uint8_t *mem = BigBuf_calloc(size);
    if (mem == NULL) {
        BigBuf_free();
        return PM3_EMALLOC;
    }

    FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_MULTISNIFF | raw | (thr << FPGA_HF_MULTISNIFF_THR_SHIFT));
    SetAdcMuxFor(ADC_MUXSEL_HIPKD);
    FpgaSetupSsc(FPGA_MAJOR_MODE_HF_MULTISNIFF);
    AdcSetupRssiChannel(ADC_RSSI_CH_HF);

    int res = trigger ? ms_trigger() : PM3_SUCCESS;

    if (res == PM3_SUCCESS) {
        LED_A_ON();
        uint32_t start_ms = GetTickCount();
        uint32_t i = 0;
        while (i < size) {
            if (FPGA_SSC_RX_Ready()) {
                uint16_t w = FPGA_SSC_RX_Value();
                // the first sample is the high byte
                mem[i++] = w >> 8;
                mem[i++] = w & 0xFF;
            } else if (i == 0 && (GetTickCount() - start_ms) > MS_NO_STREAM_MS) {
                res = PM3_ENODATA;
                break;
            }
        }
        *len = (res == PM3_SUCCESS) ? size : 0;
    }

    switch_off();
    if (g_dbglevel >= DBG_INFO && res == PM3_SUCCESS) {
        Dbprintf("Multi sniff raw: %u bytes, %u slots", size, size / 8);
    }
    return res;
}

static uint32_t s_field_min;
static uint32_t s_field_max;
static uint32_t s_field_events;

// one field reading in mV, taken at slot
static bool ZWFUNC ms_field_reading(uint32_t mv, uint32_t slot) {
    s_field_min = MIN(s_field_min, mv);
    s_field_max = MAX(s_field_max, mv);
    bool was_on = s_field_on;
    bool ok = ms_field(mv, slot);
    s_field_events += (was_on != s_field_on);
    return ok;
}

// one slot of the FPGA's words through every decoder, the slot ending at
// slot * 64. Returns false once the trace is full.
static bool s_v1;   // a version 1 capture: its w1, no halves' sum, no envelope

// the slot's I/Q from its halves': their sum's [11:5], as w1 was; rounded, as
// each half is already truncated
static uint16_t ZWFUNC ms_slot_iq(uint16_t h0, uint16_t h1) {
    int i = ((int8_t)(h0 >> 8) + (int8_t)(h1 >> 8) + 2) >> 2;
    int q = ((int8_t)(h0 & 0xFF) + (int8_t)(h1 & 0xFF) + 2) >> 2;
    return (uint16_t)(((uint8_t)(i << 1) << 8) | (uint8_t)(q << 1));
}

static bool ZWFUNC ms_slot(const uint16_t w[MS_SLOT_WORDS], uint32_t slot) {
    bool ok = true;
    uint16_t w0 = w[0], w1 = w[1], w2 = w[2], w3 = w[3];

    // every protocol's reader frames, and FeliCa answers
    ok = MsrSlot(w3, (slot - 1) * 64) && ok;

    // ISO14443A answers, its timer follows the reader so a slot has 0, 1 or 2 nibbles
    uint8_t n14a = MS_W0_N14A(w0);
    if (n14a == 2) {
        ok = ms14a_nibble(MS_W0_A_TAG0(w0), (slot - 1) * 4) && ok;
        ok = ms14a_nibble(MS_W0_A_TAG1(w0), slot * 4) && ok;
    } else if (n14a == 1) {
        ok = ms14a_nibble(MS_W0_A_TAG0(w0), slot * 4) && ok;
    }

    // ISO14443B and ISO15693 answers, times in ssp_clk ticks (carrier / 4); the
    // I/Q words as signed bytes I and Q, over the slot and its halves
    uint16_t h0_iq = MS_IQ(w[4]);
    uint16_t h1_iq = MS_IQ(w[5]);
    uint16_t b_iq = s_v1 ? MS_IQ(w1) : ms_slot_iq(h0_iq, h1_iq);
    ok = MultiSniff14bStep(b_iq, h0_iq, h1_iq, slot * 16) && ok;
    if (s_a_bpsk_expect) {
        ok = ms14a_bpsk_word(&s_a212, MULTISNIFF_MOD_A_212, b_iq, slot * 64) && ok;
        ok = ms14a_bpsk_word(&s_a424, MULTISNIFF_MOD_A_424, h0_iq, (slot * 64) - 32) && ok;
        ok = ms14a_bpsk_word(&s_a424, MULTISNIFF_MOD_A_424, h1_iq, slot * 64) && ok;
    }
    ok = MultiSniff15Step(w2, slot * 16) && ok;

    ok = msfelica_bit(MS_W0_FEL212(w0), slot) && ok;
    if (s_v1 == false && msfenv_idle(w[6], w[7], slot * 64) == false) {
        ok = msfenv_slot(w[6], w[7], slot) && ok;
    }

    uint32_t now = slot * 64;
    ms_lock(MULTISNIFF_TECH_B, MultiSniff14bLocked(), now, MS_LEAD_B);
    ms_lock(MULTISNIFF_TECH_V, MultiSniff15Locked(), now, MS_LEAD_V);
    ms_lock(MULTISNIFF_TECH_F, msfelica_locked(), now, MS_LEAD_F);

    // a reader is silent while a tag answers, the latch follows the
    // answer's load modulation then, unless a reader frame came first
    uint32_t answer;
    uint32_t since;
    if (ms_answering(&answer) &&
            (MsrLocked(&since) == false || (int32_t)(since - (answer - MS_ANSWER_MARGIN)) > 0)) {
        MsrDrop();
    }
    return ok;
}

// the decoders' buffers and state, and the trace's first record
static bool ms_init(void) {
    s_log_buf = BigBuf_calloc(MS_LOG_MAX + 2);
    s_log_par = BigBuf_calloc(((MS_LOG_MAX + 1) / 8) + 1);
    uint8_t *a_resp = BigBuf_calloc(MAX_FRAME_SIZE);
    uint8_t *a_resp_par = BigBuf_calloc(MAX_PARITY_SIZE);
    uint8_t *f_buf = BigBuf_calloc(FELICA_MAX_RF_FRAME_SIZE);
    s_hold_buf = BigBuf_calloc(MAX_FRAME_SIZE);

    if (s_log_buf == NULL || s_log_par == NULL ||
            a_resp == NULL || a_resp_par == NULL || f_buf == NULL || s_hold_buf == NULL ||
            MultiSniff14bInit() == false || MultiSniff15Init() == false) {
        if (g_dbglevel >= DBG_ERROR) DbpString("Multi sniff: failed to allocate buffers");
        return false;
    }

    Demod14aInit(a_resp, MAX_FRAME_SIZE, a_resp_par);
    MsBpskInit(&s_a212, true, 64);
    MsBpskInit(&s_a424, true, 32);
    s_ff.framebytes = f_buf;
    MsrInit(ms_latch_frame);
    ms_reset_all();
    s_field_on = false;
    s_field_run = false;
    s_f_hist = 0;
    memset(s_latch_frames, 0, sizeof(s_latch_frames));
    memset(s_dropped_overlap, 0, sizeof(s_dropped_overlap));
    memset(s_dropped_unasked, 0, sizeof(s_dropped_unasked));
    s_dropped_short = 0;
    s_field_min = UINT32_MAX;
    s_field_max = 0;
    s_field_events = 0;
    s_hold_len = 0;

    // marks the trace for `trace list`, and pins the time origin to the start
    uint8_t meta[] = { MULTISNIFF_MAGIC[0], MULTISNIFF_MAGIC[1], MULTISNIFF_VERSION };
    MultiSniffLog(MULTISNIFF_MOD_META, meta, sizeof(meta), 0, 0, NULL, true);
    return true;
}

typedef struct {
    uint32_t slots;
    uint32_t resyncs;
    uint32_t overruns;
    uint32_t max_backlog;
    uint32_t decode_ms;     // replay only
} ms_stats_t;

static void ms_print_stats(const ms_stats_t *st) {
    if (g_dbglevel < DBG_INFO) {
        return;
    }
    DbpString("");
    DbpString(_CYAN_("Multi sniff statistics"));
    DbpString("=================================");
    Dbprintf("  Slots...................%u", st->slots);
    Dbprintf("  Resyncs.................%u", st->resyncs);
    Dbprintf("  Overruns................%u", st->overruns);
    Dbprintf("  Max backlog (words).....%u / %u", st->max_backlog, MS_DMA_WORDS);
    if (st->decode_ms) {
        Dbprintf("  Decode time.............%u ms for %u ms", st->decode_ms, (uint32_t)(((uint64_t)st->slots * 64) / 13560));
    }
    Dbprintf("  Field mV min/max........%u / %u", s_field_min, s_field_max);
    Dbprintf("  Field changes...........%u", s_field_events);
    Dbprintf("  Latch frames............A %u  B %u  V %u  F %u", s_latch_frames[MULTISNIFF_TECH_A],
             s_latch_frames[MULTISNIFF_TECH_B], s_latch_frames[MULTISNIFF_TECH_V], s_latch_frames[MULTISNIFF_TECH_F]);
    Dbprintf("  Dropped, overlap........A %u  B %u  V %u  F %u", s_dropped_overlap[MULTISNIFF_TECH_A],
             s_dropped_overlap[MULTISNIFF_TECH_B], s_dropped_overlap[MULTISNIFF_TECH_V], s_dropped_overlap[MULTISNIFF_TECH_F]);
    Dbprintf("  Dropped, unasked........A %u  B %u  V %u  F %u", s_dropped_unasked[MULTISNIFF_TECH_A],
             s_dropped_unasked[MULTISNIFF_TECH_B], s_dropped_unasked[MULTISNIFF_TECH_V], s_dropped_unasked[MULTISNIFF_TECH_F]);
    Dbprintf("  Dropped, inside other...A %u  B %u  V %u  F %u", MsrDroppedInside(MULTISNIFF_TECH_A),
             MsrDroppedInside(MULTISNIFF_TECH_B), MsrDroppedInside(MULTISNIFF_TECH_V), MsrDroppedInside(MULTISNIFF_TECH_F));
    Dbprintf("  Dropped, too short (A)..%u", s_dropped_short);
    Dbprintf("  Trace length............" _YELLOW_("%u"), BigBuf_get_traceLen());
    DbpString("");
}

// RSSI readings by the window of MSC_FIELD_SLOTS the DMA was writing when
// each was taken: a slot decoded late gets the reading of its own time
#define MS_RSSI_WINDOWS     128     // the DMA ring's 1024 slots
static uint32_t s_rssi_window[MS_RSSI_WINDOWS];
static uint16_t s_rssi_mv[MS_RSSI_WINDOWS];

// The FPGA's slots from the DMA ring, until the user stops: through the
// decoders until the trace is full, or with enc packed into a capture until
// it is full. first_slot gets the capture's first slot.
static int ZWFUNC ms_loop(const uint16_t *dma, msc_enc_t *enc, uint32_t *first_slot, ms_stats_t *st) {
    memset(st, 0, sizeof(*st));
    int res = PM3_SUCCESS;
    uint32_t start_ms = GetTickCount();
    uint32_t rd = 0;
    // words read or skipped since start, the time base: MS_SLOT_WORDS per 64 carrier periods
    uint32_t words = MS_FIRST_SLOT * MS_SLOT_WORDS;
    bool locked = false;
    bool ever_locked = false;
    uint8_t seq = 0;
    uint16_t housekeeping = 0;
    uint16_t idle = 0;
    // the latest field reading
    uint32_t mv = 0;
    bool mv_valid = false;
    memset(s_rssi_window, 0xFF, sizeof(s_rssi_window));
    // a capture's slots lost since the last one
    bool gap = false;
    uint32_t last = 0;

    for (;;) {
        uint32_t wr = (MS_DMA_WORDS - FPGA_SSC_DMA_RX_Remaining_Count()) & MS_DMA_MASK;
        uint32_t avail = (wr - rd) & MS_DMA_MASK;

        if (avail < 2 * MS_SLOT_WORDS) {
            if (ever_locked == false && (GetTickCount() - start_ms) > MS_NO_STREAM_MS) {
                if (g_dbglevel >= DBG_ERROR) DbpString("Multi sniff: no stream from the FPGA, update the FPGA image (`pm5 fpga upgrade`)");
                res = PM3_ENODATA;
                break;
            }
            if (++idle >= MS_IDLE_LOOPS) {
                idle = 0;
                if (ms_housekeeping()) {
                    break;
                }
            }
            continue;
        }

        if (avail > st->max_backlog) {
            st->max_backlog = avail;
        }

        if (avail > MS_DMA_WORDS - MS_DMA_GUARD) {
            // fell behind, drop what is buffered
            words += avail;
            rd = wr;
            locked = false;
            st->overruns++;
            gap = true;
            if (enc == NULL) {
                ms_reset_all();
            }
            continue;
        }

        uint16_t w0 = dma[rd];

        if (locked == false) {
            // words that look like a slot, and the slot after agrees
            uint32_t next = (rd + MS_SLOT_WORDS) & MS_DMA_MASK;
            if (ms_is_slot(dma, rd) == false || ms_is_slot(dma, next) == false ||
                    MS_W0_SEQ(dma[next]) != ((MS_W0_SEQ(w0) + 1) & 0x7)) {
                rd = (rd + 1) & MS_DMA_MASK;
                words++;
                continue;
            }
            locked = true;
            ever_locked = true;
            seq = MS_W0_SEQ(w0);
        } else if (ms_is_slot(dma, rd) == false || MS_W0_SEQ(w0) != seq) {
            // a word got lost on the way
            locked = false;
            st->resyncs++;
            gap = true;
            if (enc == NULL) {
                ms_reset_all();
            }
            continue;
        }

        uint16_t w[MS_SLOT_WORDS];
        for (uint8_t i = 0; i < MS_SLOT_WORDS; i++) {
            w[i] = dma[(rd + i) & MS_DMA_MASK];
        }
        rd = (rd + MS_SLOT_WORDS) & MS_DMA_MASK;
        words += MS_SLOT_WORDS;
        seq = (seq + 1) & 0x7;
        st->slots++;

        uint32_t slot = words / MS_SLOT_WORDS;

        // the field, taken on a capture's grid of slots
        if (AdcRssiDataReady(ADC_RSSI_CH_HF)) {
            uint32_t now = AdcRssiDataToMilliVolt(AdcRssiDataRead(ADC_RSSI_CH_HF), ADC_RSSI_CH_HF);
            // same channel, so this only starts the next conversion
            AdcSetupRssiChannel(ADC_RSSI_CH_HF);
            // the window's first reading
            uint32_t at = (slot + (avail / MS_SLOT_WORDS)) / MSC_FIELD_SLOTS;
            if (s_rssi_window[at % MS_RSSI_WINDOWS] != at) {
                s_rssi_window[at % MS_RSSI_WINDOWS] = at;
                s_rssi_mv[at % MS_RSSI_WINDOWS] = MIN(now, UINT16_MAX);
            }
        }
        bool field = false;
        if ((slot % MSC_FIELD_SLOTS) == 0) {
            // else the last one again, as a capture has it
            uint32_t at = slot / MSC_FIELD_SLOTS;
            if (s_rssi_window[at % MS_RSSI_WINDOWS] == at) {
                mv = s_rssi_mv[at % MS_RSSI_WINDOWS];
                mv_valid = true;
            }
            field = mv_valid;
        }

        if (enc != NULL) {
            bool ok = true;
            if (st->slots == 1) {
                *first_slot = slot;
            } else if (gap) {
                ok = MscEncGap(enc, slot - last - 1);
            }
            gap = false;
            last = slot;
            if (ok == false || MscEncSlot(enc, w, field, mv) == false) {
                break;
            }
        } else {
            bool ok = ms_slot(w, slot);
            if (field) {
                ok = ms_field_reading(mv, slot) && ok;
            }
            if (ok == false) {
                if (g_dbglevel >= DBG_INFO) DbpString("Multi sniff: trace full");
                break;
            }
        }

        if (++housekeeping >= MS_HOUSEKEEPING) {
            housekeeping = 0;
            if (ms_housekeeping()) {
                break;
            }
        }
    }
    return res;
}

// the FPGA in multi sniff mode, the field's RSSI and the DMA ring
static bool ms_start(uint16_t *dma, uint8_t thr) {
    FpgaWriteConfWord(FPGA_MAJOR_MODE_HF_MULTISNIFF | (thr << FPGA_HF_MULTISNIFF_THR_SHIFT));
    SetAdcMuxFor(ADC_MUXSEL_HIPKD);
    // starts the first conversion
    AdcSetupRssiChannel(ADC_RSSI_CH_HF);
    FpgaSetupSsc(FPGA_MAJOR_MODE_HF_MULTISNIFF);
    if (ms_dma_start(dma, MS_DMA_WORDS) == false) {
        if (g_dbglevel >= DBG_ERROR) DbpString("Multi sniff: DMA setup failed");
        return false;
    }
    return true;
}

int HfMultiSniff(uint8_t thr) {
    if (thr > 15) {
        return PM3_EINVARG;
    }
    LEDsoff();

    // on the PM5 this only selects the HF half, the image holds every mode
    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);

    BigBuf_free();
    BigBuf_Clear_ext(false);
    clear_trace();
    set_tracing(true);

    uint16_t *dma = (uint16_t *)BigBuf_calloc(MS_DMA_WORDS * sizeof(uint16_t));
    s_v1 = false;
    if (dma == NULL || ms_init() == false) {
        BigBuf_free();
        return PM3_EMALLOC;
    }

    if (ms_start(dma, thr) == false) {
        switch_off();
        BigBuf_free();
        return PM3_EIO;
    }

    if (g_dbglevel >= DBG_INFO) {
        DbpString("Press " _GREEN_("pm3 button") " to abort sniffing");
    }
    LED_A_ON();

    ms_stats_t st;
    int res = ms_loop(dma, NULL, NULL, &st);
    ms_hold_flush();
    close_trace();
    switch_off();
    ms_print_stats(&st);
    return res;
}

int HfMultiSniffCapture(bool trigger, uint8_t thr, hf_multisniff_capture_t *info) {
    memset(info, 0, sizeof(*info));
    if (thr > 15) {
        return PM3_EINVARG;
    }
    LEDsoff();
    FpgaDownloadAndGo(FPGA_BITSTREAM_HF);
    BigBuf_free();
    BigBuf_Clear_ext(false);

    // the stream, which ends at the top of BigBuf where the client looks for it
    uint32_t size = (BigBuf_max_traceLen() - (MS_DMA_WORDS * sizeof(uint16_t)) - 64) & ~3;
    uint8_t *buf = BigBuf_calloc(size);
    uint16_t *dma = (uint16_t *)BigBuf_calloc(MS_DMA_WORDS * sizeof(uint16_t));
    if (buf == NULL || dma == NULL) {
        BigBuf_free();
        return PM3_EMALLOC;
    }

    int res = ms_start(dma, thr) ? PM3_SUCCESS : PM3_EIO;
    if (res == PM3_SUCCESS && trigger) {
        res = ms_trigger();
        // the ring ran on while waiting
        if (res == PM3_SUCCESS && ms_dma_start(dma, MS_DMA_WORDS) == false) {
            res = PM3_EIO;
        }
    }

    if (res == PM3_SUCCESS) {
        LED_A_ON();
        msc_enc_t enc;
        MscEncInit(&enc, buf, size);
        ms_stats_t st;
        uint32_t first_slot = 0;
        res = ms_loop(dma, &enc, &first_slot, &st);
        MscEncEnd(&enc);
        if (res == PM3_SUCCESS) {
            memmove(buf + size - enc.len, buf, enc.len);
            info->len = enc.len;
            info->first_slot = first_slot;
            info->slot_count = enc.slot_count;
        }
        if (g_dbglevel >= DBG_INFO && res == PM3_SUCCESS) {
            Dbprintf("Multi sniff capture: %u slots in %u bytes, %u resyncs, %u overruns",
                     enc.slot_count, enc.len, st.resyncs, st.overruns);
        }
    }

    switch_off();
    return res;
}

static msc_dec_t s_replay;
static ms_stats_t s_replay_st;

int HfMultiSniffReplay(uint8_t flags, uint32_t first_slot, const uint8_t *data, uint16_t len) {
    if (flags & MULTISNIFF_REPLAY_START) {
        LEDsoff();
        BigBuf_free();
        BigBuf_Clear_ext(false);
        clear_trace();
        set_tracing(true);
        if (ms_init() == false) {
            BigBuf_free();
            return PM3_EMALLOC;
        }
        MscDecInit(&s_replay, NULL, 0, first_slot, (flags & MULTISNIFF_REPLAY_V1) ? MSC_VERSION_1 : MSC_VERSION);
        s_v1 = (flags & MULTISNIFF_REPLAY_V1) != 0;
        memset(&s_replay_st, 0, sizeof(s_replay_st));
        LED_A_ON();
    }

    MscDecFeed(&s_replay, data, len);
    uint32_t start_ms = GetTickCount();
    int res = PM3_SUCCESS;
    msc_slot_t s;
    for (;;) {
        msc_item_t item = MscDecNext(&s_replay, &s);
        if (item == MSC_END) {
            break;
        }
        if (item == MSC_ERROR) {
            res = PM3_EINVARG;
            break;
        }
        if (item == MSC_GAP) {
            s_replay_st.resyncs++;
            ms_reset_all();
            continue;
        }
        s_replay_st.slots++;
        bool ok = ms_slot(s.w, s.slot);
        if (s.field) {
            ok = ms_field_reading(s.mv, s.slot) && ok;
        }
        if (ok == false) {
            res = PM3_EOVFLOW;
            break;
        }
    }
    s_replay_st.decode_ms += GetTickCount() - start_ms;
    WDT_HIT();

    if ((flags & MULTISNIFF_REPLAY_END) || res != PM3_SUCCESS) {
        ms_hold_flush();
        close_trace();
        LEDsoff();
        ms_print_stats(&s_replay_st);
    }
    return res;
}

#endif
