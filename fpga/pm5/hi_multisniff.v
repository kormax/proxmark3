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
//
// Multi protocol HF sniffer, PM5 only. One reader latch for every protocol's
// reader side, and the ISO14443A, ISO14443B, ISO15693 and ISO18092 sniff
// demodulators for the tag side, side by side on the one ADC stream, packed
// into eight 16 bit words per slot of 64 carrier periods, sent at twice the
// carrier:
//
//   w0  1, seq[2:0], n14a[1:0], fel212, 14a tag nibble 0, 14a tag nibble 1, 0
//       n14a says how many of the 14a nibbles are valid
//   w1  16'h0002: the slot's correlation is w4's and w5's sum, no room for it
//   w2  ISO15693 amplitude and fsk, 2'b01, as hi_reader SNIFF_AMPLITUDE with
//       two subcarriers
//   w3  reader latch, a bit each 4 periods, set if it was set in any of them
//   w4  ISO14443 I[6:0], Q[6:0], 2'b11, an 848 kHz correlation as hi_reader
//       SNIFF_IQ over the slot's first 32 periods, one 424 kbit/s bit: the
//       sum's [10:4]
//   w5  the same over its last 32
//   w6  the envelope, four 4 bit values from the high nibble: the mean of
//       each 8 periods less the latch's baseline, in half ADC counts, rounded
//       down and clipped to +-7. The slot's first 32 periods, for FeliCa
//       above 212 kbit/s.
//   w7  the same over its last 32
//
// The demodulators' own reader bits are dropped; the latch replaces them.
//
// With raw set, the stream is a capture for measuring the signal instead, at
// the carrier, oldest first: raw 1 the mean of each 8 samples, raw 2 the minimum then the maximum
// of each 16, raw 3 the reader latch below, one bit a carrier period.
//
// Reader latch: the ADC is AC coupled, so a field step shows as a spike that
// decays, up for the field dropping (the ADC is inverting). The latch is set
// by a rise of more than thr over 16 periods above the baseline, cleared by a
// fall below it of more than thr and half the rise, rounded down to a power of
// two: a card's slicer, which a reader's glitch within a modulation does not
// cross. A step, not a level: an LF reader's 125 kHz pick up is too slow for
// one, a 14443 subcarrier's period is 16, and a card's load modulation keeps
// its edges as the baseline drifts. No reader holds a
// modulation longer than a 14443B SOF, so it lets go after 2032.
//
// The demodulators are the stock modules. The 14a, 15 and FeliCa ones are the
// instances of their own modes in fpga_pm5_hf.v, set to sniff while this mode
// is on; there is no room for second copies. Each one's serial output is read
// back here the way the ARM would read it, so each keeps its own timing.
//-----------------------------------------------------------------------------

// Reads a demodulator's TI mode serial output: one bit per falling ssp_clk,
// the bit taken while ssp_frame is high closes the word.
module multisniff_tap #(parameter W = 16) (
    input ck,
    input ssp_clk,
    input ssp_frame,
    input ssp_din,

    output reg [W-1:0] word,
    output reg word_done,
    output reg bit_val,
    output reg bit_done
);

reg clk_q;
reg [W-2:0] sr;

always @(negedge ck)
begin
    clk_q <= ssp_clk;
    word_done <= 1'b0;
    bit_done <= 1'b0;
    if (clk_q & ~ssp_clk)
    begin
        bit_val <= ssp_din;
        bit_done <= 1'b1;
        if (ssp_frame)
        begin
            word <= {sr, ssp_din};
            word_done <= 1'b1;
        end
        sr <= {sr[W-3:0], ssp_din};
    end
end
endmodule


module hi_multisniff(
    input ck_1356meg,
    input ck_2712meg,   // twice the carrier, in step with it
    input [7:0] adc_d,
    input [1:0] raw,
    input [3:0] thr,    // reader latch threshold, in steps of 8

    // serial outputs of the shared demodulators
    input a_din,    // hi_iso14443a, SNIFFER
    input a_frame,
    input a_clk,
    input v_din,    // hi_reader, SNIFF_AMPLITUDE, two subcarriers
    input v_frame,
    input v_clk,
    input f_din,    // hi_flite, NOMOD, 212 kbit/s
    input f_frame,
    input f_clk,

    output ssp_din,
    output ssp_frame,
    output ssp_clk,
    output adc_clk,
    output pwr_lo,
    output pwr_hi,
    output pwr_oe1,
    output pwr_oe2,
    output pwr_oe3,
    output pwr_oe4
);

// Only listening
assign pwr_hi  = 1'b0;
assign pwr_lo  = 1'b0;
assign pwr_oe1 = 1'b0;
assign pwr_oe2 = 1'b0;
assign pwr_oe3 = 1'b0;
assign pwr_oe4 = 1'b0;

// As hi_reader and hi_flite clock it. hi_iso14443a clocks it with the inverted
// carrier on the PM5, so here it reads each sample one carrier period later.
assign adc_clk = ck_1356meg;

//-----------------------------------------------------------------------------
// ISO14443A, 106 kbit/s
//-----------------------------------------------------------------------------
wire [7:0] a_byte;
wire a_done;
multisniff_tap #(.W(8)) a_tap(
    .ck        (ck_1356meg),
    .ssp_clk   (a_clk),
    .ssp_frame (a_frame),
    .ssp_din   (a_din),
    .word      (a_byte),
    .word_done (a_done),
    .bit_val   (),
    .bit_done  ()
);

//-----------------------------------------------------------------------------
// ISO15693
//-----------------------------------------------------------------------------
wire [15:0] v_word;
multisniff_tap #(.W(16)) v_tap(
    .ck        (ck_1356meg),
    .ssp_clk   (v_clk),
    .ssp_frame (v_frame),
    .ssp_din   (v_din),
    .word      (v_word),
    .word_done (),
    .bit_val   (),
    .bit_done  ()
);

//-----------------------------------------------------------------------------
// ISO18092 / FeliCa, 212 kbit/s, one bit per slot
//-----------------------------------------------------------------------------
wire f_bit;
multisniff_tap #(.W(8)) f_tap(
    .ck        (ck_1356meg),
    .ssp_clk   (f_clk),
    .ssp_frame (f_frame),
    .ssp_din   (f_din),
    .word      (),
    .word_done (),
    .bit_val   (f_bit),
    .bit_done  ()
);

//-----------------------------------------------------------------------------
// Reader latch
//-----------------------------------------------------------------------------
reg [5:0] cnt = 6'd0;
reg [2:0] seq = 3'd0;

// the ADC's sample, registered: no path below starts at the pins
reg [7:0] adc_q = 8'd0;
always @(negedge ck_1356meg)
    adc_q <= adc_d;

// baseline, 8.12 fixed point, the side a step must end on: follows the quiet
// signal, 1/64 of the way to the sample each 16 periods, settling on its mean
reg [19:0] rd_base = {8'd128, 12'd0};
wire [8:0] rd_b = {1'b0, rd_base[19:12]};
wire [14:0] rd_track = {1'b0, adc_q, 6'd0} - {1'b0, rd_base[19:6]};    // two's complement
wire [8:0] rd_th = {2'b0, thr, 3'b0};
wire [9:0] rd_diff = {2'b0, adc_q} - {1'b0, rd_b};    // two's complement
wire [9:0] rd_diff_th = rd_diff + {1'b0, rd_th};
wire rd_hi = ~rd_diff[9] && (rd_diff[8:0] > rd_th);
wire rd_lo = rd_diff[9] && rd_diff_th[9];
reg [5:0] rd_away = 6'd0;   // 16 periods each, wholly to one side
reg rd_quiet = 1'b1;        // these 16 periods: no sample beyond thr
reg rd_allhi = 1'b1;        // all above
reg rd_alllo = 1'b1;        // all below

always @(negedge ck_1356meg)
begin
    if (cnt[3:0] == 4'd15)
    begin
        if (rd_quiet & ~rd_hi & ~rd_lo)
            rd_base <= rd_base + {{5{rd_track[14]}}, rd_track};

        // a spike decays or reverses; one side this long is the baseline off
        if ((rd_allhi & rd_hi) | (rd_alllo & rd_lo))
        begin
            rd_away <= rd_away + 1'b1;
            if (&rd_away)
                rd_base <= {adc_q, 12'd0};
        end
        else
            rd_away <= 6'd0;

        rd_quiet <= 1'b1;
        rd_allhi <= 1'b1;
        rd_alllo <= 1'b1;
    end
    else
    begin
        rd_quiet <= rd_quiet & ~rd_hi & ~rd_lo;
        rd_allhi <= rd_allhi & rd_hi;
        rd_alllo <= rd_alllo & rd_lo;
    end
end

// the samples of the last 32 periods, in a block RAM: no room for flip-flops.
// Clocked on the rising edge, half a period after its address and data change.
(* ram_style = "block" *) reg [7:0] rd_dl [0:31];
reg [7:0] rd_old = 8'd0;    // written 16 periods before adc_q

always @(posedge ck_1356meg)
begin
    rd_dl[cnt[4:0]] <= adc_q;
    rd_old <= rd_dl[{~cnt[4], cnt[3:0]}];
end

wire [8:0] rd_step = {1'b0, adc_q} - {1'b0, rd_old};    // two's complement
wire [8:0] rd_step_th = rd_step + rd_th;
reg [7:0] rd_pk = 8'd0;     // this modulation's rises ORed: the top bit is the largest's
wire [7:0] rd_pk_sm = {rd_pk[7], |rd_pk[7:6], |rd_pk[7:5], |rd_pk[7:4],
                       |rd_pk[7:3], |rd_pk[7:2], |rd_pk[7:1], |rd_pk[7:0]
                      };
// the fall less one, ~rd_step, has a bit at or above the one below the top
wire rd_half = |(~rd_step[7:0] & ~{2'b0, rd_pk_sm[7:2]});
wire rd_up = ~rd_step[8] && (rd_step[7:0] > rd_th[7:0]) && ~rd_diff[9];
wire rd_dn = rd_step[8] && rd_step_th[8] && rd_half && rd_diff[9];
reg rd_mod = 1'b0;
reg [6:0] rd_hold = 7'd0;   // 16 periods each, since the last rise

always @(negedge ck_1356meg)
begin
    if (rd_up)
    begin
        rd_mod <= 1'b1;
        rd_hold <= 7'd0;
        rd_pk <= (rd_mod ? rd_pk : 8'd0) | rd_step[7:0];
    end
    else
    begin
        if (rd_dn || (&rd_hold && cnt[3:0] == 4'd15))
            rd_mod <= 1'b0;
        if (cnt[3:0] == 4'd15 && ~&rd_hold)
            rd_hold <= rd_hold + 1'b1;
    end
end

//-----------------------------------------------------------------------------
// ISO14443B answers, and A and B ones above 106 kbit/s: hi_reader's 848 kHz
// I/Q correlation, over each half slot, two subcarrier periods so the DC still
// cancels
//-----------------------------------------------------------------------------
reg signed [13:0] h_i = 14'sd0;
reg signed [13:0] h_q = 14'sd0;
wire signed [13:0] h_adc = $signed({6'd0, adc_q});
// both references are high at a half's start, as hi_reader's
wire signed [13:0] h_i_n = ((cnt[4:0] == 5'd0) ? 14'sd0 : h_i) + (~cnt[3] ? h_adc : -h_adc);
wire signed [13:0] h_q_n = ((cnt[4:0] == 5'd0) ? 14'sd0 : h_q) + (~(cnt[3] ^ cnt[2]) ? h_adc : -h_adc);
reg signed [13:0] h0_i = 14'sd0;     // the first half's
reg signed [13:0] h0_q = 14'sd0;

// a half's [10:4], clipped
function [6:0] clip7;
    input [14:0] v;     // the bits from [4] up, sign extended
    begin
        if (v[14:6] == 9'h000 || v[14:6] == 9'h1FF)
            clip7 = v[6:0];
        else
            clip7 = v[14] ? 7'b1000000 : 7'b0111111;
    end
endfunction

wire [6:0] h0_i_7 = clip7({{5{h0_i[13]}}, h0_i[13:4]});
wire [6:0] h0_q_7 = clip7({{5{h0_q[13]}}, h0_q[13:4]});
wire [6:0] h1_i_7 = clip7({{5{h_i_n[13]}}, h_i_n[13:4]});
wire [6:0] h1_q_7 = clip7({{5{h_q_n[13]}}, h_q_n[13:4]});

always @(negedge ck_1356meg)
begin
    h_i <= h_i_n;
    h_q <= h_q_n;
    if (cnt == 6'd31)
    begin
        h0_i <= h_i_n;
        h0_q <= h_q_n;
    end
end

//-----------------------------------------------------------------------------
// Slot packer
//-----------------------------------------------------------------------------

// 14a bytes finished in the current slot. Its timer is pulled onto the
// reader's edges, so a slot can hold none, one or two of them.
reg [1:0] a_n = 2'd0;
reg [3:0] a_q0, a_q1;   // tag nibbles

// reader latch, a bit each 4 periods: rd_map holds the slot's so far
reg [14:0] rd_map;
reg rd_any;
wire rd_bit = rd_any | rd_mod;

// raw 1 and 2, shifted straight out
reg [15:0] r_out;
reg [10:0] r_acc = 11'd0;
reg [7:0] r_min = 8'hFF;
reg [7:0] r_max = 8'h00;
wire [10:0] r_sum = r_acc + adc_q;
wire [7:0] r_lo = (adc_q < r_min) ? adc_q : r_min;
wire [7:0] r_hi = (adc_q > r_max) ? adc_q : r_max;

// the envelope against the baseline, each 8 periods: the slot's first seven
wire signed [11:0] e_diff = $signed({1'b0, r_sum}) - $signed({1'b0, rd_base[19:9]});
wire e_fits = (e_diff[11:5] == 7'h00) || (e_diff[11:5] == 7'h7F && e_diff[4:2] != 3'd0);
wire [3:0] e_q = e_fits ? e_diff[5:2] : (e_diff[11] ? 4'b1001 : 4'b0111);
reg [27:0] e_sr;

// the slot's words, two bits a period: the first while the carrier is low,
// the second while it is high
reg [127:0] sr;
reg frame_r = 1'b0;     // high while a word's last period is out

always @(negedge ck_1356meg)
begin
    cnt <= cnt + 1'b1;

    r_out <= {r_out[14:0], 1'b0};
    if (cnt[2:0] == 3'd7)
    begin
        r_acc <= 11'd0;
        if (raw == 2'd1)
            r_out <= {r_sum[10:3], 8'd0};
    end
    else
        r_acc <= r_sum;

    if (cnt[3:0] == 4'd15)
    begin
        r_min <= 8'hFF;
        r_max <= 8'h00;
        if (raw == 2'd2)
            r_out <= {r_lo, r_hi};
    end
    else
    begin
        r_min <= r_lo;
        r_max <= r_hi;
    end

    if (cnt[2:0] == 3'd7)
        e_sr <= {e_sr[23:0], e_q};

    if (cnt == 6'd63)
    begin
        sr <= {1'b1, seq, a_n, f_bit, a_q0, a_q1, 1'b0,
               14'd0, 2'b10,
               v_word[15:2], 2'b01,
               rd_map, rd_bit,
               h0_i_7, h0_q_7, 2'b11,
               h1_i_7, h1_q_7, 2'b11,
               e_sr, e_q};
        seq <= seq + 1'b1;
        if (a_done)
        begin
            a_q0 <= a_byte[3:0];
            a_n <= 2'd1;
        end
        else
            a_n <= 2'd0;
    end
    else
    begin
        sr <= {sr[125:0], 2'b00};
        if (a_done)
        begin
            if (a_n == 2'd0)
                a_q0 <= a_byte[3:0];
            else
                a_q1 <= a_byte[3:0];
            if (a_n != 2'd2)
                a_n <= a_n + 1'b1;
        end
    end

    if (cnt[1:0] == 2'd3)
    begin
        rd_map <= {rd_map[13:0], rd_bit};
        rd_any <= 1'b0;
    end
    else
        rd_any <= rd_bit;

    // TI mode: the frame is high while the last bit of each word is out, a
    // word's eighth period with the slot, its sixteenth with raw
    frame_r <= (raw == 2'd0) ? (cnt[2:0] == 3'd6) : (cnt[3:0] == 4'd14);
end

//-----------------------------------------------------------------------------
// The link: a slot's 128 bits in its 64 periods. ssp_clk at twice the carrier,
// in step with it, falls in the middle of each half period.
//-----------------------------------------------------------------------------
// raw output is the oldest sample first, aligned to the words
wire slot_din = ck_1356meg ? sr[126] : sr[127];
assign ssp_din = (raw == 2'd0) ? slot_din : (raw == 2'd3) ? rd_mod : r_out[15];
assign ssp_frame = frame_r & ((raw != 2'd0) | ck_1356meg);
assign ssp_clk = (raw == 2'd0) ? ck_2712meg : ~ck_1356meg;

endmodule
