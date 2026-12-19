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
// High frequency commands
//-----------------------------------------------------------------------------
#include "cmdhf.h"

#include <ctype.h>          // tolower
#include "cmdparser.h"      // command_t
#include "cliparser.h"      // parse
#include "comms.h"          // clearCommandBuffer
#include "cmdmain.h"        // CommandReceived
#include "util.h"           // set_rgb, tune_rgb_update
#include "lfdemod.h"        // computeSignalProperties
#include "cmdhf14a.h"       // ISO14443-A
#include "cmdhf14b.h"       // ISO14443-B
#include "cmdhf15.h"        // ISO15693
#include "cmdhfaliro.h"     // ALIRO digital keys
#include "cmdhfcalypso.h"   // Calypso transport cards
#include "cmdhfcipurse.h"   // CIPURSE transport cards
#include "cmdhfcryptorf.h"  // CryptoRF
#include "cmdhfepa.h"       // German Identification Card
#include "cmdhfemrtd.h"     // eMRTD
#include "cmdhffelica.h"    // ISO18092 / FeliCa
#include "cmdhffido.h"      // FIDO authenticators
#include "cmdhffmcos.h"     // FMCOS CPU cards
#include "cmdhfsecc.h"      // iClass SE Config Card
#include "cmdhffudan.h"     // Fudan cards
#include "cmdhfgallagher.h" // Gallagher DESFire cards
#include "cmdhfgp.h"        // GlobalPlatform
#include "cmdhfgst.h"       // Google Smart Tap
#include "cmdhficlass.h"    // ICLASS
#include "cmdhfict.h"       // ICT MFC / DESfire cards
#include "cmdhfictel.h"     // NTT IC telephone card
#include "cmdhfjooki.h"     // MFU based Jooki
#include "cmdhfksx6924.h"   // KS X 6924
#include "cmdhflegic.h"     // LEGIC
#include "cmdhflto.h"       // LTO-CM
#include "cmdhfmf.h"        // CLASSIC
#include "cmdhfmfp.h"       // Mifare Plus
#include "cmdhfmfu.h"       // ULTRALIGHT/NTAG etc
#include "cmdhfmfdes.h"     // DESFIRE
#include "cmdhfntag424.h"   // NTAG 424 DNA
#include "cmdhfsaflok.h"    // Saflok
#include "cmdhfseos.h"      // SEOS
#include "cmdhfst25ta.h"    // ST25TA
#include "cmdhftesla.h"     // Tesla
#include "cmdhftexkom.h"    // Texkom
#include "cmdhfthinfilm.h"  // Thinfilm
#include "cmdhftopaz.h"     // TOPAZ
#include "cmdhfvas.h"       // Value added services
#include "cmdhfwaveshare.h" // Waveshare
#include "cmdhfgoodisplay.h" // Goodisplay
#include "cmdhfxerox.h"     // Xerox
#include "cmdtrace.h"       // trace list
#include "ui.h"
#include "proxgui.h"
#include "cmddata.h"
#include "graph.h"
#include "fpga.h"
#include "fileutils.h"      // saveFile
#include "multisniff_capture.h" // slot captures

static int CmdHelp(const char *Cmd);

static const char *gs_search_info_cmd = NULL;  // info command the last hf search ran, or NULL

const char *hf_search_last_info_cmd(void) {
    return gs_search_info_cmd;
}

int CmdHFSearch(const char *Cmd) {

    gs_search_info_cmd = NULL;

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf search",
                  "Will try to find a HF read out of the unknown tag.\n"
                  "Continues to search for all different HF protocols.",
                  "hf search"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_lit0("v", "verbose", "verbose output"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    bool verbose = arg_get_lit(ctx, 1);

    CLIParserFree(ctx);

    int res = PM3_ESOFT;

    // PM5 verbose: a single found tag gets its info command run
    bool pm5_info = (verbose && IfPm5());

    uint8_t success[COUNT_OF_PROTOCOLS] = {0};

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ThinFilm tag...");
    if (IfPm3NfcBarcode()) {
        if (infoThinFilm(false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Thinfilm tag") " found\n");
            success[THINFILM] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for Topaz tag...");
    if (IfPm3Iso14443a()) {
        if (readTopazUid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Topaz tag") " found\n");
            success[TOPAZ] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for LTO-CM tag...");
    if (IfPm3Iso14443a()) {
        if (reader_lto(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("LTO-CM tag") " found\n");
            success[LTO] = true;
            res = PM3_SUCCESS;
        }
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO14443-A tag...");
    if (IfPm3Iso14443a()) {
        int sel_state = infoHF14A(false, false, false, (pm5_info == false));
        if (sel_state > 0) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-A tag") " found\n");
            success[ISO_14443A] = true;
            res = PM3_SUCCESS;

            if (sel_state == 1)
                infoHF14A4Applications(verbose);

            // ISO14443-A timeslot, the NTT IC telephone card
            if (sel_state == 5 && info_ictel(false) == PM3_SUCCESS) {
                PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf ictel") "` commands\n");
            }
        }
    }

    /*
        // ICT
    if (IfPm3Iso14443a()) {
        int sel_state = infoHF14A(false, false, false);
        if (sel_state > 0) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-A tag") " found\n");
            success[ISO_14443A] = true;
            res = PM3_SUCCESS;

            if (sel_state == 1)
                infoHF14A4Applications(verbose);
        }
    }
    */

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for LEGIC tag...");
    if (IfPm3Legicrf()) {
        if (readLegicUid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("LEGIC Prime tag") " found\n");
            success[LEGIC] = true;
            res = PM3_SUCCESS;
        }
    }

    // texkom
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for TEXKOM tag...");
    if (read_texkom_uid(false, false) == PM3_SUCCESS) {
        PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("TEXKOM tag") " found\n");
        success[PROTO_TEXKOM] = true;
        res = PM3_SUCCESS;
    }

    // xerox
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for Fuji/Xerox tag...");
    if (IfPm3Iso14443b()) {
        if (read_xerox_uid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("Fuji/Xerox tag") " found\n");
            success[PROTO_XEROX] = true;
            res = PM3_SUCCESS;
        }
    }

    // 14b is the longest test
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO14443-B tag...");
    if (IfPm3Iso14443b()) {
        if (readHF14B(false, false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 14443-B tag") " found\n");
            success[ISO_14443B] = true;
            res = PM3_SUCCESS;
        }
    }

    // OBS!  This triggers a swap to FPGA_BITSTREAM_HF_15, about 130 ms on a RDV4

    // ISO15693 keeps its field on for the iCLASS probe, saves a 250 ms tag power up
    bool hf15_field = false;

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for ISO15693 tag...");
    if (IfPm3Iso15693()) {
        if (readHF15Uid(false, true, true)) {
            PrintAndLogEx(SUCCESS, "Valid " _GREEN_("ISO 15693 tag") " found\n");
            success[ISO_15693] = true;
            res = PM3_SUCCESS;
        }
        hf15_field = true;
    }

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for iCLASS / PicoPass tag...");
    if (IfPm3Iclass()) {
        if (read_iclass_csn(false, false, false, (hf15_field == false)) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("iCLASS tag / PicoPass tag") " found\n");
            success[ICLASS] = true;
            res = PM3_SUCCESS;
        }
    } else if (hf15_field) {
        DropField();
    }

    // OBS!  This triggers a swap to FPGA_BITSTREAM_HF_FELICA, about 130 ms on a RDV4

    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for FeliCa tag...");
    if (IfPm3Felica()) {
        if (read_felica_uid(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("ISO 18092 / FeliCa tag") " found\n");
            success[FELICA] = true;
            res = PM3_SUCCESS;
        } else if (info_felica_seac(1) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "Valid " _GREEN_("FeliCa SEAC tag") " found\n");
            success[FELICA] = true;
            res = PM3_SUCCESS;
        }
    }

    /*
    PROMPT_CLEARLINE;
    PrintAndLogEx(INPLACE, "Searching for CryptoRF tag...");
    if (IfPm3Iso14443b()) {
        if (readHFCryptoRF(false, false) == PM3_SUCCESS) {
            PrintAndLogEx(SUCCESS, "\nValid " _GREEN_("CryptoRF tag") " found\n");
            success[CRYPTORF] = true;
            res = PM3_SUCCESS;
        }
    }
    */

    DropField();

    PROMPT_CLEARLINE;
    if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, _RED_("No known/supported 13.56 MHz tags found"));
        return res;
    }

    const char *info_cmd = NULL;
    if (pm5_info) {
        int found = 0;
        for (int i = 0; i < COUNT_OF_PROTOCOLS; i++) {
            found += success[i] ? 1 : 0;
        }

        if (found == 1) {
            int types = hf14a_last_info_types();
            if (success[ISO_14443A] && types == MTCLASSIC) {
                info_cmd = "hf mf info";
            } else if (success[ISO_14443A] && types == MTULTRALIGHT) {
                info_cmd = "hf mfu info";
            } else if (success[ISO_14443A] && types == MTDESFIRE) {
                info_cmd = "hf mfdes info";
            } else if (success[ISO_14443B]) {
                info_cmd = "hf 14b info";
            } else if (success[ISO_15693]) {
                info_cmd = "hf 15 info";
            } else if (success[ICLASS]) {
                info_cmd = "hf iclass info";
            }
        }
    }

    // 14A info hints held back for the info run
    if (pm5_info && success[ISO_14443A] && info_cmd == NULL) {
        int types = hf14a_last_info_types();
        if ((types & MTULTRALIGHT) == MTULTRALIGHT) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfu info") "`");
        }

        if ((types & MTDESFIRE) == MTDESFIRE) {
            PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf mfdes info") "`");
        }

        if ((types & MTCLASSIC) == MTCLASSIC) {
            PrintAndLogEx(HINT, "Hint: Try " _YELLOW_("`hf mf info`"));
        }
    }

    // no need to print 14A hints,  since it will print itself

    if (success[THINFILM]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf thinfilm") "` commands\n");
    }

    if (success[LTO]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf lto") "` commands\n");
    }

    if (success[LEGIC]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf legic") "` commands\n");
    }

    if (success[TOPAZ]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf topaz") "` commands\n");
    }

    if (success[PROTO_TEXKOM]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf texkom") "` commands\n");
    }

    if (success[PROTO_XEROX]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf xerox") "` commands\n");
    }

    if (success[ISO_14443B] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf 14b") "` commands\n");
    }

    if (success[ISO_15693] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf 15") "` commands\n");
    }

    if (success[ICLASS] && info_cmd == NULL) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf iclass") "` commands\n");
    }

    if (success[FELICA]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf felica") "` commands\n");
    }

    if (success[PROTO_CRYPTORF]) {
        PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf cryptorf") "` commands\n");
    }

    if (info_cmd) {
        PrintAndLogEx(INFO, "Running `" _YELLOW_("%s") "`...", info_cmd);
        CommandReceived(info_cmd);
        gs_search_info_cmd = info_cmd;
    }

    return res;
}

int CmdHFTune(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf tune",
                  "Continuously measure HF antenna tuning.\n"
                  "Press pm3 button or <Enter> to interrupt.",
                  "hf tune\n"
                  "hf tune --mix"
                 );

    void *argtable[] = {
        arg_param_begin,
        arg_u64_0("n", "iter", "<dec>", "number of iterations (default: 0=infinite)"),
        arg_lit0(NULL, "bar", "bar style"),
        arg_lit0(NULL, "mix", "mixed style"),
        arg_lit0(NULL, "value", "values style"),
        arg_lit0("v", "verbose", "verbose output"),
        arg_lit0(NULL, "rgb", "(PM5) mirror the tuning level on the antenna RGB LED"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    uint32_t iter = arg_get_u32_def(ctx, 1, 0);
    bool is_bar = arg_get_lit(ctx, 2);
    bool is_mix = arg_get_lit(ctx, 3);
    bool is_value = arg_get_lit(ctx, 4);
    bool verbose = arg_get_lit(ctx, 5);
    bool use_rgb = arg_get_lit(ctx, 6);
    CLIParserFree(ctx);

    if (use_rgb && (IfPm5() == false)) {
        PrintAndLogEx(WARNING, "`--rgb` is only supported on Proxmark5; ignoring");
        use_rgb = false;
    }

    if ((is_bar + is_mix + is_value) > 1) {
        PrintAndLogEx(ERR, "Select only one output style");
        return PM3_EINVARG;
    }

    barMode_t style = g_session.bar_mode;
    if (is_bar)
        style = STYLE_BAR;
    if (is_mix)
        style = STYLE_MIXED;
    if (is_value)
        style = STYLE_VALUE;

    PrintAndLogEx(INFO, "Measuring HF antenna");
    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to exit");
    PacketResponseNG resp;
    clearCommandBuffer();

    uint8_t mode[] = {1};
    SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
    if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF initialization, aborting");
        return PM3_ETIMEOUT;
    }

    // All three modes of this command answer under the same command id
    // and there is no sequence number
    if ((resp.status != PM3_SUCCESS) || (resp.length != 0)) {
        PrintAndLogEx(WARNING, "unexpected reply to HF initialization (status %d, %u bytes)",
                      resp.status,
                      (unsigned)resp.length
                     );
    }

    mode[0] = 2;

    uint32_t v_max = 0xFFFF;
    uint32_t v_min = 0xFFFF;
    uint64_t v_sum = 0;
    uint64_t v_count = 0;
    bool first = true;

    print_progress(0, v_max, style);

    // loop forever (till button pressed) if iter = 0 (default)
    for (uint32_t i = 0; iter == 0 || i < iter; i++) {
        if (kbd_enter_pressed()) {
            break;
        }

        // Anything still queued is a leftover
        clearCommandBuffer();

        SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
        if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
            PrintAndLogEx(NORMAL, "");
            PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF measure, aborting");
            break;
        }

        if ((resp.status == PM3_EOPABORTED) || (resp.length != sizeof(uint16_t) && resp.length != sizeof(uint32_t))) {
            PrintAndLogEx(NORMAL, "");
            break;
        }

        uint32_t volt;
        if (resp.length == sizeof(uint16_t)) {
            volt = resp.data.asDwords[0] & 0xFFFF;
        } else {
            volt = resp.data.asDwords[0]; // U32. It can exceed 65.535V.
        }

        if (first) {
            v_max = volt;
            v_min = volt;
            first = false;
        }
        v_max = (volt > v_max) ? volt : v_max;
        if (verbose) {
            v_min = (volt < v_min) ? volt : v_min;
            v_sum += volt;
            v_count++;
        }
        print_progress(volt, v_max, style);
        if (use_rgb) {
            tune_rgb_update(volt, v_max);
        }
    }
    if (use_rgb) {
        set_rgb(0, 0, 0); // turn the LED off on exit
    }
    mode[0] = 3;

    clearCommandBuffer();
    SendCommandNG(CMD_MEASURE_ANTENNA_TUNING_HF, mode, sizeof(mode));
    if (WaitForResponseTimeout(CMD_MEASURE_ANTENNA_TUNING_HF, &resp, 1000) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for Proxmark HF shutdown, aborting");
        return PM3_ETIMEOUT;
    }
    PrintAndLogEx(NORMAL, _CLR_LINE_ "\r");

    if (verbose) {
        PrintAndLogEx(INFO, "Min....... %u mV", v_min);
        PrintAndLogEx(INFO, "Max....... %u mV", v_max);
        PrintAndLogEx(INFO, "Average... %.3lf mV", v_sum / (double)v_count);
    }

    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

typedef enum {
    HF_SNOOP_SKIP_NONE = 0x00,
    HF_SNOOP_SKIP_DROP = 0x01,
    HF_SNOOP_SKIP_MAX = 0x02,
    HF_SNOOP_SKIP_MIN = 0x03,
    HF_SNOOP_SKIP_AVG = 0x04
} HFSnoopSkipMode;

const CLIParserOption HFSnoopSkipModeOpts[] = {
    {HF_SNOOP_SKIP_NONE, "none"},
    {HF_SNOOP_SKIP_DROP, "drop"},
    {HF_SNOOP_SKIP_MIN,  "min"},
    {HF_SNOOP_SKIP_MAX,  "max"},
    {HF_SNOOP_SKIP_AVG,  "avg"},
    {0,    NULL},
};

// Collects pars of u8,
// uses 16bit transfers from FPGA for speed
// Takes all available bigbuff memory
// data sample to download?   Not sure what we can do with the data.
int CmdHFSniff(const char *Cmd) {

    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf sniff",
                  "The high frequency sniffer will assign all available memory on device for sniffed data.\n"
                  "Use `data samples` to download from device and `data plot` to visualize it.\n"
                  "Press button to quit the sniffing.",
                  "hf sniff\n"
                  "hf sniff --sp 1000 --st 0   -> skip 1000 pairs, skip 0 triggers"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_u64_0(NULL, "sp",    "<dec>", "skip sample pairs"),
        arg_u64_0(NULL, "st",    "<dec>", "skip number of triggers"),
        arg_str0(NULL,  "smode", "[none|drop|min|max|avg]", "Skip mode. It switches on the function that applies to several samples before they saved to memory"),
        arg_int0(NULL,  "sratio",  "<dec, ms>", "Skip ratio. It applied the function above to (ratio * 2) samples. For ratio = 1 it 2 samples."),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    hf_sniff_t params;

    params.samplesToSkip = arg_get_u32_def(ctx, 1, 0);
    params.triggersToSkip = arg_get_u32_def(ctx, 2, 0);

    int smode = 0;
    if (CLIGetOptionList(arg_get_str(ctx, 3), HFSnoopSkipModeOpts, &smode)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }

    params.skipMode = smode;
    int sratio = arg_get_int_def(ctx, 4, (smode == HF_SNOOP_SKIP_NONE) ? 0 : 1);
    if (smode != HF_SNOOP_SKIP_NONE && (sratio < 1 || sratio > UINT8_MAX)) {
        CLIParserFree(ctx);
        PrintAndLogEx(WARNING, "Skip ratio must be between 1 and 255");
        return PM3_EINVARG;
    }
    params.skipRatio = sratio;

    CLIParserFree(ctx);

    if (params.skipMode != HF_SNOOP_SKIP_NONE) {
        PrintAndLogEx(INFO, "Skip mode. Function: %s, each: %d sample",
                      CLIGetOptionListStr(HFSnoopSkipModeOpts, params.skipMode),
                      params.skipRatio * 2
                     );
    }

    clearCommandBuffer();
    SendCommandNG(CMD_HF_SNIFF, (uint8_t *)&params, sizeof(params));

    for (;;) {

        if (kbd_enter_pressed()) {
            SendCommandNG(CMD_BREAK_LOOP, NULL, 0);
            PrintAndLogEx(WARNING, "\naborted via keyboard!");
            break;
        }

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_SNIFF, &resp, 1000)) {

            if (resp.status == PM3_EOPABORTED) {
                PrintAndLogEx(INFO, "Button pressed, user aborted");
                break;
            }

            if (resp.status != PM3_SUCCESS) {
                PrintAndLogEx(WARNING, "HF sniff failed (status %d)", resp.status);
                return resp.status;
            }

            uint32_t len;
            if (resp.length == sizeof(uint16_t)) {
                len = resp.data.asDwords[0] & 0xFFFF;
            } else if (resp.length == sizeof(uint32_t)) {
                len = resp.data.asDwords[0];
            } else {
                PrintAndLogEx(WARNING, "Invalid HF sniff response length");
                return PM3_ESOFT;
            }

            if (len == 0 || len > g_pm3_capabilities.bigbuf_size) {
                PrintAndLogEx(WARNING, "Invalid HF sniff sample count");
                return PM3_ESOFT;
            }

            PrintAndLogEx(INFO, "HF sniff (%u samples)", len);

            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data hpf") "` to remove offset");
            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data plot") "` to view");
            PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data save") "` to save");

            // download bigbuf_calloc:d.
            // it reserve memory from the higher end.
            // At the moment, sniff takes all free memory in bigbuff. If this changes,
            // we can't start from beginning idx 0 but from that hi-to-start-of-allocated.
            uint32_t start = g_pm3_capabilities.bigbuf_size - len;
            uint8_t *samples = calloc(len, sizeof(uint8_t));
            if (samples == NULL) {
                return PM3_EMALLOC;
            }

            if (GetFromDevice(BIG_BUF, samples, len, start, NULL, 0, NULL, 10000, true) == false) {
                PrintAndLogEx(WARNING, "failed to download samples to client");
                free(samples);
                return PM3_ETIMEOUT;
            }
            int res = getSamplesFromBufEx(samples, len, 8, false);
            free(samples);
            if (res != PM3_SUCCESS) {
                return res;
            }
            break;
        }
    }
    PrintAndLogEx(INFO, "Done!");
    return PM3_SUCCESS;
}

static const CLIParserOption HFMultiSniffRawOpts[] = {
    {MULTISNIFF_RAW_MEAN,   "mean"},
    {MULTISNIFF_RAW_MINMAX, "minmax"},
    {MULTISNIFF_RAW_READER, "reader"},
    {MULTISNIFF_RAW_SLOTS,  "slots"},
    {0,    NULL},
};

// a slot capture, from the top of BigBuf into a file
static int hf_multisniff_capture(hf_multisniff_t *params, const char *filename) {
    PacketResponseNG resp;
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MULTISNIFF, (uint8_t *)params, sizeof(*params));
    int res = WaitForSimulation(CMD_HF_MULTISNIFF, &resp);
    if (res == PM3_ENODATA) {
        PrintAndLogEx(WARNING, "No data from the FPGA, its image predates multi sniff. Try `" _YELLOW_("pm5 fpga upgrade") "`");
        return res;
    }
    if (res != PM3_SUCCESS) {
        return res;
    }
    if (resp.length != sizeof(hf_multisniff_capture_t)) {
        PrintAndLogEx(WARNING, "Device firmware has no slot capture");
        return PM3_ESOFT;
    }
    hf_multisniff_capture_t info;
    memcpy(&info, resp.data.asBytes, sizeof(info));
    if (info.len == 0 || info.len > g_pm3_capabilities.bigbuf_size) {
        PrintAndLogEx(WARNING, "Invalid capture length");
        return PM3_ESOFT;
    }

    uint8_t *data = calloc(sizeof(msc_header_t) + info.len, sizeof(uint8_t));
    if (data == NULL) {
        return PM3_EMALLOC;
    }
    msc_header_t *hdr = (msc_header_t *)data;
    memcpy(hdr->magic, MSC_MAGIC, sizeof(hdr->magic));
    hdr->version = MSC_VERSION;
    hdr->thr = params->thr;
    hdr->first_slot = info.first_slot;
    hdr->slot_count = info.slot_count;
    hdr->len = info.len;
    if (GetFromDevice(BIG_BUF, data + sizeof(msc_header_t), info.len, g_pm3_capabilities.bigbuf_size - info.len,
                      NULL, 0, NULL, 10000, true) == false) {
        PrintAndLogEx(WARNING, "failed to download the capture");
        free(data);
        return PM3_ETIMEOUT;
    }

    res = saveFile(filename, ".msc", data, sizeof(msc_header_t) + info.len);
    free(data);
    if (res != PM3_SUCCESS) {
        return res;
    }
    PrintAndLogEx(SUCCESS, "%u slots, %.1f ms, in %u bytes (%.1fx)", info.slot_count, info.slot_count * 64 / 13560.0,
                  info.len, (info.slot_count * 8.0) / info.len);
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf multisniff --replay %s") "` to decode it", filename);
    return PM3_SUCCESS;
}

// a slot capture through the device's decoders, into the trace
static int hf_multisniff_replay(const char *filename) {
    uint8_t *data = NULL;
    size_t datalen = 0;
    if (loadFile_safe(filename, ".msc", (void **)&data, &datalen) != PM3_SUCCESS) {
        return PM3_EFILE;
    }
    msc_header_t hdr;
    if (datalen < sizeof(hdr)) {
        PrintAndLogEx(WARNING, "Not a slot capture");
        free(data);
        return PM3_EFILE;
    }
    memcpy(&hdr, data, sizeof(hdr));
    if (memcmp(hdr.magic, MSC_MAGIC, sizeof(hdr.magic)) != 0 ||
            (hdr.version != MSC_VERSION && hdr.version != MSC_VERSION_1) ||
            hdr.len != datalen - sizeof(hdr)) {
        PrintAndLogEx(WARNING, "Not a slot capture of version %u or %u", MSC_VERSION_1, MSC_VERSION);
        free(data);
        return PM3_EFILE;
    }

    const uint8_t *stream = data + sizeof(hdr);
    uint16_t max = g_conn.max_cmd_data_size - sizeof(hf_multisniff_replay_t);
    hf_multisniff_replay_t *payload = calloc(1, sizeof(hf_multisniff_replay_t) + max);
    if (payload == NULL) {
        free(data);
        return PM3_EMALLOC;
    }

    PrintAndLogEx(INFO, "Replaying %u slots, %.1f ms", hdr.slot_count, hdr.slot_count * 64 / 13560.0);
    int res = PM3_SUCCESS;
    uint32_t pos = 0;
    bool first = true;
    clearCommandBuffer();
    do {
        // whole tokens only
        uint16_t n = 0;
        while (pos + n < hdr.len) {
            uint32_t t = MscTokenLen(stream + pos + n, hdr.len - pos - n, hdr.version);
            if (t == 0) {
                res = PM3_EFILE;
                break;
            }
            if (n + t > max) {
                break;
            }
            n += t;
        }
        if (res != PM3_SUCCESS) {
            PrintAndLogEx(WARNING, "Capture broken at byte %u", pos + n);
            break;
        }

        payload->flags = (first ? MULTISNIFF_REPLAY_START : 0) | ((pos + n >= hdr.len) ? MULTISNIFF_REPLAY_END : 0) |
                         ((hdr.version == MSC_VERSION_1) ? MULTISNIFF_REPLAY_V1 : 0);
        payload->first_slot = hdr.first_slot;
        payload->len = n;
        memcpy(payload->data, stream + pos, n);
        SendCommandNG(CMD_HF_MULTISNIFF_REPLAY, (uint8_t *)payload, sizeof(hf_multisniff_replay_t) + n);

        PacketResponseNG resp;
        if (WaitForResponseTimeout(CMD_HF_MULTISNIFF_REPLAY, &resp, 5000) == false) {
            PrintAndLogEx(WARNING, "timeout while waiting for reply");
            res = PM3_ETIMEOUT;
            break;
        }
        res = resp.status;
        pos += n;
        first = false;
    } while (res == PM3_SUCCESS && pos < hdr.len);

    free(payload);
    free(data);

    if (res == PM3_EOVFLOW) {
        PrintAndLogEx(WARNING, "Trace full, the rest of the capture is not decoded");
    } else if (res != PM3_SUCCESS) {
        PrintAndLogEx(WARNING, "Replay failed (%d)", res);
        return res;
    }
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf multi list") "` to view the decoded trace");
    return PM3_SUCCESS;
}

// raw capture from the top of BigBuf, into a file and, if bytes, the graph buffer
static int hf_multisniff_raw(hf_multisniff_t *params, const char *filename) {
    PacketResponseNG resp;
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MULTISNIFF, (uint8_t *)params, sizeof(*params));
    int res = WaitForSimulation(CMD_HF_MULTISNIFF, &resp);
    if (res == PM3_ENODATA) {
        PrintAndLogEx(WARNING, "No data from the FPGA, its image predates raw capture. Try `" _YELLOW_("pm5 fpga upgrade") "`");
        return res;
    }
    if (res != PM3_SUCCESS) {
        return res;
    }

    uint32_t len = (resp.length == sizeof(uint32_t)) ? resp.data.asDwords[0] : 0;
    if (len == 0 || len > g_pm3_capabilities.bigbuf_size) {
        PrintAndLogEx(WARNING, "Invalid raw capture length");
        return PM3_ESOFT;
    }

    uint8_t *samples = calloc(len, sizeof(uint8_t));
    if (samples == NULL) {
        return PM3_EMALLOC;
    }
    if (GetFromDevice(BIG_BUF, samples, len, g_pm3_capabilities.bigbuf_size - len, NULL, 0, NULL, 10000, true) == false) {
        PrintAndLogEx(WARNING, "failed to download samples to client");
        free(samples);
        return PM3_ETIMEOUT;
    }

    if (filename[0] != '\0') {
        saveFile(filename, ".bin", samples, len);
    }

    if (params->raw == MULTISNIFF_RAW_READER) {
        free(samples);
        PrintAndLogEx(SUCCESS, "%u carrier periods of reader latch", len * 8);
        return PM3_SUCCESS;
    }

    res = getSamplesFromBufEx(samples, len, 8, false);
    free(samples);
    if (res != PM3_SUCCESS) {
        return res;
    }

    PrintAndLogEx(SUCCESS, "%u samples, %u carrier periods each", len,
                  (params->raw == MULTISNIFF_RAW_MEAN) ? 8 : 16);
    PrintAndLogEx(HINT, "Hint: Use `" _YELLOW_("data plot") "` to view, `" _YELLOW_("data save") "` to save");
    return PM3_SUCCESS;
}

static int CmdHFMultiSniff(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf multisniff",
                  "Sniff ISO14443-A, ISO14443-B, ISO15693 and FeliCa at once, into one trace (PM5 only).\n"
                  "Reader frames: ISO14443-A/B at 106, 212 and 424 kbit/s, ISO15693, FeliCa at 212 and 424.\n"
                  "Answers: ISO14443-A/B at 106, ISO15693 (one or two subcarriers), FeliCa at 212, and at 424\n"
                  "for a card close by.\n"
                  "--thr sets how far the field must step within 16 carrier periods to count as modulated,\n"
                  "in 8 ADC counts. Lower it for a weak reader or card, raise it if noise breaks frames up.\n"
                  "Use `hf multi list` to view collected data.\n"
                  "With --raw, capture the signal instead, to measure it: into the graph buffer the mean\n"
                  "of each 8 carrier periods or the minimum and maximum of each 16, or into a file only\n"
                  "the reader latch, one bit a carrier period.\n"
                  "--raw slots saves what the decoders take, packed, until the device's memory is full;\n"
                  "--replay runs such a capture through the device's decoders into the trace.",
                  "hf multisniff\n"
                  "hf multisniff --raw mean --trigger            -> raw means, from the reader field coming on\n"
                  "hf multisniff --raw reader --thr 6 -f latch   -> reader latch at 48 ADC counts, into latch.bin\n"
                  "hf multisniff --raw slots --trigger -f poll   -> decoder input from the field coming on, into poll.msc\n"
                  "hf multisniff --replay poll                   -> decode poll.msc as if sniffed"
                 );
    void *argtable[] = {
        arg_param_begin,
        arg_str0(NULL, "raw", "[mean|minmax|reader|slots]", "raw capture instead of a trace"),
        arg_lit0(NULL, "trigger", "raw capture starts when the reader field comes on"),
        arg_u64_0(NULL, "thr", "<0-15>", "modulation threshold, steps of 8 ADC counts (def 6)"),
        arg_str0("f", "file", "<fn>", "save the raw capture to this file"),
        arg_str0(NULL, "replay", "<fn>", "decode a slot capture instead of sniffing"),
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);

    int raw = 0;
    if (arg_get_str_len(ctx, 1) && CLIGetOptionList(arg_get_str(ctx, 1), HFMultiSniffRawOpts, &raw)) {
        CLIParserFree(ctx);
        return PM3_EINVARG;
    }
    bool trigger = arg_get_lit(ctx, 2);
    uint32_t thr = arg_get_u32_def(ctx, 3, MULTISNIFF_THR_DEFAULT);
    int fnlen = 0;
    char filename[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 4), (uint8_t *)filename, FILE_PATH_SIZE, &fnlen);
    int replaylen = 0;
    char replay[FILE_PATH_SIZE] = {0};
    CLIParamStrToBuf(arg_get_str(ctx, 5), (uint8_t *)replay, FILE_PATH_SIZE, &replaylen);
    CLIParserFree(ctx);

    if (replaylen) {
        if (raw || trigger || fnlen) {
            PrintAndLogEx(WARNING, "--replay takes no other option");
            return PM3_EINVARG;
        }
        return hf_multisniff_replay(replay);
    }
    if (raw == MULTISNIFF_RAW_SLOTS && fnlen == 0) {
        PrintAndLogEx(WARNING, "--raw slots needs --file");
        return PM3_EINVARG;
    }

    if ((trigger || fnlen) && raw == 0) {
        PrintAndLogEx(WARNING, "--trigger and --file need --raw");
        return PM3_EINVARG;
    }
    if (thr > 15) {
        PrintAndLogEx(WARNING, "--thr must be 0 to 15");
        return PM3_EINVARG;
    }

    PrintAndLogEx(INFO, "Press " _GREEN_("pm3 button") " or " _GREEN_("<Enter>") " to abort sniffing");

    hf_multisniff_t params = { .raw = raw, .trigger = trigger, .thr = thr };
    if (raw == MULTISNIFF_RAW_SLOTS) {
        return hf_multisniff_capture(&params, filename);
    }
    if (raw) {
        return hf_multisniff_raw(&params, filename);
    }

    PacketResponseNG resp;
    clearCommandBuffer();
    SendCommandNG(CMD_HF_MULTISNIFF, (uint8_t *)&params, sizeof(params));
    int res = WaitForSimulation(CMD_HF_MULTISNIFF, &resp);
    if (res == PM3_ENODATA) {
        PrintAndLogEx(WARNING, "No data from the FPGA, its image predates multi sniff. Try `" _YELLOW_("pm5 fpga upgrade") "`");
        return res;
    }
    if (res != PM3_SUCCESS && res != PM3_EOPABORTED) {
        PrintAndLogEx(WARNING, "Multi sniff failed (%d)", res);
        return res;
    }
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("hf multi list") "` to view captured tracelog");
    PrintAndLogEx(HINT, "Hint: Try `" _YELLOW_("trace save -h") "` to save tracelog for later analysing");
    return PM3_SUCCESS;
}

static int CmdHFMultiList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf multi", "multi -c");
}

static int CmdHFMultiHelp(const char *Cmd);

static command_t CommandTableMulti[] = {
    {"help",        CmdHFMultiHelp,   AlwaysAvailable, "This help"},
    {"list",        CmdHFMultiList,   AlwaysAvailable, "List multi sniff history"},
    {NULL, NULL, NULL, NULL}
};

static int CmdHFMultiHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTableMulti);
    return PM3_SUCCESS;
}

static int CmdHFMulti(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTableMulti, Cmd);
}

int handle_hf_plot(bool show_plot) {

    uint8_t buf[FPGA_TRACE_SIZE] = {0};

    PacketResponseNG resp;
    if (GetFromDevice(FPGA_MEM, buf, FPGA_TRACE_SIZE, 0, NULL, 0, &resp, 4000, true) == false) {
        PrintAndLogEx(WARNING, "timeout while waiting for reply");
        return PM3_ETIMEOUT;
    }

    for (size_t i = 0; i < FPGA_TRACE_SIZE; i++) {
        g_GraphBuffer[i] = ((int)buf[i]) - 128;
    }

    g_GraphTraceLen = FPGA_TRACE_SIZE;

    if (show_plot) {
        ShowGraphWindow();
    }

    // remove signal offset
    CmdHpf("");

    setClockGrid(0, 0);
    g_DemodBufferLen = 0;
    RepaintGraphWindow();
    return PM3_SUCCESS;
}

int CmdHFPlot(const char *Cmd) {
    CLIParserContext *ctx;
    CLIParserInit(&ctx, "hf plot",
                  "Plots HF signal after RF signal path and A/D conversion.",
                  "This can be used after any hf command and will show the last few milliseconds of the HF signal.\n"
                  "Note: If the last hf command terminated because of a timeout you will most probably see nothing.\n");
    void *argtable[] = {
        arg_param_begin,
        arg_param_end
    };
    CLIExecWithReturn(ctx, Cmd, argtable, true);
    CLIParserFree(ctx);

    return handle_hf_plot(true);
}

static int CmdHFList(const char *Cmd) {
    return CmdTraceListAlias(Cmd, "hf", "raw");
}

static command_t CommandTable[] = {

    {"--------",    CmdHelp,          AlwaysAvailable, "----------------------- " _CYAN_("High Frequency") " -----------------------"},
    {"14a",         CmdHF14A,         AlwaysAvailable, "{ ISO14443A RFIDs...                  }"},
    {"14b",         CmdHF14B,         AlwaysAvailable, "{ ISO14443B RFIDs...                  }"},
    {"15",          CmdHF15,          AlwaysAvailable, "{ ISO15693 RFIDs...                   }"},
    {"aliro",       CmdHFAliro,       AlwaysAvailable, "{ ALIRO digital access credentials... }"},
    {"calypso",     CmdHFCalypso,     AlwaysAvailable, "{ Calypso transport cards...          }"},
//    {"cryptorf",    CmdHFCryptoRF,    AlwaysAvailable, "{ CryptoRF RFIDs...                   }"},
    {"cipurse",     CmdHFCipurse,     AlwaysAvailable, "{ Cipurse transport Cards...          }"},
    {"epa",         CmdHFEPA,         AlwaysAvailable, "{ German Identification Card...       }"},
    {"emrtd",       CmdHFeMRTD,       AlwaysAvailable, "{ Machine Readable Travel Document... }"},
    {"felica",      CmdHFFelica,      AlwaysAvailable, "{ ISO18092 / FeliCa RFIDs...          }"},
    {"fido",        CmdHFFido,        AlwaysAvailable, "{ FIDO and FIDO2 authenticators...    }"},
    {"fmcos",       CmdHFFmcos,       AlwaysAvailable, "{ FMCOS CPU cards...                  }"},
    {"fudan",       CmdHFFudan,       AlwaysAvailable, "{ Fudan RFIDs...                      }"},
    {"gallagher",   CmdHFGallagher,   AlwaysAvailable, "{ Gallagher DESFire RFIDs...          }"},
    {"goodisplay",  CmdHFGoodisplay,  AlwaysAvailable, "{ Goodisplay NFC ePaper...            }"},
    {"gp",          CmdHFGP,          AlwaysAvailable, "{ GlobalPlatform secure elements...   }"},
    {"gst",         CmdHFGST,         AlwaysAvailable, "{ Google Smart Tap passes...          }"},
    {"secc",        CmdHFHIDConfig,   AlwaysAvailable, "{ iClass SE Config Card Emulator...   }"},
    {"iclass",      CmdHFiClass,      AlwaysAvailable, "{ ICLASS RFIDs...                     }"},
    {"ict",         CmdHFICT,         AlwaysAvailable, "{ ICT MFC/DESfire RFIDs...            }"},
    {"ictel",       CmdHFIctel,       AlwaysAvailable, "{ NTT IC telephone cards...           }"},
    {"jooki",       CmdHF_Jooki,      AlwaysAvailable, "{ Jooki RFIDs...                      }"},
    {"ksx6924",     CmdHFKSX6924,     AlwaysAvailable, "{ KS X 6924 (T-Money, Snapper+) RFIDs }"},
    {"legic",       CmdHFLegic,       AlwaysAvailable, "{ LEGIC RFIDs...                      }"},
    {"lto",         CmdHFLTO,         AlwaysAvailable, "{ LTO Cartridge Memory RFIDs...       }"},
    {"mf",          CmdHFMF,          AlwaysAvailable, "{ MIFARE RFIDs...                     }"},
    {"mfp",         CmdHFMFP,         AlwaysAvailable, "{ MIFARE Plus RFIDs...                }"},
    {"mfu",         CmdHFMFUltra,     AlwaysAvailable, "{ MIFARE Ultralight RFIDs...          }"},
    {"mfdes",       CmdHFMFDes,       AlwaysAvailable, "{ MIFARE Desfire RFIDs...             }"},
    {"multi",       CmdHFMulti,       AlwaysAvailable, "{ Multi sniff traces...               }"},
    {"ntag424",     CmdHF_ntag424,    AlwaysAvailable, "{ NXP NTAG 4242 DNA RFIDs...          }"},
    {"saflok",      CmdHFSaflok,      AlwaysAvailable, "{ Saflok MFC RFIDs...                 }"},
    {"seos",        CmdHFSeos,        AlwaysAvailable, "{ SEOS RFIDs...                       }"},
    {"st25ta",      CmdHFST25TA,      AlwaysAvailable, "{ ST25TA RFIDs...                     }"},
    {"tesla",       CmdHFTESLA,       AlwaysAvailable, "{ TESLA Cards...                      }"},
    {"texkom",      CmdHFTexkom,      AlwaysAvailable, "{ Texkom RFIDs...                     }"},
    {"thinfilm",    CmdHFThinfilm,    AlwaysAvailable, "{ Thinfilm RFIDs...                   }"},
    {"topaz",       CmdHFTopaz,       AlwaysAvailable, "{ TOPAZ (NFC Type 1) RFIDs...         }"},
    {"vas",         CmdHFVAS,         AlwaysAvailable, "{ Apple Value Added Service...        }"},
    {"waveshare",   CmdHFWaveshare,   AlwaysAvailable, "{ Waveshare NFC ePaper...             }"},
    {"xerox",       CmdHFXerox,       AlwaysAvailable, "{ Fuji/Xerox cartridge RFIDs...       }"},
    {"-----------", CmdHelp,          AlwaysAvailable, "--------------------- " _CYAN_("General") " ---------------------"},
    {"help",        CmdHelp,          AlwaysAvailable, "This help"},
    {"list",        CmdHFList,        AlwaysAvailable, "List protocol data in trace buffer"},
    {"plot",        CmdHFPlot,        IfPm3Hfplot,     "Plot signal"},
    {"tune",        CmdHFTune,        IfPm3Present,    "Continuously measure HF antenna tuning"},
    {"search",      CmdHFSearch,      AlwaysAvailable, "Search for known HF tags"},
    {"sniff",       CmdHFSniff,       IfPm3Hfsniff,    "Generic HF Sniff"},
    {"multisniff",  CmdHFMultiSniff,  IfPm5,           "Sniff 14a, 14b, 15 and FeliCa at once"},
    {NULL, NULL, NULL, NULL}
};

int CmdHF(const char *Cmd) {
    clearCommandBuffer();
    return CmdsParse(CommandTable, Cmd);
}

int CmdHelp(const char *Cmd) {
    (void)Cmd; // Cmd is not used so far
    CmdsHelp(CommandTable);
    return PM3_SUCCESS;
}
