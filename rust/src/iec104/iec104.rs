/* Copyright (C) 2026 Open Information Security Foundation
 *
 * You can copy, redistribute or modify this Program under the terms of
 * the GNU General Public License version 2 as published by the Free
 * Software Foundation.
 *
 * This program is distributed in the hope that it will be useful,
 * but WITHOUT ANY WARRANTY; without even the implied warranty of
 * MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.  See the
 * GNU General Public License for more details.
 *
 * You should have received a copy of the GNU General Public License
 * version 2 along with this program; if not, write to the Free Software
 * Foundation, Inc., 51 Franklin Street, Fifth Floor, Boston, MA
 * 02110-1301, USA.
 */

//! IEC 60870-5-104 application-layer parser registration, state and
//! transaction handling.
//!
//! The current skeleton frames traffic on the APCI boundary: each APDU
//! becomes one transaction holding the decoded APCI header plus the raw
//! (not-yet-decoded) ASDU bytes. ASDU decoding and detection keywords are
//! layered on top of this in later work.

use super::parser;
use crate::applayer::*;
use crate::conf::conf_get;
use crate::core::{ALPROTO_UNKNOWN, IPPROTO_TCP};
use crate::flow::Flow;
use nom8 as nom;
use std;
use std::collections::VecDeque;
use std::ffi::CString;
use std::os::raw::{c_char, c_int, c_void};
use suricata_sys::sys::{
    AppLayerParserState, AppProto, SCAppLayerParserConfParserEnabled,
    SCAppLayerParserRegisterLogger, SCAppLayerParserStateIssetFlag,
    SCAppLayerProtoDetectConfProtoDetectionEnabled, SCSigTablePreRegister,
};

/// Default upper bound on live transactions, overridable via
/// `app-layer.protocols.iec104.max-tx`.
static mut IEC104_MAX_TX: usize = 1024;

/// IANA-registered default port for IEC-104 over TCP.
pub(super) static mut ALPROTO_IEC104: AppProto = ALPROTO_UNKNOWN;

#[derive(AppLayerEvent)]
enum Iec104Event {
    TooManyTransactions,
}

pub struct Iec104Transaction {
    tx_id: u64,
    /// Decoded APCI header for this APDU.
    pub apci: parser::Apci,
    /// Decoded ASDU (present only on I-format frames that carry one).
    pub asdu: Option<parser::Asdu>,

    tx_data: AppLayerTxData,
}

impl Transaction for Iec104Transaction {
    fn id(&self) -> u64 {
        self.tx_id
    }
}

impl Iec104Transaction {
    /// Stable u8 code for the APCI format, used by the `iec104.apci_type`
    /// detection keyword (0 = I, 1 = S, 2 = U).
    pub fn apci_type_code(&self) -> u8 {
        match self.apci.apci_type {
            parser::ApciType::I { .. } => 0,
            parser::ApciType::S { .. } => 1,
            parser::ApciType::U { .. } => 2,
        }
    }

    /// ASDU Type Identification for this transaction, if it carries an ASDU.
    pub fn type_id(&self) -> Option<u8> {
        self.asdu.as_ref().map(|a| a.type_id.as_u8())
    }
}

#[derive(Default)]
pub struct Iec104State {
    state_data: AppLayerStateData,
    tx_id: u64,
    transactions: VecDeque<Iec104Transaction>,
    request_gap: bool,
    response_gap: bool,
}

impl State<Iec104Transaction> for Iec104State {
    fn get_transaction_count(&self) -> usize {
        self.transactions.len()
    }

    fn get_transaction_by_index(&self, index: usize) -> Option<&Iec104Transaction> {
        self.transactions.get(index)
    }
}

impl Iec104State {
    pub fn new() -> Self {
        Default::default()
    }

    fn free_tx(&mut self, tx_id: u64) {
        if let Some(index) = self
            .transactions
            .iter()
            .position(|tx| tx.tx_id == tx_id + 1)
        {
            self.transactions.remove(index);
        }
    }

    pub fn get_tx(&mut self, tx_id: u64) -> Option<&Iec104Transaction> {
        self.transactions.iter().find(|tx| tx.tx_id == tx_id + 1)
    }

    fn new_tx(&mut self, apci: parser::Apci, asdu: Option<parser::Asdu>) -> Iec104Transaction {
        self.tx_id += 1;
        Iec104Transaction {
            tx_id: self.tx_id,
            apci,
            asdu,
            tx_data: AppLayerTxData::new(),
        }
    }

    /// Parse as many whole APDUs as `input` holds. One APDU becomes one
    /// transaction. The APCI length octet gives the exact remaining size, so
    /// a short read reports the precise number of bytes still needed.
    fn parse(&mut self, input: &[u8], gap: &mut bool) -> AppLayerResult {
        if input.is_empty() {
            return AppLayerResult::ok();
        }

        // After a gap, try to re-sync on an APDU header before continuing.
        if *gap {
            if parser::probe(input).is_err() {
                return AppLayerResult::ok();
            }
            *gap = false;
        }

        let mut start = input;
        while !start.is_empty() {
            // Need the 2-octet start+length prefix to know the APDU size.
            if start.len() < 2 {
                let consumed = input.len() - start.len();
                let needed = 2 - start.len();
                return AppLayerResult::incomplete(consumed as u32, needed as u32);
            }
            if start[0] != parser::IEC104_START_BYTE {
                return AppLayerResult::err();
            }
            let total = start[1] as usize + 2;
            if start.len() < total {
                let consumed = input.len() - start.len();
                let needed = total - start.len();
                return AppLayerResult::incomplete(consumed as u32, needed as u32);
            }

            match parser::parse_apci(start) {
                Ok((_rem, apci)) => {
                    let asdu_len = apci.asdu_len();
                    let asdu = if asdu_len > 0 {
                        let asdu_bytes =
                            &start[parser::IEC104_APCI_LEN..parser::IEC104_APCI_LEN + asdu_len];
                        // A malformed ASDU does not desync the stream: the APCI
                        // length already told us the APDU boundary, so we just
                        // record the APCI and move on.
                        parser::parse_asdu(asdu_bytes).ok().map(|(_, a)| a)
                    } else {
                        None
                    };
                    let mut tx = self.new_tx(apci, asdu);
                    if self.transactions.len() >= unsafe { IEC104_MAX_TX } {
                        tx.tx_data.set_event(Iec104Event::TooManyTransactions as u8);
                    }
                    self.transactions.push_back(tx);
                    start = &start[total..];
                    if self.transactions.len() >= unsafe { IEC104_MAX_TX } {
                        return AppLayerResult::err();
                    }
                }
                Err(nom::Err::Incomplete(_)) => {
                    let consumed = input.len() - start.len();
                    let needed = total - start.len();
                    return AppLayerResult::incomplete(consumed as u32, needed as u32);
                }
                Err(_) => {
                    return AppLayerResult::err();
                }
            }
        }

        AppLayerResult::ok()
    }
}

/// Probing parser: a valid APDU opens with 0x68 and a length octet in range.
unsafe extern "C" fn iec104_probing_parser(
    _flow: *const Flow, _direction: u8, input: *const u8, input_len: u32, _rdir: *mut u8,
) -> AppProto {
    if input_len >= 2 && !input.is_null() {
        let slice = build_slice!(input, input_len as usize);
        if parser::probe(slice).is_ok() {
            return ALPROTO_IEC104;
        }
    }
    ALPROTO_UNKNOWN
}

extern "C" fn iec104_state_new(_orig_state: *mut c_void, _orig_proto: AppProto) -> *mut c_void {
    let state = Iec104State::new();
    let boxed = Box::new(state);
    Box::into_raw(boxed) as *mut c_void
}

unsafe extern "C" fn iec104_state_free(state: *mut c_void) {
    std::mem::drop(Box::from_raw(state as *mut Iec104State));
}

unsafe extern "C" fn iec104_state_tx_free(state: *mut c_void, tx_id: u64) {
    let state = cast_pointer!(state, Iec104State);
    state.free_tx(tx_id);
}

unsafe extern "C" fn iec104_parse_request(
    _flow: *mut Flow, state: *mut c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let eof = SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TS) > 0;
    if eof {
        return AppLayerResult::ok();
    }
    let state = cast_pointer!(state, Iec104State);
    if stream_slice.is_gap() {
        state.request_gap = true;
        AppLayerResult::ok()
    } else {
        let mut gap = state.request_gap;
        let r = state.parse(stream_slice.as_slice(), &mut gap);
        state.request_gap = gap;
        r
    }
}

unsafe extern "C" fn iec104_parse_response(
    _flow: *mut Flow, state: *mut c_void, pstate: *mut AppLayerParserState,
    stream_slice: StreamSlice, _data: *mut c_void,
) -> AppLayerResult {
    let _eof = SCAppLayerParserStateIssetFlag(pstate, APP_LAYER_PARSER_EOF_TC) > 0;
    let state = cast_pointer!(state, Iec104State);
    if stream_slice.is_gap() {
        state.response_gap = true;
        AppLayerResult::ok()
    } else {
        let mut gap = state.response_gap;
        let r = state.parse(stream_slice.as_slice(), &mut gap);
        state.response_gap = gap;
        r
    }
}

unsafe extern "C" fn iec104_state_get_tx(state: *mut c_void, tx_id: u64) -> *mut c_void {
    let state = cast_pointer!(state, Iec104State);
    match state.get_tx(tx_id) {
        Some(tx) => tx as *const _ as *mut _,
        None => std::ptr::null_mut(),
    }
}

unsafe extern "C" fn iec104_state_get_tx_count(state: *mut c_void) -> u64 {
    let state = cast_pointer!(state, Iec104State);
    state.tx_id
}

unsafe extern "C" fn iec104_tx_get_alstate_progress(_tx: *mut c_void, _direction: u8) -> c_int {
    // Each APDU is self-contained: as soon as a transaction exists it is
    // complete. (IEC-104 has no strict request/response pairing at this
    // layer.)
    1
}

export_tx_data_get!(iec104_get_tx_data, Iec104Transaction);
export_state_data_get!(iec104_get_state_data, Iec104State);

const PARSER_NAME: &[u8] = b"iec104\0";

#[no_mangle]
pub unsafe extern "C" fn SCRegisterIec104Parser() {
    let default_port = CString::new("[2404]").unwrap();
    let parser = RustParser {
        name: PARSER_NAME.as_ptr() as *const c_char,
        default_port: default_port.as_ptr(),
        ipproto: IPPROTO_TCP,
        probe_ts: Some(iec104_probing_parser),
        probe_tc: Some(iec104_probing_parser),
        min_depth: 0,
        max_depth: parser::IEC104_APCI_LEN as u16,
        state_new: iec104_state_new,
        state_free: iec104_state_free,
        tx_free: iec104_state_tx_free,
        parse_ts: iec104_parse_request,
        parse_tc: iec104_parse_response,
        get_tx_count: iec104_state_get_tx_count,
        get_tx: iec104_state_get_tx,
        tx_comp_st_ts: 1,
        tx_comp_st_tc: 1,
        tx_get_progress: iec104_tx_get_alstate_progress,
        get_eventinfo: Some(Iec104Event::get_event_info),
        get_eventinfo_byid: Some(Iec104Event::get_event_info_by_id),
        localstorage_new: None,
        localstorage_free: None,
        get_tx_files: None,
        get_tx_iterator: Some(state_get_tx_iterator::<Iec104State, Iec104Transaction>),
        get_tx_data: iec104_get_tx_data,
        get_state_data: iec104_get_state_data,
        apply_tx_config: None,
        flags: APP_LAYER_PARSER_OPT_ACCEPT_GAPS,
        get_frame_id_by_name: None,
        get_frame_name_by_id: None,
        get_state_id_by_name: None,
        get_state_name_by_id: None,
    };

    let ip_proto_str = CString::new("tcp").unwrap();

    if SCAppLayerProtoDetectConfProtoDetectionEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
        let alproto = applayer_register_protocol_detection(&parser, 1);
        ALPROTO_IEC104 = alproto;
        if SCAppLayerParserConfParserEnabled(ip_proto_str.as_ptr(), parser.name) != 0 {
            let _ = AppLayerRegisterParser(&parser, alproto);
        }
        if let Some(val) = conf_get("app-layer.protocols.iec104.max-tx") {
            if let Ok(v) = val.parse::<usize>() {
                IEC104_MAX_TX = v;
            } else {
                SCLogError!("Invalid value for iec104.max-tx");
            }
        }
        SCAppLayerParserRegisterLogger(IPPROTO_TCP, ALPROTO_IEC104);
        SCSigTablePreRegister(Some(super::detect::detect_iec104_register));
        SCLogNotice!("Rust IEC-104 parser registered.");
    } else {
        SCLogNotice!("Protocol detector and parser disabled for IEC-104.");
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_parse_two_u_frames() {
        // Two back-to-back U-frames: STARTDT act then TESTFR act.
        let buf = [
            0x68, 0x04, 0x07, 0x00, 0x00, 0x00, // STARTDT act
            0x68, 0x04, 0x43, 0x00, 0x00, 0x00, // TESTFR act
        ];
        let mut state = Iec104State::new();
        let mut gap = false;
        let r = state.parse(&buf, &mut gap);
        assert_eq!(r, AppLayerResult::ok());
        assert_eq!(state.transactions.len(), 2);
    }

    #[test]
    fn test_parse_partial_apdu() {
        // An I-frame whose length promises a 4-octet ASDU, but only 2 ASDU
        // octets are present: the parser must ask for the remaining 2.
        let buf = [0x68, 0x08, 0x02, 0x00, 0x02, 0x00, 0xaa, 0xbb];
        let mut state = Iec104State::new();
        let mut gap = false;
        let r = state.parse(&buf, &mut gap);
        assert_eq!(r, AppLayerResult::incomplete(0, 2));
        assert_eq!(state.transactions.len(), 0);
    }
}
