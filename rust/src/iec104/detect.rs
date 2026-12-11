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

//! Detection keywords for IEC-104:
//!
//! * `iec104.apci_type` - match the APCI frame format (I / S / U).
//! * `iec104.typeid` - match the ASDU Type Identification.
//!
//! Both are integer keywords that also accept symbolic names, registered
//! entirely from Rust via `SCSigTablePreRegister` (no C keyword file).

use super::iec104::{Iec104Transaction, ALPROTO_IEC104};
use crate::core::{STREAM_TOCLIENT, STREAM_TOSERVER};
use crate::detect::uint::{
    detect_parse_uint_enum, DetectUintData, SCDetectU8Free, SCDetectU8Match,
};
use crate::detect::EnumString;
use crate::jsonbuilder::JsonBuilder;
use std::ffi::CStr;
use std::os::raw::c_int;
use std::os::raw::c_void;
use suricata_sys::sys::{
    DetectEngineCtx, DetectEngineThreadCtx, Flow, SCDetectHelperBufferProgressRegister,
    SCDetectHelperKeywordJsonInfoRegister, SCDetectHelperKeywordRegister,
    SCDetectSignatureSetAppProto, SCJsonBuilder, SCSigMatchAppendSMToList, SCSigTableAppLiteElmt,
    SigMatchCtx, Signature, SIGMATCH_INFO_ENUM_UINT, SIGMATCH_INFO_UINT8,
};

static mut G_IEC104_APCI_TYPE_KW_ID: u16 = 0;
static mut G_IEC104_TYPEID_KW_ID: u16 = 0;
static mut G_IEC104_GENERIC_BUFFER_ID: c_int = 0;

/// APCI frame format, as a u8 enum for the `iec104.apci_type` keyword. The
/// codes match [`Iec104Transaction::apci_type_code`].
#[repr(u8)]
#[derive(Clone, Copy, EnumStringU8)]
#[allow(non_camel_case_types)]
pub enum Iec104ApciType {
    I = 0,
    S = 1,
    U = 2,
}

/// ASDU Type Identifications recognised by name in the `iec104.typeid`
/// keyword. Any numeric value is also accepted.
#[repr(u8)]
#[derive(Clone, Copy, EnumStringU8)]
#[allow(non_camel_case_types)]
pub enum Iec104TypeId {
    M_SP_NA_1 = 1,
    C_SC_NA_1 = 45,
    C_IC_NA_1 = 100,
}

// --- iec104.apci_type ------------------------------------------------------

unsafe extern "C" fn iec104_apci_type_parse(
    ustr: *const std::os::raw::c_char,
) -> *mut DetectUintData<u8> {
    let ft_name: &CStr = CStr::from_ptr(ustr);
    if let Ok(s) = ft_name.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, Iec104ApciType>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed);
        }
    }
    std::ptr::null_mut()
}

unsafe extern "C" fn iec104_apci_type_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = iec104_apci_type_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_IEC104_APCI_TYPE_KW_ID,
        ctx as *mut SigMatchCtx,
        G_IEC104_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        iec104_apci_type_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    0
}

unsafe extern "C" fn iec104_apci_type_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Match(tx.apci_type_code(), ctx)
}

unsafe extern "C" fn iec104_apci_type_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn iec104_apci_type_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Iec104ApciType::list_values(jsb);
}

// --- iec104.typeid ---------------------------------------------------------

unsafe extern "C" fn iec104_typeid_parse(
    ustr: *const std::os::raw::c_char,
) -> *mut DetectUintData<u8> {
    let ft_name: &CStr = CStr::from_ptr(ustr);
    if let Ok(s) = ft_name.to_str() {
        if let Some(ctx) = detect_parse_uint_enum::<u8, Iec104TypeId>(s) {
            let boxed = Box::new(ctx);
            return Box::into_raw(boxed);
        }
    }
    std::ptr::null_mut()
}

unsafe extern "C" fn iec104_typeid_setup(
    de: *mut DetectEngineCtx, s: *mut Signature, raw: *const libc::c_char,
) -> c_int {
    if SCDetectSignatureSetAppProto(s, ALPROTO_IEC104) != 0 {
        return -1;
    }
    let ctx = iec104_typeid_parse(raw) as *mut c_void;
    if ctx.is_null() {
        return -1;
    }
    if SCSigMatchAppendSMToList(
        de,
        s,
        G_IEC104_TYPEID_KW_ID,
        ctx as *mut SigMatchCtx,
        G_IEC104_GENERIC_BUFFER_ID,
    )
    .is_null()
    {
        iec104_typeid_free(std::ptr::null_mut(), ctx);
        return -1;
    }
    0
}

unsafe extern "C" fn iec104_typeid_match(
    _de: *mut DetectEngineThreadCtx, _f: *mut Flow, _flags: u8, _state: *mut c_void,
    tx: *mut c_void, _sig: *const Signature, ctx: *const SigMatchCtx,
) -> c_int {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    if let Some(type_id) = tx.type_id() {
        return SCDetectU8Match(type_id, ctx);
    }
    0
}

unsafe extern "C" fn iec104_typeid_free(_de: *mut DetectEngineCtx, ctx: *mut c_void) {
    let ctx = cast_pointer!(ctx, DetectUintData<u8>);
    SCDetectU8Free(ctx);
}

unsafe extern "C" fn iec104_typeid_list_values(jsb: *mut SCJsonBuilder) {
    let jsb = cast_pointer!(jsb, JsonBuilder);
    let _ = Iec104TypeId::list_values(jsb);
}

// --- registration ----------------------------------------------------------

pub(super) unsafe extern "C" fn detect_iec104_register() {
    G_IEC104_GENERIC_BUFFER_ID = SCDetectHelperBufferProgressRegister(
        b"iec104.generic\0".as_ptr() as *const libc::c_char,
        ALPROTO_IEC104,
        STREAM_TOSERVER | STREAM_TOCLIENT,
        1,
    );

    let kw = SCSigTableAppLiteElmt {
        name: b"iec104.apci_type\0".as_ptr() as *const libc::c_char,
        desc: b"match IEC-104 APCI frame format (I/S/U)\0".as_ptr() as *const libc::c_char,
        url: b"/rules/iec104-keywords.html#iec104-apci-type\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(iec104_apci_type_match),
        Setup: Some(iec104_apci_type_setup),
        Free: Some(iec104_apci_type_free),
        flags: SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_IEC104_APCI_TYPE_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(
        G_IEC104_APCI_TYPE_KW_ID,
        Some(iec104_apci_type_list_values),
    );

    let kw = SCSigTableAppLiteElmt {
        name: b"iec104.typeid\0".as_ptr() as *const libc::c_char,
        desc: b"match IEC-104 ASDU Type Identification\0".as_ptr() as *const libc::c_char,
        url: b"/rules/iec104-keywords.html#iec104-typeid\0".as_ptr() as *const libc::c_char,
        AppLayerTxMatch: Some(iec104_typeid_match),
        Setup: Some(iec104_typeid_setup),
        Free: Some(iec104_typeid_free),
        flags: SIGMATCH_INFO_UINT8 | SIGMATCH_INFO_ENUM_UINT,
    };
    G_IEC104_TYPEID_KW_ID = SCDetectHelperKeywordRegister(&kw);
    SCDetectHelperKeywordJsonInfoRegister(G_IEC104_TYPEID_KW_ID, Some(iec104_typeid_list_values));
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_apci_type_parse() {
        let ctx = detect_parse_uint_enum::<u8, Iec104ApciType>("0").unwrap();
        assert_eq!(ctx.arg1, 0);
        let ctx = detect_parse_uint_enum::<u8, Iec104ApciType>("u").unwrap();
        assert_eq!(ctx.arg1, 2);
        let ctx = detect_parse_uint_enum::<u8, Iec104ApciType>("S").unwrap();
        assert_eq!(ctx.arg1, 1);
        assert!(detect_parse_uint_enum::<u8, Iec104ApciType>("nope").is_none());
    }

    #[test]
    fn test_typeid_parse() {
        let ctx = detect_parse_uint_enum::<u8, Iec104TypeId>("100").unwrap();
        assert_eq!(ctx.arg1, 100);
        let ctx = detect_parse_uint_enum::<u8, Iec104TypeId>("c_ic_na_1").unwrap();
        assert_eq!(ctx.arg1, 100);
        let ctx = detect_parse_uint_enum::<u8, Iec104TypeId>("m_sp_na_1").unwrap();
        assert_eq!(ctx.arg1, 1);
        // A numeric type not in the enum is still a valid integer match.
        let ctx = detect_parse_uint_enum::<u8, Iec104TypeId>("13").unwrap();
        assert_eq!(ctx.arg1, 13);
    }
}
