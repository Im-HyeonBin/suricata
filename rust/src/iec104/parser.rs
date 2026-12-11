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

//! IEC 60870-5-104 (IEC-104) APCI parsing.
//!
//! An IEC-104 APDU begins with a 6-octet APCI:
//!
//! ```text
//!   +--------+--------+--------+--------+--------+--------+
//!   |  0x68  | length |  CF1   |  CF2   |  CF3   |  CF4   |
//!   +--------+--------+--------+--------+--------+--------+
//! ```
//!
//! * `0x68` is the fixed start octet.
//! * `length` counts the four control octets plus any following ASDU
//!   (so it is `APDU length - 2`). Its value is in the range 4..=253.
//! * The four control octets (CF1..CF4) select the frame format from the
//!   two least-significant bits of CF1:
//!     - `x0` -> I-format (information transfer, carries an ASDU)
//!     - `01` -> S-format (supervisory, acknowledgement only, no ASDU)
//!     - `11` -> U-format (unnumbered control: STARTDT/STOPDT/TESTFR)
//!
//! For I-format frames the ASDU that follows the APCI is decoded by
//! [`parse_asdu`]: the Data Unit Identifier (Type Identification, Variable
//! Structure Qualifier, Cause of Transmission, Common Address) and the
//! Information Objects. A handful of common Type Identifications are decoded
//! element-by-element; the rest are kept as raw object bytes.

use nom8::number::complete::{le_u16, u8 as take_u8_c};
use nom8::number::streaming::u8 as take_u8;
use nom8::IResult;
use nom8::Parser;

/// Fixed start octet that opens every APDU.
pub const IEC104_START_BYTE: u8 = 0x68;

/// Size of the APCI header in octets.
pub const IEC104_APCI_LEN: usize = 6;

/// Smallest legal value of the APCI length octet (the four control octets).
pub const IEC104_MIN_APDU_LEN: u8 = 4;

/// Largest legal value of the APCI length octet.
pub const IEC104_MAX_APDU_LEN: u8 = 253;

/// U-format control functions, taken from the high bits of CF1.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum UFunction {
    StartDtAct,
    StartDtCon,
    StopDtAct,
    StopDtCon,
    TestFrAct,
    TestFrCon,
    /// Unknown / reserved bit combination.
    Unknown(u8),
}

impl UFunction {
    fn from_cf1(cf1: u8) -> UFunction {
        // The control bits occupy CF1 bits 2..7; bits 0..1 are the 11 marker.
        match cf1 & 0xfc {
            0x04 => UFunction::StartDtAct,
            0x08 => UFunction::StartDtCon,
            0x10 => UFunction::StopDtAct,
            0x20 => UFunction::StopDtCon,
            0x40 => UFunction::TestFrAct,
            0x80 => UFunction::TestFrCon,
            other => UFunction::Unknown(other),
        }
    }

    pub fn to_str(self) -> &'static str {
        match self {
            UFunction::StartDtAct => "startdt_act",
            UFunction::StartDtCon => "startdt_con",
            UFunction::StopDtAct => "stopdt_act",
            UFunction::StopDtCon => "stopdt_con",
            UFunction::TestFrAct => "testfr_act",
            UFunction::TestFrCon => "testfr_con",
            UFunction::Unknown(_) => "unknown",
        }
    }
}

/// Frame format carried by the four APCI control octets.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum ApciType {
    /// Information transfer. Carries send/receive sequence numbers and is
    /// followed by an ASDU.
    I { send_seq: u16, recv_seq: u16 },
    /// Supervisory. Acknowledges received I-frames; carries only a receive
    /// sequence number and never carries an ASDU.
    S { recv_seq: u16 },
    /// Unnumbered control. A fixed-length APCI-only frame.
    U { function: UFunction },
}

/// A parsed APCI header.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Apci {
    /// Value of the length octet (control octets + ASDU length).
    pub length: u8,
    /// Decoded control-field format.
    pub apci_type: ApciType,
}

impl Apci {
    /// Number of ASDU octets that follow this APCI header, derived from the
    /// length octet. S- and U-format frames never carry an ASDU.
    pub fn asdu_len(&self) -> usize {
        match self.apci_type {
            ApciType::I { .. } => {
                (self.length as usize).saturating_sub(IEC104_MIN_APDU_LEN as usize)
            }
            _ => 0,
        }
    }
}

/// Decode the four control octets into an [`ApciType`].
fn parse_control(cf1: u8, cf2: u8, cf3: u8, cf4: u8) -> ApciType {
    if cf1 & 0x01 == 0 {
        // I-format: 15-bit sequence numbers, LSB flag stripped.
        let send_seq = (((cf2 as u16) << 8) | (cf1 as u16)) >> 1;
        let recv_seq = (((cf4 as u16) << 8) | (cf3 as u16)) >> 1;
        ApciType::I { send_seq, recv_seq }
    } else if cf1 & 0x03 == 0x01 {
        // S-format: only a receive sequence number is meaningful.
        let recv_seq = (((cf4 as u16) << 8) | (cf3 as u16)) >> 1;
        ApciType::S { recv_seq }
    } else {
        // U-format (cf1 & 0x03 == 0x03).
        ApciType::U {
            function: UFunction::from_cf1(cf1),
        }
    }
}

/// Parse a single APCI header from `input`.
///
/// Returns the remaining input (positioned at the start of the ASDU, if any)
/// together with the decoded [`Apci`]. Uses streaming combinators so a short
/// read reports `Incomplete` rather than an error.
pub fn parse_apci(input: &[u8]) -> IResult<&[u8], Apci> {
    let (input, start) = take_u8(input)?;
    if start != IEC104_START_BYTE {
        return Err(nom8::Err::Error(nom8::error::make_error(
            input,
            nom8::error::ErrorKind::Tag,
        )));
    }
    let (input, length) = take_u8(input)?;
    let (input, cf1) = take_u8(input)?;
    let (input, cf2) = take_u8(input)?;
    let (input, cf3) = take_u8(input)?;
    let (input, cf4) = take_u8(input)?;
    let apci_type = parse_control(cf1, cf2, cf3, cf4);
    Ok((input, Apci { length, apci_type }))
}

/// Lightweight validity check used by the probing parser: a well-formed APDU
/// opens with the start octet and a length octet in the legal range. We read
/// the first two octets with a streaming number parser so a single-octet read
/// asks for more data instead of failing.
pub fn probe(input: &[u8]) -> IResult<&[u8], ()> {
    let (input, start) = take_u8(input)?;
    if start != IEC104_START_BYTE {
        return Err(nom8::Err::Error(nom8::error::make_error(
            input,
            nom8::error::ErrorKind::Tag,
        )));
    }
    let (input, length) = take_u8(input)?;
    if !(IEC104_MIN_APDU_LEN..=IEC104_MAX_APDU_LEN).contains(&length) {
        return Err(nom8::Err::Error(nom8::error::make_error(
            input,
            nom8::error::ErrorKind::Verify,
        )));
    }
    Ok((input, ()))
}

// ---------------------------------------------------------------------------
// ASDU
// ---------------------------------------------------------------------------
//
// IEC-104 fixes the system-parameter field lengths (unlike IEC-101, where they
// are configurable): Cause of Transmission = 2 octets (cause + originator
// address), Common Address of ASDU = 2 octets, Information Object Address =
// 3 octets. All multi-octet integers are little-endian.

/// Information Object Address field length (octets).
pub const IEC104_IOA_LEN: usize = 3;

/// Type Identification values. Only the subset decoded element-by-element is
/// enumerated; any other value is carried through as [`TypeId::Unknown`].
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub enum TypeId {
    /// 1 - M_SP_NA_1: single-point information.
    SinglePoint,
    /// 45 - C_SC_NA_1: single command.
    SingleCommand,
    /// 100 - C_IC_NA_1: (general) interrogation command.
    InterrogationCommand,
    Unknown(u8),
}

impl TypeId {
    pub fn from_u8(v: u8) -> TypeId {
        match v {
            1 => TypeId::SinglePoint,
            45 => TypeId::SingleCommand,
            100 => TypeId::InterrogationCommand,
            other => TypeId::Unknown(other),
        }
    }

    pub fn as_u8(self) -> u8 {
        match self {
            TypeId::SinglePoint => 1,
            TypeId::SingleCommand => 45,
            TypeId::InterrogationCommand => 100,
            TypeId::Unknown(v) => v,
        }
    }

    pub fn to_str(self) -> &'static str {
        match self {
            TypeId::SinglePoint => "M_SP_NA_1",
            TypeId::SingleCommand => "C_SC_NA_1",
            TypeId::InterrogationCommand => "C_IC_NA_1",
            TypeId::Unknown(_) => "unknown",
        }
    }

    /// Length in octets of a single information element for this type (not
    /// counting the IOA). `None` means the element layout is not decoded.
    fn element_len(self) -> Option<usize> {
        match self {
            // SIQ / SCO / QOI are each a single octet.
            TypeId::SinglePoint | TypeId::SingleCommand | TypeId::InterrogationCommand => Some(1),
            TypeId::Unknown(_) => None,
        }
    }
}

/// Decoded information-element payload for the subset of types we understand.
#[derive(Debug, PartialEq, Eq, Clone)]
pub enum ElementValue {
    /// M_SP_NA_1: single-point status (SPI) plus the quality-descriptor bits.
    SinglePoint { spi: bool, quality: u8 },
    /// C_SC_NA_1: single command state (SCS), qualifier (QU) and select/execute.
    SingleCommand { scs: bool, qu: u8, select: bool },
    /// C_IC_NA_1: qualifier of interrogation (QOI).
    Interrogation { qoi: u8 },
    /// Element bytes retained verbatim (type not decoded).
    Raw(Vec<u8>),
}

/// One Information Object: its address and decoded element value.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct InfoObject {
    pub ioa: u32,
    pub value: ElementValue,
}

/// Cause of Transmission, split into its sub-fields.
#[derive(Debug, PartialEq, Eq, Clone, Copy)]
pub struct Cot {
    /// 6-bit cause code.
    pub cause: u8,
    /// P/N bit: a negative confirmation.
    pub negative: bool,
    /// T bit: test.
    pub test: bool,
    /// Originator address (second COT octet).
    pub originator: u8,
}

/// A decoded ASDU.
#[derive(Debug, PartialEq, Eq, Clone)]
pub struct Asdu {
    pub type_id: TypeId,
    /// Structure qualifier: true = a single IOA followed by a sequence of
    /// elements; false = each element carries its own IOA.
    pub sq: bool,
    /// Number of information objects / elements (VSQ low 7 bits).
    pub num_objects: u8,
    pub cot: Cot,
    pub common_address: u16,
    pub objects: Vec<InfoObject>,
}

fn read_ioa(input: &[u8]) -> IResult<&[u8], u32> {
    let (input, lo) = take_u8_c(input)?;
    let (input, mid) = take_u8_c(input)?;
    let (input, hi) = take_u8_c(input)?;
    Ok((
        input,
        (lo as u32) | ((mid as u32) << 8) | ((hi as u32) << 16),
    ))
}

fn decode_element(type_id: TypeId, raw: &[u8]) -> ElementValue {
    match type_id {
        TypeId::SinglePoint => ElementValue::SinglePoint {
            spi: raw[0] & 0x01 != 0,
            quality: raw[0] & 0xf0,
        },
        TypeId::SingleCommand => ElementValue::SingleCommand {
            scs: raw[0] & 0x01 != 0,
            qu: (raw[0] >> 2) & 0x1f,
            select: raw[0] & 0x80 != 0,
        },
        TypeId::InterrogationCommand => ElementValue::Interrogation { qoi: raw[0] },
        TypeId::Unknown(_) => ElementValue::Raw(raw.to_vec()),
    }
}

/// Parse a complete ASDU from `input` (the octets following the APCI of an
/// I-frame). Uses complete combinators: the caller only invokes this once the
/// whole APDU is buffered.
pub fn parse_asdu(input: &[u8]) -> IResult<&[u8], Asdu> {
    let (input, type_raw) = take_u8_c(input)?;
    let (input, vsq) = take_u8_c(input)?;
    let (input, cot_octet) = take_u8_c(input)?;
    let (input, originator) = take_u8_c(input)?;
    let (input, common_address) = le_u16(input)?;

    let type_id = TypeId::from_u8(type_raw);
    let sq = vsq & 0x80 != 0;
    let num_objects = vsq & 0x7f;
    let cot = Cot {
        cause: cot_octet & 0x3f,
        negative: cot_octet & 0x40 != 0,
        test: cot_octet & 0x80 != 0,
        originator,
    };

    let mut objects = Vec::new();
    let mut rest = input;

    if let Some(elen) = type_id.element_len() {
        if sq {
            // One IOA, then num_objects consecutive elements with implied
            // incrementing addresses.
            let (r, base_ioa) = read_ioa(rest)?;
            rest = r;
            for i in 0..num_objects as u32 {
                let (r, elem) = nom8::bytes::complete::take(elen).parse(rest)?;
                rest = r;
                objects.push(InfoObject {
                    ioa: base_ioa + i,
                    value: decode_element(type_id, elem),
                });
            }
        } else {
            for _ in 0..num_objects {
                let (r, ioa) = read_ioa(rest)?;
                let (r, elem) = nom8::bytes::complete::take(elen).parse(r)?;
                rest = r;
                objects.push(InfoObject {
                    ioa,
                    value: decode_element(type_id, elem),
                });
            }
        }
    }

    Ok((
        rest,
        Asdu {
            type_id,
            sq,
            num_objects,
            cot,
            common_address,
            objects,
        },
    ))
}

#[cfg(test)]
mod tests {
    use super::*;
    use nom8::Err;

    #[test]
    fn test_parse_u_startdt_act() {
        // STARTDT act: 68 04 07 00 00 00
        let buf = [0x68, 0x04, 0x07, 0x00, 0x00, 0x00];
        let (rem, apci) = parse_apci(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(apci.length, 4);
        assert_eq!(
            apci.apci_type,
            ApciType::U {
                function: UFunction::StartDtAct
            }
        );
        assert_eq!(apci.asdu_len(), 0);
    }

    #[test]
    fn test_parse_s_frame() {
        // S-format acknowledging up to N(R)=5: 68 04 01 00 0A 00
        // recv_seq = (0x000A) >> 1 = 5
        let buf = [0x68, 0x04, 0x01, 0x00, 0x0a, 0x00];
        let (rem, apci) = parse_apci(&buf).unwrap();
        assert!(rem.is_empty());
        assert_eq!(apci.apci_type, ApciType::S { recv_seq: 5 });
    }

    #[test]
    fn test_parse_i_frame_header() {
        // I-format with N(S)=1, N(R)=1 and a 10-octet ASDU following.
        // length = 4 (control) + 10 (asdu) = 14 (0x0e)
        // CF: N(S)=1 -> 0x02 0x00 ; N(R)=1 -> 0x02 0x00
        let buf = [0x68, 0x0e, 0x02, 0x00, 0x02, 0x00, 0xff, 0xff];
        let (rem, apci) = parse_apci(&buf).unwrap();
        assert_eq!(
            apci.apci_type,
            ApciType::I {
                send_seq: 1,
                recv_seq: 1
            }
        );
        assert_eq!(apci.asdu_len(), 10);
        // Only the APCI header was consumed; the two trailing octets remain.
        assert_eq!(rem, &[0xff, 0xff]);
    }

    #[test]
    fn test_parse_incomplete() {
        // Only the start octet is present: the parser must ask for more data.
        let buf = [0x68];
        match parse_apci(&buf) {
            Err(Err::Incomplete(_)) => {}
            other => panic!("expected Incomplete, got {:?}", other),
        }
    }

    #[test]
    fn test_probe() {
        // Valid header.
        assert!(probe(&[0x68, 0x04, 0x07, 0x00, 0x00, 0x00]).is_ok());
        // Wrong start octet.
        assert!(probe(&[0x69, 0x04]).is_err());
        // Length out of range (0 and 254).
        assert!(probe(&[0x68, 0x00]).is_err());
        assert!(probe(&[0x68, 0xfe]).is_err());
        // One octet only -> needs more data.
        assert!(matches!(probe(&[0x68]), Err(Err::Incomplete(_))));
    }

    #[test]
    fn test_parse_asdu_interrogation() {
        // C_IC_NA_1 (TypeID 100), SQ=0, 1 object, COT=6 (activation),
        // originator 0, common address 1, IOA 0, QOI 20 (station interrogation).
        let asdu = [
            100,  // type id
            0x01, // vsq: sq=0, count=1
            0x06, // cot: cause=6, p/n=0, test=0
            0x00, // originator
            0x01, 0x00, // common address = 1 (LE)
            0x00, 0x00, 0x00, // ioa = 0
            20,   // qoi
        ];
        let (rem, a) = parse_asdu(&asdu).unwrap();
        assert!(rem.is_empty());
        assert_eq!(a.type_id, TypeId::InterrogationCommand);
        assert_eq!(a.type_id.as_u8(), 100);
        assert!(!a.sq);
        assert_eq!(a.num_objects, 1);
        assert_eq!(a.cot.cause, 6);
        assert!(!a.cot.negative);
        assert_eq!(a.common_address, 1);
        assert_eq!(a.objects.len(), 1);
        assert_eq!(a.objects[0].ioa, 0);
        assert_eq!(a.objects[0].value, ElementValue::Interrogation { qoi: 20 });
    }

    #[test]
    fn test_parse_asdu_single_command() {
        // C_SC_NA_1 (TypeID 45), SQ=0, 1 object, COT=6, common address 1,
        // IOA 100, SCO = 0x81 (SCS=1 on, S/E=1 select).
        let asdu = [45, 0x01, 0x06, 0x00, 0x01, 0x00, 0x64, 0x00, 0x00, 0x81];
        let (rem, a) = parse_asdu(&asdu).unwrap();
        assert!(rem.is_empty());
        assert_eq!(a.type_id, TypeId::SingleCommand);
        assert_eq!(a.objects[0].ioa, 100);
        assert_eq!(
            a.objects[0].value,
            ElementValue::SingleCommand {
                scs: true,
                qu: 0,
                select: true
            }
        );
    }

    #[test]
    fn test_parse_asdu_single_point_sequence() {
        // M_SP_NA_1 (TypeID 1), SQ=1, 3 elements starting at IOA 10.
        // SIQ values: 0x01 (on), 0x00 (off), 0x01 (on).
        let asdu = [
            1, 0x83, // vsq: sq=1, count=3
            0x03, // cot: cause=3 (spontaneous)
            0x00, 0x01, 0x00, // originator, common address = 1
            0x0a, 0x00, 0x00, // base ioa = 10
            0x01, 0x00, 0x01,
        ];
        let (rem, a) = parse_asdu(&asdu).unwrap();
        assert!(rem.is_empty());
        assert!(a.sq);
        assert_eq!(a.objects.len(), 3);
        assert_eq!(a.objects[0].ioa, 10);
        assert_eq!(a.objects[1].ioa, 11);
        assert_eq!(a.objects[2].ioa, 12);
        assert_eq!(
            a.objects[0].value,
            ElementValue::SinglePoint {
                spi: true,
                quality: 0
            }
        );
        assert_eq!(
            a.objects[1].value,
            ElementValue::SinglePoint {
                spi: false,
                quality: 0
            }
        );
    }

    #[test]
    fn test_parse_asdu_unknown_type() {
        // An unrecognised TypeID: the DUI is still parsed but no objects are
        // enumerated.
        let asdu = [200, 0x01, 0x03, 0x00, 0x01, 0x00, 0xde, 0xad];
        let (_rem, a) = parse_asdu(&asdu).unwrap();
        assert_eq!(a.type_id, TypeId::Unknown(200));
        assert!(a.objects.is_empty());
    }
}
