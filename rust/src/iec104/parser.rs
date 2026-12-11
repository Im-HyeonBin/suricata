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
//! This module parses the APCI header only; ASDU decoding is handled
//! separately (and is out of scope for the initial skeleton).

use nom8::number::streaming::{be_u16, u8 as take_u8};
use nom8::IResult;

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

// Silence an unused-import warning on be_u16 until the ASDU parser lands; the
// common-address and IOA fields are little-endian u16/u24 reads that will use
// it. Keeping the import documents the intended direction.
#[allow(dead_code)]
fn _reserved_for_asdu(i: &[u8]) -> IResult<&[u8], u16> {
    be_u16(i)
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
}
