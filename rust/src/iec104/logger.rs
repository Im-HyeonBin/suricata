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

//! eve-json logging for IEC-104. The skeleton logs the decoded APCI header;
//! ASDU fields are added alongside the ASDU parser.

use super::iec104::Iec104Transaction;
use super::parser::ApciType;
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std;

fn log_iec104(tx: &Iec104Transaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("iec104")?;
    js.set_uint("length", tx.apci.length as u64)?;
    match tx.apci.apci_type {
        ApciType::I { send_seq, recv_seq } => {
            js.set_string("apci_type", "I")?;
            js.set_uint("send_seq", send_seq as u64)?;
            js.set_uint("recv_seq", recv_seq as u64)?;
            if let Some(ref asdu) = tx.asdu {
                js.set_uint("asdu_len", asdu.len() as u64)?;
            }
        }
        ApciType::S { recv_seq } => {
            js.set_string("apci_type", "S")?;
            js.set_uint("recv_seq", recv_seq as u64)?;
        }
        ApciType::U { function } => {
            js.set_string("apci_type", "U")?;
            js.set_string("function", function.to_str())?;
        }
    }
    js.close()?;
    Ok(())
}

#[no_mangle]
pub unsafe extern "C" fn SCIec104LoggerLog(
    tx: *const std::os::raw::c_void, js: *mut std::os::raw::c_void,
) -> bool {
    let tx = cast_pointer!(tx, Iec104Transaction);
    let js = cast_pointer!(js, JsonBuilder);
    log_iec104(tx, js).is_ok()
}
