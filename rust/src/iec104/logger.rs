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
use super::parser::{ApciType, Asdu, ElementValue};
use crate::jsonbuilder::{JsonBuilder, JsonError};
use std;

fn log_asdu(asdu: &Asdu, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("asdu")?;
    js.set_uint("type_id", asdu.type_id.as_u8() as u64)?;
    js.set_string("type_name", asdu.type_id.to_str())?;
    js.set_bool("sq", asdu.sq)?;
    js.set_uint("num_objects", asdu.num_objects as u64)?;
    js.set_uint("cot", asdu.cot.cause as u64)?;
    js.set_bool("negative", asdu.cot.negative)?;
    js.set_bool("test", asdu.cot.test)?;
    js.set_uint("originator", asdu.cot.originator as u64)?;
    js.set_uint("common_address", asdu.common_address as u64)?;

    if !asdu.objects.is_empty() {
        js.open_array("objects")?;
        for obj in &asdu.objects {
            js.start_object()?;
            js.set_uint("ioa", obj.ioa as u64)?;
            match &obj.value {
                ElementValue::SinglePoint { spi, quality } => {
                    js.set_bool("spi", *spi)?;
                    js.set_uint("quality", *quality as u64)?;
                }
                ElementValue::SingleCommand { scs, qu, select } => {
                    js.set_bool("scs", *scs)?;
                    js.set_uint("qu", *qu as u64)?;
                    js.set_bool("select", *select)?;
                }
                ElementValue::Interrogation { qoi } => {
                    js.set_uint("qoi", *qoi as u64)?;
                }
                ElementValue::Raw(_) => {}
            }
            js.close()?;
        }
        js.close()?;
    }
    js.close()?;
    Ok(())
}

fn log_iec104(tx: &Iec104Transaction, js: &mut JsonBuilder) -> Result<(), JsonError> {
    js.open_object("iec104")?;
    js.set_uint("length", tx.apci.length as u64)?;
    match tx.apci.apci_type {
        ApciType::I { send_seq, recv_seq } => {
            js.set_string("apci_type", "I")?;
            js.set_uint("send_seq", send_seq as u64)?;
            js.set_uint("recv_seq", recv_seq as u64)?;
            if let Some(ref asdu) = tx.asdu {
                log_asdu(asdu, js)?;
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
