// SPDX-License-Identifier: Apache-2.0
// Copyright (C) 2026 Busbar Inc and contributors

//! THE R0 CELLS (MIGRATE-ON-BOOT §4, §A4; IF §8.1 `CellRec`): how this store's data step hands core its 1.5.5
//! logical rows. A row is written under `IMPORT_NS`: key = the table tag (one byte) followed by the row's
//! primary-key cells; value = the row's cells in the table's fixed column order. A cell is one record, byte for
//! byte the `CellRec` record of the store kind: the record head (`tag` u16 = `store::tag::CELL`, `_r` u16 = 0,
//! `len` u32), the cell head (`kind` u32, `_r` u32 = 0), the tail, then zero padding to the next multiple of 8.
//! INT: the tail is an `i64` LE; REAL: the `f64` bits LE; TEXT and BLOB: the bytes; NULL: none.
//!
//! A legacy row (`R0_ROW`) carries no meaning of its own: key = the tag, the TEXT table id (the 1.5.5 table's own
//! name), then the row's primary-key cells; value = the TEXT table id, then every cell of the row in the table's
//! column order, as stored. Core's migrate gives it meaning; this store converts, clamps and groups nothing.

use busbar_plugin_sdk::typed::store as wire;

/// The R0 tables by tag (`store::R0_*`). This store writes no row under the tags whose column order named plane
/// meaning (1 key, 5 usage, 6 metering): those tables are legacy rows.
pub(crate) mod table {
    use super::wire;
    pub(crate) const SUMMARY: u8 = wire::R0_SUMMARY;
    pub(crate) const CREDENTIAL: u8 = wire::R0_CREDENTIAL;
    pub(crate) const REVISION: u8 = wire::R0_REVISION;
    pub(crate) const DENY: u8 = wire::R0_DENY;
    pub(crate) const AUDIT: u8 = wire::R0_AUDIT;
    /// A legacy row: the table id, then the row's cells (E01 `R0_ROW`).
    pub(crate) const ROW: u8 = wire::R0_ROW;
    /// The head of one legacy table: its role, its key-cell count and its column names (E01 `R0_HEAD`).
    pub(crate) const HEAD: u8 = wire::R0_HEAD;
    /// The last tag.
    pub(crate) const LAST: u8 = ROW;
}

/// One cell, borrowed from the bytes it was read from.
#[derive(Clone, Copy, PartialEq)]
pub(crate) enum Cell<'a> {
    Null,
    Int(i64),
    /// A real, by its IEEE-754 bits.
    Real(u64),
    /// UTF-8 text (checked on read).
    Text(&'a str),
    Blob(&'a [u8]),
}

/// A row's cells may hold a credential: never printed.
impl std::fmt::Debug for Cell<'_> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Null => f.write_str("Null"),
            Self::Int(v) => write!(f, "Int({v})"),
            Self::Real(_) => f.write_str("Real(..)"),
            Self::Text(_) => f.write_str("Text(..)"),
            Self::Blob(_) => f.write_str("Blob(..)"),
        }
    }
}

/// Bytes that are not a run of well-formed cells.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Malformed;

const fn pad8(len: usize) -> usize {
    (8 - len % 8) % 8
}

/// The bytes `encode` appends for `cells`.
fn encoded_len(cells: &[Cell<'_>]) -> usize {
    cells
        .iter()
        .map(|cell| {
            let tail = match cell {
                Cell::Null => 0,
                Cell::Int(_) | Cell::Real(_) => 8,
                Cell::Text(text) => text.len(),
                Cell::Blob(bytes) => bytes.len(),
            };
            let len = 8 + tail;
            8 + len + pad8(len)
        })
        .fold(0usize, usize::saturating_add)
}

/// Append `cells` to `out`, each as one record. The room is reserved once up front: a cell can hold a credential
/// secret, and a growing buffer would free (unwiped) each smaller copy it outgrew.
pub(crate) fn encode(cells: &[Cell<'_>], out: &mut Vec<u8>) {
    out.reserve_exact(encoded_len(cells));
    for cell in cells {
        let scalar;
        let (kind, tail): (u32, &[u8]) = match cell {
            Cell::Null => (wire::CELL_NULL, &[]),
            Cell::Int(v) => {
                scalar = v.to_le_bytes();
                (wire::CELL_INT, &scalar[..])
            }
            Cell::Real(bits) => {
                scalar = bits.to_le_bytes();
                (wire::CELL_REAL, &scalar[..])
            }
            Cell::Text(text) => (wire::CELL_TEXT, text.as_bytes()),
            Cell::Blob(bytes) => (wire::CELL_BLOB, bytes),
        };
        let len = 8 + tail.len();
        let wire_len = u32::try_from(len).expect("cell payload fits in 32-bit record length");
        out.extend_from_slice(&wire::CELL_RECORD.to_le_bytes());
        out.extend_from_slice(&0u16.to_le_bytes());
        out.extend_from_slice(&wire_len.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(tail);
        out.resize(out.len() + pad8(len), 0);
    }
}

/// An R0 key: the table `tag`, then the primary-key cells.
pub(crate) fn key(tag: u8, primary: &[Cell<'_>]) -> Vec<u8> {
    let mut out = vec![tag];
    encode(primary, &mut out);
    out
}

/// An R0 value: the row's cells in its table's order.
pub(crate) fn value(cells: &[Cell<'_>]) -> Vec<u8> {
    let mut out = Vec::new();
    encode(cells, &mut out);
    out
}

/// `N` bytes of `bytes` at `at`.
fn word<const N: usize>(bytes: &[u8], at: usize) -> Result<[u8; N], Malformed> {
    bytes
        .get(at..at + N)
        .and_then(|s| s.try_into().ok())
        .ok_or(Malformed)
}

/// Every cell of `bytes`, which must be a whole run of well-formed cells.
pub(crate) fn decode(mut bytes: &[u8]) -> Result<Vec<Cell<'_>>, Malformed> {
    let mut cells = Vec::new();
    while !bytes.is_empty() {
        let tag = u16::from_le_bytes(word::<2>(bytes, 0)?);
        let reserved = u16::from_le_bytes(word::<2>(bytes, 2)?);
        let len =
            usize::try_from(u32::from_le_bytes(word::<4>(bytes, 4)?)).map_err(|_| Malformed)?;
        if tag != wire::CELL_RECORD || reserved != 0 || len < 8 {
            return Err(Malformed);
        }
        let padded = len.checked_add(8 + pad8(len)).ok_or(Malformed)?;
        let record = bytes.get(..padded).ok_or(Malformed)?;
        let body = &record[8..8 + len];
        if record[8 + len..].iter().any(|b| *b != 0) {
            return Err(Malformed);
        }
        let kind = u32::from_le_bytes(word::<4>(body, 0)?);
        if body[4..8] != [0; 4] {
            return Err(Malformed);
        }
        let tail = &body[8..];
        let scalar = || -> Result<[u8; 8], Malformed> { tail.try_into().map_err(|_| Malformed) };
        cells.push(match kind {
            wire::CELL_NULL if tail.is_empty() => Cell::Null,
            wire::CELL_INT => Cell::Int(i64::from_le_bytes(scalar()?)),
            wire::CELL_REAL => Cell::Real(u64::from_le_bytes(scalar()?)),
            wire::CELL_TEXT => Cell::Text(std::str::from_utf8(tail).map_err(|_| Malformed)?),
            wire::CELL_BLOB => Cell::Blob(tail),
            _ => return Err(Malformed),
        });
        bytes = &bytes[padded..];
    }
    Ok(cells)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn cells_round_trip_and_a_flipped_pad_is_malformed() {
        let cells = [
            Cell::Null,
            Cell::Int(-7),
            Cell::Real(1.5f64.to_bits()),
            Cell::Text("héllo"),
            Cell::Blob(&[0, 1, 2]),
        ];
        let bytes = value(&cells);
        assert_eq!(decode(&bytes).as_deref(), Ok(&cells[..]));
        assert_eq!(bytes.len() % 8, 0);
        // The last record's last padding byte.
        let mut bad = bytes.clone();
        *bad.last_mut().unwrap() = 1;
        assert_eq!(decode(&bad), Err(Malformed));
        // Remove the whole final BLOB record, including its heads and padding.
        let prefix_len = value(&cells[..4]).len();
        assert_eq!(decode(&bytes[..prefix_len]).map(|c| c.len()), Ok(4));
    }

    #[test]
    fn a_key_is_its_tag_then_the_primary_cells() {
        let k = key(table::DENY, &[Cell::Text("sub")]);
        assert_eq!(k[0], table::DENY);
        assert_eq!(decode(&k[1..]).as_deref(), Ok(&[Cell::Text("sub")][..]));
    }

    /// A cell can hold a credential secret: its encoding is sized once, so no outgrown (unwiped) copy is freed.
    #[test]
    fn an_encoding_is_reserved_once_at_its_exact_size() {
        let secret = [7u8; 300];
        let cells = [
            Cell::Null,
            Cell::Int(1),
            Cell::Real(0),
            Cell::Text("a text cell that is not a multiple of eight"),
            Cell::Blob(&secret),
        ];
        for n in 0..=cells.len() {
            let v = value(&cells[..n]);
            assert_eq!(encoded_len(&cells[..n]), v.len());
            assert_eq!(
                v.capacity(),
                v.len(),
                "one allocation of exactly the encoding"
            );
        }
        let k = key(table::CREDENTIAL, &cells);
        assert_eq!(k.len(), 1 + encoded_len(&cells));
    }

    fn raw_record(
        tag: u16,
        reserved: u16,
        len: u32,
        kind: u32,
        cell_r: u32,
        tail: &[u8],
    ) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(&tag.to_le_bytes());
        out.extend_from_slice(&reserved.to_le_bytes());
        out.extend_from_slice(&len.to_le_bytes());
        out.extend_from_slice(&kind.to_le_bytes());
        out.extend_from_slice(&cell_r.to_le_bytes());
        out.extend_from_slice(tail);
        let total_len = 8 + usize::try_from(len).unwrap();
        out.resize(total_len + pad8(usize::try_from(len).unwrap()), 0);
        out
    }

    #[test]
    fn decode_rejects_every_malformed_cell_encoding() {
        // Short record header (< 8 bytes).
        assert_eq!(decode(&[0; 7]), Err(Malformed));
        // Wrong record tag.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD ^ 1,
                0,
                8,
                wire::CELL_NULL,
                0,
                &[]
            )),
            Err(Malformed)
        );
        // Non-zero record reserved field.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                1,
                8,
                wire::CELL_NULL,
                0,
                &[]
            )),
            Err(Malformed)
        );
        // Header length smaller than the 8-byte cell header.
        let mut short_len = raw_record(wire::CELL_RECORD, 0, 8, wire::CELL_NULL, 0, &[]);
        short_len[4..8].copy_from_slice(&7u32.to_le_bytes());
        assert_eq!(decode(&short_len), Err(Malformed));
        // Truncated record body/padding.
        let truncated = raw_record(
            wire::CELL_RECORD,
            0,
            16,
            wire::CELL_INT,
            0,
            &1i64.to_le_bytes(),
        );
        assert_eq!(decode(&truncated[..truncated.len() - 1]), Err(Malformed));
        // Non-zero cell reserved field.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                0,
                8,
                wire::CELL_NULL,
                1,
                &[]
            )),
            Err(Malformed)
        );
        // Non-empty NULL tail.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                0,
                9,
                wire::CELL_NULL,
                0,
                &[0]
            )),
            Err(Malformed)
        );
        // Non-8-byte INT and REAL tails.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                0,
                12,
                wire::CELL_INT,
                0,
                &[0; 4]
            )),
            Err(Malformed)
        );
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                0,
                12,
                wire::CELL_REAL,
                0,
                &[0; 4]
            )),
            Err(Malformed)
        );
        // Invalid UTF-8 in TEXT cell.
        assert_eq!(
            decode(&raw_record(
                wire::CELL_RECORD,
                0,
                9,
                wire::CELL_TEXT,
                0,
                &[0xff]
            )),
            Err(Malformed)
        );
        // Unknown cell kind.
        assert_eq!(
            decode(&raw_record(wire::CELL_RECORD, 0, 8, 999, 0, &[])),
            Err(Malformed)
        );
    }
}
