//
// Copyright (c) 2025-present, Trail of Bits, Inc.
// All rights reserved.
//
// This source code is licensed in accordance with the terms specified in
// the LICENSE file found in the root directory of this source tree.
//

use crate::{
    core::{
        architecture::Architecture,
        error::{Error, ErrorKind, Result},
        virtual_memory_reader::VirtualMemoryReader,
    },
    memory::{readable::Readable, virtual_address::VirtualAddress},
    operating_system::linux::virtual_struct::VirtualStruct,
    utils::math::checked_shl,
};

use {
    btfparse::{TypeInformation, TypeVariant},
    log::debug,
};

use std::collections::BTreeSet;

/// XArray chunk size constant
const XA_CHUNK_SIZE: u64 = 64;

/// A single XArray entry.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct XArrayEntry {
    /// The entry index within the array.
    pub index: u64,

    /// The value's virtual address.
    pub value: VirtualAddress,
}

/// Represents the contents of an XArray.
pub struct XArray {
    /// A flat list of all the entries in the XArray
    entry_list: Vec<XArrayEntry>,
}

impl XArray {
    /// Creates a new `XArray` parser instance
    pub fn new(
        readable: &dyn Readable,
        architecture: &dyn Architecture,
        type_information: &TypeInformation,
        virtual_address: VirtualAddress,
    ) -> Result<Self> {
        let vmem_reader = VirtualMemoryReader::new(readable, architecture);
        let x_array =
            VirtualStruct::from_name(&vmem_reader, type_information, "xarray", &virtual_address)?;

        let xa_head_vaddr = x_array.traverse("xa_head")?.read_vaddr()?;
        if xa_head_vaddr.is_null() {
            return Ok(Self {
                entry_list: Vec::new(),
            });
        }

        let entry_list = if Self::is_xa_head(xa_head_vaddr) {
            vec![XArrayEntry {
                index: 0,
                value: xa_head_vaddr,
            }]
        } else if Self::is_xa_node(xa_head_vaddr) {
            Self::collect_xa_node_children(&vmem_reader, type_information, xa_head_vaddr)?
        } else {
            Vec::new()
        };

        Ok(Self { entry_list })
    }

    /// Returns the list of entries in the XArray
    pub fn entries(&self) -> &[XArrayEntry] {
        &self.entry_list
    }

    /// Returns the index of a slot.
    fn get_entry_index(node_base_index: u64, slot: u64, shift: u64) -> Option<u64> {
        node_base_index.checked_add(checked_shl(slot, shift)?)
    }

    /// Collects the entries stored directly in a node's slots and their indexes.
    /// Sibling slots and child node slots are skipped.
    fn direct_entries_from_slots(
        slot_vaddr_list: &[VirtualAddress],
        node_base_index: u64,
        shift: u64,
    ) -> Vec<XArrayEntry> {
        slot_vaddr_list
            .iter()
            .enumerate()
            .filter(|&(_, &slot_vaddr)| {
                !slot_vaddr.is_null()
                    && !Self::is_xa_sibling(slot_vaddr)
                    && !Self::is_xa_node(slot_vaddr)
                    && !Self::is_xa_internal_node(slot_vaddr)
                    && !Self::is_xa_value(slot_vaddr)
            })
            .filter_map(|(slot, &slot_vaddr)| {
                Self::get_entry_index(node_base_index, slot as u64, shift).map(|index| {
                    XArrayEntry {
                        index,
                        value: slot_vaddr,
                    }
                })
            })
            .collect()
    }

    /// Gets the number of slots in a xa_node
    fn get_xa_chunk_size(type_information: &TypeInformation) -> Result<u32> {
        let tid = type_information
            .id_of("xa_node")
            .ok_or(Error::new(
                ErrorKind::TypeInformationError,
                "Failed to acquire the type definition of `struct xa_node`",
            ))
            .inspect_err(|err| debug!("{err:?}"))?;

        let struct_type_var = type_information
            .from_id(tid)
            .ok_or(Error::new(
                ErrorKind::TypeInformationError,
                &format!(
                    "Failed to acquire the type information for `struct xa_node` from tid {tid}"
                ),
            ))
            .inspect_err(|err| debug!("{err:?}"))?;

        let struct_type = match struct_type_var {
            TypeVariant::Struct(struct_type) => struct_type,

            _ => {
                let err = Error::new(
                    ErrorKind::TypeInformationError,
                    &format!(
                        "Failed to acquire the type information for `struct xa_node` from tid {tid}"
                    ),
                );

                debug!("{err:?}");
                return Err(err);
            }
        };

        let member_tid = struct_type
            .member_list()
            .iter()
            .find(|member| member.name().map(|name| name == "slots").unwrap_or(false))
            .map(|member| member.tid())
            .ok_or(Error::new(
                ErrorKind::TypeInformationError,
                "No field `slots` found inside the `xa_node` structure",
            ))?;

        let member_type_var = type_information.from_id(member_tid).ok_or(Error::new(
            ErrorKind::TypeInformationError,
            &format!("Type ID {member_tid} for member `xa_node::slots` was not found"),
        ))?;

        match member_type_var {
            TypeVariant::Array(array_type) => Ok(*array_type.element_count()),

            _ => Err(Error::new(
                ErrorKind::TypeInformationError,
                "Not an array: `xa_node::slots`",
            )),
        }
    }

    /// Returns the shift of a chunk of the given size.
    fn xa_chunk_shift(xa_chunk_size: u32) -> u64 {
        u64::from(xa_chunk_size.trailing_zeros())
    }

    /// Returns true if the shift is compatible with what a kernel would create.
    fn node_shift_is_valid(shift: u64, xa_chunk_shift: u64, parent_shift: Option<u64>) -> bool {
        if shift >= 64 || xa_chunk_shift == 0 || !shift.is_multiple_of(xa_chunk_shift) {
            return false;
        }

        match parent_shift {
            Some(parent_shift) => shift < parent_shift,
            None => true,
        }
    }

    /// Reads all the slots from within a `xa_node`.
    fn read_slot_vaddr_list(
        xa_node: &VirtualStruct,
        chunk_size: u32,
    ) -> Result<Vec<VirtualAddress>> {
        let mut slot_vaddr_list = Vec::with_capacity(chunk_size as usize);

        for array_index in 0..chunk_size {
            let slot = xa_node.traverse(&format!("slots[{array_index}]"))?;
            slot_vaddr_list.push(slot.read_vaddr()?);
        }

        Ok(slot_vaddr_list)
    }

    /// Recursively collects all page/folio entries from an XArray internal node
    fn collect_xa_node_children(
        vmem_reader: &VirtualMemoryReader,
        type_information: &TypeInformation,
        xa_node_vaddr: VirtualAddress,
    ) -> Result<Vec<XArrayEntry>> {
        struct NodeQueueEntry {
            vaddr: VirtualAddress,
            base_index: u64,
            parent_shift: Option<u64>,
        }

        let chunk_size = Self::get_xa_chunk_size(type_information)?;
        let chunk_shift = Self::xa_chunk_shift(chunk_size);

        let mut entry_list = Vec::new();
        let mut visited_raw_vaddr_set = BTreeSet::new();

        let mut node_queue = vec![NodeQueueEntry {
            vaddr: xa_node_vaddr,
            base_index: 0,
            parent_shift: None,
        }];

        while let Some(NodeQueueEntry {
            vaddr: node_vaddr,
            base_index: node_base_index,
            parent_shift,
        }) = node_queue.pop()
        {
            if !visited_raw_vaddr_set.insert(node_vaddr.value()) {
                debug!("Skipping xa_node at {node_vaddr:?}: already visited");
                continue;
            }

            let xa_node = VirtualStruct::from_name(
                vmem_reader,
                type_information,
                "xa_node",
                &Self::to_xa_node(node_vaddr),
            )?;

            let shift = xa_node.traverse("shift")?.read_u8()? as u64;
            if !Self::node_shift_is_valid(shift, chunk_shift, parent_shift) {
                debug!(
                    "Skipping invalid xa_node at {node_vaddr:?}: shift {shift}, \
                     parent shift {parent_shift:?}"
                );

                continue;
            }

            let slot_vaddr_list = Self::read_slot_vaddr_list(&xa_node, chunk_size)?;
            entry_list.extend(Self::direct_entries_from_slots(
                &slot_vaddr_list,
                node_base_index,
                shift,
            ));

            // Build the node queue in reverse order, so that they are later visited in slot order.
            for (slot, &slot_vaddr) in slot_vaddr_list.iter().enumerate().rev() {
                if !Self::is_xa_node(slot_vaddr) {
                    continue;
                }

                let Some(base_index) = Self::get_entry_index(node_base_index, slot as u64, shift)
                else {
                    debug!(
                        "Skipping child of xa_node at {node_vaddr:?}: index overflow at slot {slot}"
                    );

                    continue;
                };

                node_queue.push(NodeQueueEntry {
                    vaddr: slot_vaddr,
                    base_index,
                    parent_shift: Some(shift),
                });
            }
        }

        Ok(entry_list)
    }

    /// Converts an XArray internal node pointer to the actual xa_node address
    /// Internal nodes have the bottom 2 bits set to 0b10, so we subtract 2
    fn to_xa_node(vaddr: VirtualAddress) -> VirtualAddress {
        vaddr - 2u32
    }

    /// Checks if an entry is an internal entry (bottom 2 bits = 0b10)
    fn is_xa_internal_node(vaddr: VirtualAddress) -> bool {
        vaddr.value().value() & 3 == 2
    }

    /// Checks if this entry is a xa_head
    fn is_xa_head(vaddr: VirtualAddress) -> bool {
        !(Self::is_xa_node(vaddr) || Self::is_xa_value(vaddr) || Self::is_xa_internal_node(vaddr))
    }

    /// Checks if an entry is a node pointer (internal entry with address > 4096)
    fn is_xa_node(vaddr: VirtualAddress) -> bool {
        Self::is_xa_internal_node(vaddr) && vaddr.value().value() > 4096
    }

    /// Checks if an entry is a value entry (bottom bit = 1)
    fn is_xa_value(vaddr: VirtualAddress) -> bool {
        vaddr.value().value() & 1 != 0
    }

    /// Checks if an entry is a sibling entry (internal entry with value 0-63)
    /// Sibling entries are used for multi-index entries spanning multiple slots
    fn is_xa_sibling(vaddr: VirtualAddress) -> bool {
        Self::is_xa_internal_node(vaddr) && vaddr.value().value() < ((XA_CHUNK_SIZE << 2) | 2)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    use crate::memory::primitives::{PhysicalAddress, RawVirtualAddress};

    fn vaddr(value: u64) -> VirtualAddress {
        VirtualAddress::new(PhysicalAddress::new(0), RawVirtualAddress::new(value))
    }

    #[test]
    fn sibling_slots_are_skipped() {
        let real_page = vaddr(0xffff_8881_0000_0000);
        let sibling_for_slot_1 = vaddr((1 << 2) | 2);

        let entries =
            XArray::direct_entries_from_slots(&[real_page, sibling_for_slot_1, vaddr(0)], 0, 0);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].index, 0);
        assert_eq!(entries[0].value, real_page);
    }

    #[test]
    fn direct_entries_use_node_base_and_shift() {
        let page = vaddr(0xffff_8881_0000_0000);
        let entries = XArray::direct_entries_from_slots(&[vaddr(0), page, vaddr(0)], 64, 6);

        assert_eq!(entries.len(), 1);
        assert_eq!(entries[0].index, 64 + (1 << 6));
        assert_eq!(entries[0].value, page);
    }

    #[test]
    fn chunk_shift_from_chunk_size() {
        assert_eq!(XArray::xa_chunk_shift(64), 6);
        assert_eq!(XArray::xa_chunk_shift(16), 4);
    }

    #[test]
    fn invalid_shift_is_rejected() {
        assert!(XArray::node_shift_is_valid(0, 6, None));
        assert!(XArray::node_shift_is_valid(6, 6, Some(12)));
        assert!(!XArray::node_shift_is_valid(185, 6, None));
        assert!(!XArray::node_shift_is_valid(5, 6, None));
        assert!(!XArray::node_shift_is_valid(64, 6, None));
        assert!(!XArray::node_shift_is_valid(0, 0, None));
    }

    #[test]
    fn child_shift_must_be_smaller_than_parent() {
        assert!(XArray::node_shift_is_valid(12, 6, Some(18)));
        assert!(!XArray::node_shift_is_valid(18, 6, Some(12)));
        assert!(XArray::node_shift_is_valid(18, 6, None));
        assert!(!XArray::node_shift_is_valid(18, 6, Some(18)));
    }
}
