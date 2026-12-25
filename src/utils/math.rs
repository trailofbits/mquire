//
// Copyright (c) 2025-present, Trail of Bits, Inc.
// All rights reserved.
//
// This source code is licensed in accordance with the terms specified in
// the LICENSE file found in the root directory of this source tree.
//

/// Shift `value` left by `shift` bits, returning `None` if the shift is 64 or
/// more, or if any set bit would be shifted out.
///
/// The built-in `u64::checked_shl` is not suitable, since it can silently drop
/// bits.
pub fn checked_shl(value: u64, shift: u64) -> Option<u64> {
    let shift = u32::try_from(shift).ok()?;
    let shifted_value = value.checked_shl(shift)?;

    if shifted_value >> shift == value {
        Some(shifted_value)
    } else {
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shift_at_or_above_bit_width_is_none() {
        for shift in [64, 65, 127, u64::from(u32::MAX) + 1, u64::MAX] {
            assert_eq!(checked_shl(0, shift), None);
            assert_eq!(checked_shl(u64::MAX, shift), None);
        }
    }

    #[test]
    fn shift_matches_checked_mul_by_power_of_two() {
        for shift in 0..64 {
            let largest_fitting_value = u64::MAX >> shift;

            let mut value_list = vec![0, 1, largest_fitting_value, 1 << 63, u64::MAX];
            if let Some(smallest_overflowing_value) = largest_fitting_value.checked_add(1) {
                value_list.push(smallest_overflowing_value);
            }

            for value in value_list {
                assert_eq!(
                    checked_shl(value, shift),
                    value.checked_mul(1 << shift),
                    "value {value:#x}, shift {shift}"
                );
            }
        }
    }
}
