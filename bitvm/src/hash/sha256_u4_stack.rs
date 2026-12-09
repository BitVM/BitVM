use crate::u4::{
    u4_add::{u4_add_carry_nested, u4_add_nested},
    u4_add_stack::*,
    u4_logic_stack::*,
    u4_shift_stack::*,
};
use bitcoin_script_stack::stack::{script, Script, StackTracker, StackVariable};
use std::{collections::HashMap, vec};

const K: [u32; 64] = [
    0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5, 0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
    0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3, 0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
    0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc, 0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
    0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7, 0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
    0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13, 0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
    0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3, 0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
    0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5, 0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
    0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208, 0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
];

const INITSTATE_MAPPING: [char; 8] = ['a', 'b', 'c', 'd', 'e', 'f', 'g', 'h'];

const INITSTATE: [u32; 8] = [
    0x6a09e667, 0xbb67ae85, 0x3c6ef372, 0xa54ff53a, 0x510e527f, 0x9b05688c, 0x1f83d9ab, 0x5be0cd19,
];

#[inline]
const fn s0_u32(x: u32) -> u32 {
    x.rotate_right(7) ^ x.rotate_right(18) ^ (x >> 3)
}

#[inline]
const fn s1_u32(x: u32) -> u32 {
    x.rotate_right(17) ^ x.rotate_right(19) ^ (x >> 10)
}

#[inline]
const fn big_s0_u32(x: u32) -> u32 {
    x.rotate_right(2) ^ x.rotate_right(13) ^ x.rotate_right(22)
}

#[inline]
const fn big_s1_u32(x: u32) -> u32 {
    x.rotate_right(6) ^ x.rotate_right(11) ^ x.rotate_right(25)
}

#[inline]
const fn ch_u32(e: u32, f: u32, g: u32) -> u32 {
    (e & f) ^ ((!e) & g)
}

#[inline]
const fn maj_u32(a: u32, b: u32, c: u32) -> u32 {
    (a & b) ^ (a & c) ^ (b & c)
}

/// Compile-time Round-0 constants (`c == 0, i == 0`, since `INITSTATE` is fixed):
///   `e[1] = W[0] + C_R0_E`, `a[1] = W[0] + C_R0_A`.
const C_R0_T1: u32 = INITSTATE[7]
    .wrapping_add(big_s1_u32(INITSTATE[4]))
    .wrapping_add(ch_u32(INITSTATE[4], INITSTATE[5], INITSTATE[6]))
    .wrapping_add(K[0]);
const C_R0_T2: u32 =
    big_s0_u32(INITSTATE[0]).wrapping_add(maj_u32(INITSTATE[0], INITSTATE[1], INITSTATE[2]));
const C_R0_E: u32 = INITSTATE[3].wrapping_add(C_R0_T1);
const C_R0_A: u32 = C_R0_T2.wrapping_add(C_R0_T1);

/// Compile-time Round-1 `Maj` & `Ch` additive splits (formally verified in Lean 4):
///   `Maj(a1, IV0, IV1) = C_R1_MAJ_C + (a1 & C_R1_MAJ_M)` (bit-disjoint: sum <= 15 per nibble)
///   `Ch(e1, IV4, IV5)  = ((e1 & (IV4 ^ IV5)) ^ IV5)` per nibble.
const C_R1_MAJ_C: u32 = INITSTATE[0] & INITSTATE[1];
const C_R1_MAJ_M: u32 = INITSTATE[0] ^ INITSTATE[1];

pub fn u4_number_to_nibble(n: u32) -> Script {
    //constant number used during "compile" time
    script! {
       for i in (0..8).rev() {
            { (n >> (i * 4)) & 0xF }
        }
    }
}

pub fn double_padding(num_bytes: u32) -> (Vec<Script>, u32) {
    //55 bytes fits in one block
    //56 to 64 requires two block padding

    let mut chunks = num_bytes / 64;
    chunks += 1;

    if num_bytes % 64 > 55 {
        let mut bytes_left_first_padding = 64 - (num_bytes % 64);
        bytes_left_first_padding -= 1; // remove the 0x80 that will be added always
        let script1 = script! {
            8
            0
            for _ in 0..bytes_left_first_padding { //can optimize with a couple of dups
                0
                0
            }
        };

        let script2 = script! {
            0
            OP_DUP
            for _ in 0..59 {
                OP_2DUP
            }
            { u4_number_to_nibble( num_bytes * 8 ) }
        };

        chunks += 1;

        let mut results = Vec::new();
        for _ in 0..(chunks - 2) {
            results.push(script! {});
        }
        results.push(script1);
        results.push(script2);

        (results, chunks)
    } else {
        let (script1, _) = padding(num_bytes);
        let mut results = Vec::new();
        for _ in 0..(chunks - 1) {
            results.push(script! {});
        }
        results.push(script1);
        (results, chunks)
    }
}

pub fn padding(num_bytes: u32) -> (Script, u32) {
    let l = (num_bytes * 8) as i32;
    let mut k = 512 - l - 8 - 32; // heres is usually minus 8, but as
                                  // there will be never that many bytes to process
                                  // one u32 will be enough
    let mut chunks = 1;
    while k < 0 {
        k += 512;
        chunks += 1;
    }
    let zeros = k / 16;
    let extras = k % 16;

    (
        script! {
          8
          0
          for i in 0..zeros {
              if i == 0 {
                  0
                  OP_DUP
                  OP_2DUP
              } else {
                  OP_2DUP
                  OP_2DUP
              }
          }
          if extras > 0 {
              0
              0
          }
          { u4_number_to_nibble( l as u32 ) }
        },
        chunks,
    )
}

#[allow(clippy::too_many_arguments)]
pub fn calculate_s_nib(
    stack: &mut StackTracker,
    number: [StackVariable; 8],
    nib: u32,
    shift_table: StackVariable,
    shift_values: Vec<u32>,
    last_is_shift: bool,
    lookup_table: StackVariable,
    logic_table: StackVariable,
) -> StackVariable {
    let i = 7 - nib;
    let mut res = StackVariable::null();
    for (j, shift_value) in shift_values.iter().enumerate() {
        let pos_shift = shift_value / 4;
        let bit_shift = shift_value % 4;

        let do_first = !last_is_shift || j < shift_values.len() - 1 || (i + pos_shift) < 8;
        let do_second = !last_is_shift || j < shift_values.len() - 1 || (i + pos_shift + 1) < 8;

        let first_nibble = (i + pos_shift) % 8;
        let second_nibble = (i + pos_shift + 1) % 8;
        if do_first {
            let v = stack.copy_var(number[7 - first_nibble as usize]);
            stack.rename(v, format!("to_be_r_shifted_{}_{nib}", shift_value).as_str());
            let rshift = u4_rshift_stack(stack, shift_table, bit_shift);
            stack.rename(rshift, format!("r_shifted_{}_{nib}", shift_value).as_str());
        }
        if do_second {
            let v = stack.copy_var(number[7 - second_nibble as usize]);
            stack.rename(v, format!("to_be_l_shifted_{}_{nib}", shift_value).as_str());
            let lshift = u4_lshift_stack(stack, shift_table, 4 - bit_shift);
            stack.rename(lshift, format!("l_shifted_{}_{nib}", shift_value).as_str());
            let shifted = stack.op_add();
            stack.rename(shifted, format!("shifted_{}_{nib}", shift_value).as_str());
        }
        if j != 0 && do_first {
            res = u4_logic_with_table_stack(stack, lookup_table, logic_table);
        }
    }
    stack.rename(res, format!(r"s_{nib}").as_str());
    res
}

#[allow(clippy::too_many_arguments)]
pub fn ch1_calculation_nib_stack(
    stack: &mut StackTracker,
    e: StackVariable,
    f: StackVariable,
    g: StackVariable,
    nib: u32,
    lookup: StackVariable,
    xortable: StackVariable,
    shift_table: StackVariable,
) -> StackVariable {
    // Exact arithmetic-XOR identity (formally verified in Lean 4):
    //   2 * Ch(e, f, g) = 2 * ((e & f) + (~e & g))
    //                   = (e + f - (e ^ f)) + (g - e + (e ^ g))
    //                   = f + g + (e ^ g) - (e ^ f)
    // Computes Ch(e, f, g) with 2 XOR table lookups + 1 shift instead of 3 XORs + 1 shift!
    stack.copy_var(e); // e
    stack.op_dup(); // e e
    stack.copy_var(g); // e e g
    stack.op_tuck(); // e g e g
    u4_logic_with_table_stack(stack, lookup, xortable); // e g (e^g)
    stack.op_add(); // e (g + (e^g))
    stack.op_swap(); // (g + (e^g)) e
    stack.copy_var(f); // (g + (e^g)) e f
    stack.op_tuck(); // (g + (e^g)) f e f
    u4_logic_with_table_stack(stack, lookup, xortable); // (g + (e^g)) f (e^f)
    stack.op_sub(); // (g + (e^g)) (f - (e^f))
    stack.op_add(); // f + g + (e^g) - (e^f) == 2 * Ch(e, f, g) in 0..=30
    let var = u4_rshift_stack(stack, shift_table, 1);

    stack.rename(var, format!("ch_i_{}", nib).as_str());
    var
}

#[allow(clippy::too_many_arguments)]
pub fn maj1_calculation_nib_stack(
    stack: &mut StackTracker,
    a: StackVariable,
    b: StackVariable,
    c: StackVariable,
    nib: u32,
    lookup: StackVariable,
    xortable: StackVariable,
    shift_table: StackVariable,
) -> StackVariable {
    stack.copy_var(a); // a[nib]

    stack.copy_var(b); // a b[nib]

    stack.copy_var(c); // a b c[nib]

    stack.op_3dup(); // a b c a b c

    u4_logic_with_table_stack(stack, lookup, xortable); // a b c a (b^c)

    u4_logic_with_table_stack(stack, lookup, xortable); // a b c (a^b^c)

    stack.op_sub(); // a b (c-a^b^c)
    stack.op_add(); // a (b+c-a^b^c)
    stack.op_add(); // a+b+c-a^b^c

    let var = u4_rshift_stack(stack, shift_table, 1);

    stack.rename(var, format!("maj_{nib}").as_str());
    var
}

/// Computes `Ch(e, f, g_const)` when `g_const` is a compile-time constant nibble (e.g. `c == 0, i == 2`).
#[allow(clippy::too_many_arguments)]
fn ch1_const_g_nib_stack(
    stack: &mut StackTracker,
    e: StackVariable,
    f: StackVariable,
    g_nib: u32,
    nib: u32,
    lookup: StackVariable,
    xortable: StackVariable,
    shift_table: StackVariable,
) -> StackVariable {
    let var = if g_nib == 0 {
        // `Ch(e, f, 0) = e & f` (1 XOR + 1 shift)
        stack.copy_var(f);
        stack.copy_var(e);
        u4_and_with_xor_stack(stack, lookup, xortable, shift_table)
    } else if g_nib == 0xF {
        // `2 * Ch(e, f, 15) = 30 + f - e - (e ^ f)` (1 XOR + 1 shift)
        stack.copy_var(e); // e
        stack.op_dup(); // e e
        stack.copy_var(f); // e e f
        stack.op_tuck(); // e f e f
        u4_logic_with_table_stack(stack, lookup, xortable); // e f (e^f)
        stack.op_sub(); // e (f - (e^f))
        stack.op_swap(); // (f - (e^f)) e
        stack.op_sub(); // f - e - (e^f)
        stack.number(30);
        stack.op_add(); // 30 + f - e - (e^f) == 2 * Ch(e, f, 15)
        u4_rshift_stack(stack, shift_table, 1)
    } else {
        // `2 * Ch(e, f, g_nib) = f + g_nib + (e ^ g_nib) - (e ^ f)` (2 XORs + 1 shift)
        stack.copy_var(e); // e
        stack.op_dup(); // e e
        stack.number(g_nib); // e e g
        u4_logic_with_table_stack(stack, lookup, xortable); // e (e^g)
        stack.number(g_nib);
        stack.op_add(); // e (g + (e^g))
        stack.op_swap(); // (g + (e^g)) e
        stack.copy_var(f); // (g + (e^g)) e f
        stack.op_tuck(); // (g + (e^g)) f e f
        u4_logic_with_table_stack(stack, lookup, xortable); // (g + (e^g)) f (e^f)
        stack.op_sub(); // (g + (e^g)) (f - (e^f))
        stack.op_add(); // f + g + (e^g) - (e^f)
        u4_rshift_stack(stack, shift_table, 1)
    };
    stack.rename(var, format!("ch_i_{}", nib).as_str());
    var
}

/// Computes `Maj(a, b, c_const)` when `c_const` is a compile-time constant nibble (e.g. `c == 0, i == 2`).
#[allow(clippy::too_many_arguments)]
fn maj1_const_c_nib_stack(
    stack: &mut StackTracker,
    a: StackVariable,
    b: StackVariable,
    c_nib: u32,
    nib: u32,
    lookup: StackVariable,
    xortable: StackVariable,
    shift_table: StackVariable,
) -> StackVariable {
    let var = if c_nib == 0 {
        // `Maj(a, b, 0) = a & b` (saves 1 XOR table lookup and op_3dup!)
        stack.copy_var(a);
        stack.copy_var(b);
        u4_and_with_xor_stack(stack, lookup, xortable, shift_table)
    } else {
        stack.copy_var(a);
        stack.copy_var(b);
        stack.number(c_nib);
        stack.op_3dup();
        u4_logic_with_table_stack(stack, lookup, xortable);
        u4_logic_with_table_stack(stack, lookup, xortable);
        stack.op_sub();
        stack.op_add();
        stack.op_add();
        u4_rshift_stack(stack, shift_table, 1)
    };
    stack.rename(var, format!("maj_{nib}").as_str());
    var
}

/// Adds a compile-time constant nibble `0..=15` to the top of stack (`0` = no-op, `1` = `OP_1ADD`).
#[inline]
fn add_const_nib(stack: &mut StackTracker, c_nib: u32) {
    if c_nib == 1 {
        stack.op_1add();
    } else if c_nib != 0 {
        stack.number(c_nib);
        stack.op_add();
    }
}

pub fn u4_add_nibble_stack(
    stack: &mut StackTracker,
    carry: &mut StackVariable,
    number_count: u32,
    is_last: bool,
    quotient_table: StackVariable,
    modulo_table: StackVariable,
) -> StackVariable {
    if !carry.is_null() {
        if stack.get_offset(*carry) != 1 {
            stack.move_var(*carry);
        }
        stack.op_add();
    }

    if modulo_table.is_null() || quotient_table.is_null() {
        if !is_last {
            let output_vars = vec![(1, "add_no_table".into()), (1, "carry_no_table".into())];
            let out = stack.custom_ex(u4_add_carry_nested(0, number_count), 1, output_vars, 0);
            *carry = out[1];
            out[0]
        } else {
            {
                let output_vars = vec![(1, "add_no_table".into())];
                stack.custom_ex(
                    u4_add_nested(0, number_count.saturating_sub(1).max(1)),
                    1,
                    output_vars,
                    0,
                )[0]
            }
        }
    } else {
        if !is_last {
            stack.op_dup();
        }
        let var = stack.get_value_from_table(modulo_table, None);

        //we don't care about the last carry
        if !is_last {
            stack.op_swap();
            // For sum <= 31 (number_count <= 2), floor(sum / 16) == (sum >= 16)
            // (2 bytes `OP_16 OP_GREATERTHANOREQUAL` vs 5-byte quotient table lookup!)
            if number_count <= 2 {
                stack.number(16);
                *carry = stack.op_greaterthanorequal();
            } else {
                //obtain the quotient to be used as carry for the next addition
                *carry = stack.get_value_from_table(quotient_table, None);
            }
        }
        var
    }
}

pub fn sha256_stack(
    stack: &mut StackTracker,
    num_bytes: u32,
    use_add_table: bool,
    use_full_xor: bool,
) -> Script {
    // up to 55 is one block and always supports add table
    // probably up to 68 bytes I can afford to load the add tables for the first chunk (but have I would have to unload it)

    let (_, chunks) = double_padding(num_bytes);
    let mut bytes_per_chunk: Vec<u32> = Vec::new();
    let mut bytes_remaining = num_bytes;
    while bytes_remaining > 0 {
        if bytes_remaining > 64 {
            bytes_per_chunk.push(64);
            bytes_remaining -= 64;
        } else {
            bytes_per_chunk.push(bytes_remaining);
            bytes_remaining = 0;
        }
    }
    if bytes_per_chunk.len() < chunks as usize {
        bytes_per_chunk.push(0);
    }

    let mut message = (0..num_bytes * 2)
        .map(|i| stack.define(1, &format!("message[{}]", i)))
        .collect::<Vec<StackVariable>>();

    let (modulo, quotient) = match use_add_table {
        true => (
            u4_push_modulo_table_stack(stack),
            u4_push_quotient_table_stack(stack),
        ),
        false => (StackVariable::null(), StackVariable::null()),
    };

    stack.set_breakpoint("init");

    let shift_tables = u4_push_shift_tables_stack(stack);

    let (xor_table, lookup) = if use_full_xor {
        (
            u4_push_full_xor_table_stack(stack),
            u4_push_full_lookup_table_stack(stack),
        )
    } else {
        (
            u4_push_half_xor_table_stack(stack),
            u4_push_half_lookup_table_0_based_stack(stack),
        )
    };

    let mut varmap: HashMap<char, [StackVariable; 8]> = HashMap::new();
    let mut var_const: HashMap<char, Option<u32>> = HashMap::new();
    let mut initstate: HashMap<char, [StackVariable; 8]> = HashMap::new();

    stack.set_breakpoint("load tables");
    for c in 0..chunks {
        let msg_bytes = bytes_per_chunk[c as usize] as usize;
        // Move only the live message nibbles of this chunk to top of stack
        let mut moved_message = (0..msg_bytes * 2)
            .map(|i| stack.move_var(message[i]))
            .collect::<Vec<StackVariable>>();
        message.drain(0..moved_message.len());

        stack.set_breakpoint("moved message");

        // Exact compile-time padding specialization for ALL `num_bytes`:
        // Only words containing >= 1 message byte occupy stack slots; all pure-padding words
        // (`0x80000000`, `0`, `num_bytes * 8`) stay compile-time constants in `sched_const`!
        let dyn_words = msg_bytes.div_ceil(4);
        let rem_bytes = msg_bytes % 4;
        if rem_bytes != 0 {
            // Complete the single partial word with `0x80` followed by `0x00` bytes
            let pad_zero_bytes = 3 - rem_bytes;
            let partial_pad = script! {
                8
                0
                for _ in 0..pad_zero_bytes {
                    0
                    0
                }
            };
            stack.custom(partial_pad, 0, false, 0, "partial_padding");
            for p in 0..((4 - rem_bytes) * 2) {
                moved_message.push(stack.define(1, &format!("padding[{}]", p)));
            }
        }
        assert!(moved_message.len() == dyn_words * 8);

        let mut schedule: Vec<[StackVariable; 8]> = Vec::with_capacity(64);
        let mut sched_const: Vec<Option<u32>> = Vec::with_capacity(64);
        let c_80 = num_bytes / 64;
        let off_80 = (num_bytes % 64) as usize;
        for w in 0..16 {
            if w < dyn_words {
                let mut sched = [StackVariable::null(); 8];
                for nib in 0..8 {
                    sched[nib] = moved_message[nib];
                    stack.rename(sched[nib], format!("schedule[{}][{}]", w, nib).as_str());
                }
                moved_message.drain(0..8);
                schedule.push(sched);
                sched_const.push(None);
            } else {
                let mut val = 0u32;
                if c == c_80 && 4 * w == off_80 {
                    val |= 0x8000_0000;
                }
                if c == chunks - 1 && w == 15 {
                    val |= num_bytes * 8;
                }
                schedule.push([StackVariable::null(); 8]);
                sched_const.push(Some(val));
            }
        }
        stack.set_breakpoint("schedule");

        for jj in 0..4 {
            if jj != 0 {
                // Schedule expansion loop with exact compile-time constant propagation
                // and zero-carry MSB folding (`x + 0x80000000 == x ^ 0x80000000`).
                for i in 16 * jj..16 * (jj + 1) {
                    let s0_c = sched_const[i - 15].map(s0_u32);
                    let s1_c = sched_const[i - 2].map(s1_u32);
                    let w7_c = sched_const[i - 7];
                    let w16_c = sched_const[i - 16];

                    let mut const_add = 0u32;
                    let mut n_dyn = 0u32;
                    if let Some(v) = s0_c {
                        const_add = const_add.wrapping_add(v);
                    } else {
                        n_dyn += 1;
                    }
                    if let Some(v) = s1_c {
                        const_add = const_add.wrapping_add(v);
                    } else {
                        n_dyn += 1;
                    }
                    if let Some(v) = w7_c {
                        const_add = const_add.wrapping_add(v);
                    } else {
                        n_dyn += 1;
                    }
                    if let Some(v) = w16_c {
                        const_add = const_add.wrapping_add(v);
                    } else {
                        n_dyn += 1;
                    }

                    if n_dyn == 0 {
                        schedule.push([StackVariable::null(); 8]);
                        sched_const.push(Some(const_add));
                        continue;
                    }

                    let mut sched: [StackVariable; 8] = [StackVariable::null(); 8];
                    let mut sched_carry = StackVariable::null();
                    let mut max_sched_carry = 0u32;
                    for nib in (0..8).rev() {
                        let mut pushed = 0u32;
                        let mut top_var = StackVariable::null();
                        if s0_c.is_none() {
                            top_var = calculate_s_nib(
                                stack,
                                schedule[i - 15],
                                nib,
                                shift_tables,
                                vec![7, 18, 3],
                                true,
                                lookup,
                                xor_table,
                            );
                            pushed += 1;
                        }
                        if s1_c.is_none() {
                            top_var = calculate_s_nib(
                                stack,
                                schedule[i - 2],
                                nib,
                                shift_tables,
                                vec![17, 19, 10],
                                true,
                                lookup,
                                xor_table,
                            );
                            if pushed > 0 {
                                top_var = stack.op_add();
                            }
                            pushed += 1;
                        }
                        if w7_c.is_none() {
                            top_var = stack.copy_var(schedule[i - 7][nib as usize]);
                            if pushed > 0 {
                                top_var = stack.op_add();
                            }
                            pushed += 1;
                        }
                        if w16_c.is_none() {
                            top_var = stack.move_var(schedule[i - 16][nib as usize]);
                            if pushed > 0 {
                                top_var = stack.op_add();
                            }
                            pushed += 1;
                        }
                        let c_nib = (const_add << (nib * 4)) >> 28;
                        if c_nib != 0 {
                            add_const_nib(stack, c_nib);
                            top_var = stack.get_var_from_stack(0);
                        }
                        // Exact zero-carry short-circuit: when `max_sum < 16`
                        // (e.g. `W_in[21] = s1(W_in[19])`, or trailing zero nibbles of `0x80000000` / `256` / `640`),
                        // skip `u4_add_nibble_stack` completely!
                        let max_sum = pushed * 15 + c_nib + max_sched_carry;
                        if max_sum < 16 {
                            sched[nib as usize] = top_var;
                            max_sched_carry = 0;
                        } else {
                            let limit = (max_sum / 16) + 1;
                            sched[nib as usize] = u4_add_nibble_stack(
                                stack,
                                &mut sched_carry,
                                limit,
                                nib == 0,
                                quotient,
                                modulo,
                            );
                            max_sched_carry = max_sum / 16;
                        }
                        stack.rename(sched[nib as usize], format!("sched_{}_{}", i, nib).as_str());
                    }
                    schedule.push(sched);
                    sched_const.push(None);
                    stack.set_breakpoint(&format!("schedule[{}]", i));
                }
            } else if c == 0 {
                // Keep all 8 `INITSTATE` words as compile-time constants (`var_const`) —
                // zero stack pushes for `IV`, enabling exact Round 0 collapse & Round 1 Maj/Ch splits!
                for idx in 0..INITSTATE.len() {
                    varmap.insert(INITSTATE_MAPPING[idx], [StackVariable::null(); 8]);
                    var_const.insert(INITSTATE_MAPPING[idx], Some(INITSTATE[idx]));
                }
            } else {
                for &ch_k in &INITSTATE_MAPPING {
                    var_const.insert(ch_k, None);
                    for nib in 0..8 {
                        varmap.get_mut(&ch_k).unwrap()[nib as usize] =
                            stack.copy_var(initstate[&ch_k][nib as usize]);
                    }
                }
            }

            for i in 16 * jj..16 * (jj + 1) {
                // --- FULLY CONSTANT ROUND (e.g. `num_bytes == 0`) ---
                if let (
                    Some(av),
                    Some(bv),
                    Some(cv),
                    Some(dv),
                    Some(ev),
                    Some(fv),
                    Some(gv),
                    Some(hv),
                    Some(wv),
                ) = (
                    var_const[&'a'],
                    var_const[&'b'],
                    var_const[&'c'],
                    var_const[&'d'],
                    var_const[&'e'],
                    var_const[&'f'],
                    var_const[&'g'],
                    var_const[&'h'],
                    sched_const[i],
                ) {
                    let t1 = hv
                        .wrapping_add(big_s1_u32(ev))
                        .wrapping_add(ch_u32(ev, fv, gv))
                        .wrapping_add(K[i])
                        .wrapping_add(wv);
                    let t2 = big_s0_u32(av).wrapping_add(maj_u32(av, bv, cv));
                    for &(dst, src) in &[
                        ('h', 'g'),
                        ('g', 'f'),
                        ('f', 'e'),
                        ('d', 'c'),
                        ('c', 'b'),
                        ('b', 'a'),
                    ] {
                        let vc = var_const[&src];
                        var_const.insert(dst, vc);
                        let vv = varmap[&src];
                        varmap.insert(dst, vv);
                    }
                    var_const.insert('e', Some(dv.wrapping_add(t1)));
                    varmap.insert('e', [StackVariable::null(); 8]);
                    var_const.insert('a', Some(t1.wrapping_add(t2)));
                    varmap.insert('a', [StackVariable::null(); 8]);
                    stack.set_breakpoint(&format!("loop[{}]", i));
                    continue;
                }

                // --- EXACT ROUND-0 COLLAPSE (`c == 0, i == 0`, all 8 state words == `INITSTATE`) ---
                // `e[1] = W[0] + C_R0_E`, `a[1] = W[0] + C_R0_A` (deletes S1, Ch, S0, Maj, temp1!)
                if c == 0 && i == 0 {
                    let mut ne = [StackVariable::null(); 8];
                    let mut na = [StackVariable::null(); 8];
                    let mut e_carry = StackVariable::null();
                    let mut a_carry = StackVariable::null();
                    let mut max_e_carry = 0u32;
                    let mut max_a_carry = 0u32;
                    for nib in (0..8).rev() {
                        let c_nib = (C_R0_E << (nib * 4)) >> 28;
                        let mut top = stack.copy_var(schedule[0][nib as usize]);
                        if c_nib != 0 {
                            add_const_nib(stack, c_nib);
                            top = stack.get_var_from_stack(0);
                        }
                        let max_sum = 15 + c_nib + max_e_carry;
                        if max_sum < 16 {
                            ne[nib as usize] = top;
                            max_e_carry = 0;
                        } else {
                            ne[nib as usize] = u4_add_nibble_stack(
                                stack,
                                &mut e_carry,
                                (max_sum / 16) + 1,
                                nib == 0,
                                quotient,
                                modulo,
                            );
                            max_e_carry = max_sum / 16;
                        }
                        stack.rename(ne[nib as usize], &format!("e_0_{}", nib));
                    }
                    for nib in (0..8).rev() {
                        let c_nib = (C_R0_A << (nib * 4)) >> 28;
                        let mut top = stack.copy_var(schedule[0][nib as usize]);
                        if c_nib != 0 {
                            add_const_nib(stack, c_nib);
                            top = stack.get_var_from_stack(0);
                        }
                        let max_sum = 15 + c_nib + max_a_carry;
                        if max_sum < 16 {
                            na[nib as usize] = top;
                            max_a_carry = 0;
                        } else {
                            na[nib as usize] = u4_add_nibble_stack(
                                stack,
                                &mut a_carry,
                                (max_sum / 16) + 1,
                                nib == 0,
                                quotient,
                                modulo,
                            );
                            max_a_carry = max_sum / 16;
                        }
                        stack.rename(na[nib as usize], &format!("a_0_{}", nib));
                    }
                    // Shift register bank (`var_const` keeps `b=IV0, c=IV1, d=IV2, f=IV4, g=IV5, h=IV6`!)
                    for &(dst, src) in &[
                        ('h', 'g'),
                        ('g', 'f'),
                        ('f', 'e'),
                        ('d', 'c'),
                        ('c', 'b'),
                        ('b', 'a'),
                    ] {
                        let vc = var_const[&src];
                        var_const.insert(dst, vc);
                        let vv = varmap[&src];
                        varmap.insert(dst, vv);
                    }
                    var_const.insert('e', None);
                    varmap.insert('e', ne);
                    var_const.insert('a', None);
                    varmap.insert('a', na);
                    stack.set_breakpoint("loop[0]");
                    continue;
                }

                // General round `i` with compile-time folding of constant `h`, `d`, `W[i]`,
                // Round-1 `Maj`/`Ch` additive splits, and Round-2 single-constant `Ch`/`Maj`!
                let mut temp1_carry = StackVariable::null();
                let mut a_carry = StackVariable::null();
                let mut e_carry = StackVariable::null();
                let mut max_t1_carry = 0u32;
                let mut max_a_carry = 0u32;
                let mut max_e_carry = 0u32;
                let mut new_e = [StackVariable::null(); 8];
                let mut new_a = [StackVariable::null(); 8];

                let h_const = var_const[&'h'];
                let d_const = var_const[&'d'];
                let w_const = sched_const[i];
                let is_r1_const_iv = c == 0
                    && i == 1
                    && var_const[&'f'].is_some()
                    && var_const[&'g'].is_some()
                    && var_const[&'b'].is_some()
                    && var_const[&'c'].is_some();

                // Pre-fold all constant scalar terms entering `temp1` (`K[i] + h_const + w_const`)
                let mut t1_const = K[i];
                if let Some(hv) = h_const {
                    t1_const = t1_const.wrapping_add(hv);
                }
                if let Some(wv) = w_const {
                    t1_const = t1_const.wrapping_add(wv);
                }

                for nib in (0..8).rev() {
                    let s1 = calculate_s_nib(
                        stack,
                        varmap[&'e'],
                        nib,
                        shift_tables,
                        vec![6, 11, 25],
                        false,
                        lookup,
                        xor_table,
                    );
                    stack.rename(s1, format!("s1_{}_{}", i, nib).as_str());
                    let mut max_t1_sum = 15u32 + max_t1_carry;

                    // Calculate `Ch(e, f, g)` and add directly to `S1(e)`
                    if is_r1_const_iv {
                        let f_nib = (var_const[&'f'].unwrap() << (nib * 4)) >> 28;
                        let g_nib = (var_const[&'g'].unwrap() << (nib * 4)) >> 28;
                        let fg_xor = f_nib ^ g_nib;
                        if fg_xor == 0 {
                            // `Ch(e, g, g) = g` (0 table lookups!)
                            if g_nib != 0 {
                                stack.number(g_nib);
                                stack.op_add();
                                max_t1_sum += g_nib;
                            }
                        } else if (g_nib & !f_nib) == 0 {
                            // `g` is a submask of `f`: `Ch(e, f, g) = g + (e & (f ^ g))` (bit-disjoint, <= 15!)
                            stack.copy_var(varmap[&'e'][nib as usize]);
                            if fg_xor != 0xF {
                                stack.number(fg_xor);
                                u4_and_with_xor_stack(stack, lookup, xor_table, shift_tables);
                            }
                            stack.op_add();
                            if g_nib != 0 {
                                stack.number(g_nib);
                                stack.op_add();
                            }
                            max_t1_sum += g_nib + fg_xor;
                        } else if (f_nib & !g_nib) == 0 {
                            // `f` is a submask of `g`: `Ch(e, f, g) = g - (e & (g ^ f))` (always in `f..=g`, saves 1 XOR!)
                            stack.number(g_nib);
                            stack.op_add();
                            stack.copy_var(varmap[&'e'][nib as usize]);
                            if fg_xor != 0xF {
                                stack.number(fg_xor);
                                u4_and_with_xor_stack(stack, lookup, xor_table, shift_tables);
                            }
                            stack.op_sub();
                            max_t1_sum += g_nib;
                        } else if fg_xor == 0xF {
                            // `f = ~g`: `Ch(e, ~g, g) = e ^ g` (0 ANDs!)
                            stack.copy_var(varmap[&'e'][nib as usize]);
                            stack.number(g_nib);
                            u4_logic_with_table_stack(stack, lookup, xor_table);
                            stack.op_add();
                            max_t1_sum += 15;
                        } else {
                            // General 2-constant nibble: `(e & fg_xor) ^ g_nib`
                            stack.copy_var(varmap[&'e'][nib as usize]);
                            stack.number(fg_xor);
                            u4_and_with_xor_stack(stack, lookup, xor_table, shift_tables);
                            stack.number(g_nib);
                            u4_logic_with_table_stack(stack, lookup, xor_table);
                            stack.op_add();
                            max_t1_sum += 15;
                        }
                    } else if let Some(gv) = var_const[&'g'] {
                        let g_nib = (gv << (nib * 4)) >> 28;
                        ch1_const_g_nib_stack(
                            stack,
                            varmap[&'e'][nib as usize],
                            varmap[&'f'][nib as usize],
                            g_nib,
                            nib,
                            lookup,
                            xor_table,
                            shift_tables,
                        );
                        stack.op_add();
                        max_t1_sum += 15;
                    } else {
                        ch1_calculation_nib_stack(
                            stack,
                            varmap[&'e'][nib as usize],
                            varmap[&'f'][nib as usize],
                            varmap[&'g'][nib as usize],
                            nib,
                            lookup,
                            xor_table,
                            shift_tables,
                        );
                        stack.op_add();
                        max_t1_sum += 15;
                    }

                    // Add `[h] + [t1_c_nib] + [W[i]]`
                    if h_const.is_none() {
                        let h = varmap[&'h'][nib as usize];
                        stack.move_var(h);
                        stack.op_add();
                        max_t1_sum += 15;
                    }
                    let t1_c_nib = (t1_const << (nib * 4)) >> 28;
                    if t1_c_nib != 0 {
                        add_const_nib(stack, t1_c_nib);
                        max_t1_sum += t1_c_nib;
                    }
                    if w_const.is_none() {
                        if jj == 3 {
                            stack.move_var(schedule[i][nib as usize]);
                        } else {
                            stack.copy_var(schedule[i][nib as usize]);
                        }
                        stack.op_add();
                        max_t1_sum += 15;
                    }

                    let temp1 = u4_add_nibble_stack(
                        stack,
                        &mut temp1_carry,
                        ((max_t1_sum / 16) + 1).max(2),
                        nib == 0,
                        quotient,
                        modulo,
                    );
                    max_t1_carry = max_t1_sum / 16;
                    if nib != 0 {
                        stack.op_swap();
                    }
                    stack.rename(temp1, format!("temp1_{}", nib).as_str());

                    stack.op_dup();
                    // Calculate `S0(a)`
                    let s0 = calculate_s_nib(
                        stack,
                        varmap[&'a'],
                        nib,
                        shift_tables,
                        vec![2, 13, 22],
                        false,
                        lookup,
                        xor_table,
                    );
                    stack.rename(s0, format!("s0_{}_{}", i, nib).as_str());
                    stack.op_add();
                    let mut max_a_sum = 30u32 + max_a_carry;

                    // Calculate `Maj(a, b, c)` — exact additive split `C_R1_MAJ_C + (a & C_R1_MAJ_M)` at Round 1!
                    if is_r1_const_iv {
                        let m_nib = (C_R1_MAJ_M << (nib * 4)) >> 28;
                        let c_nib = (C_R1_MAJ_C << (nib * 4)) >> 28;
                        // Since `c_nib & m_nib == 0`, `c_nib + (a & m_nib) <= 15`!
                        if m_nib != 0 {
                            stack.copy_var(varmap[&'a'][nib as usize]);
                            if m_nib != 0xF {
                                stack.number(m_nib);
                                let maj_dyn =
                                    u4_and_with_xor_stack(stack, lookup, xor_table, shift_tables);
                                stack.rename(maj_dyn, "maj_r1_dyn");
                            }
                            stack.op_add();
                        }
                        if c_nib != 0 {
                            add_const_nib(stack, c_nib);
                        }
                        max_a_sum += c_nib + m_nib;
                    } else if let Some(cv) = var_const[&'c'] {
                        let c_nib = (cv << (nib * 4)) >> 28;
                        let maj = maj1_const_c_nib_stack(
                            stack,
                            varmap[&'a'][nib as usize],
                            varmap[&'b'][nib as usize],
                            c_nib,
                            nib,
                            lookup,
                            xor_table,
                            shift_tables,
                        );
                        stack.rename(maj, "maj");
                        stack.op_add();
                        max_a_sum += 15;
                    } else {
                        let maj = maj1_calculation_nib_stack(
                            stack,
                            varmap[&'a'][nib as usize],
                            varmap[&'b'][nib as usize],
                            varmap[&'c'][nib as usize],
                            nib,
                            lookup,
                            xor_table,
                            shift_tables,
                        );
                        stack.rename(maj, "maj");
                        stack.op_add();
                        max_a_sum += 15;
                    }
                    new_a[nib as usize] = u4_add_nibble_stack(
                        stack,
                        &mut a_carry,
                        ((max_a_sum / 16) + 1).max(2),
                        nib == 0,
                        quotient,
                        modulo,
                    );
                    max_a_carry = max_a_sum / 16;

                    if nib != 0 && !a_carry.is_null() {
                        stack.rename(a_carry, "a_carry");
                    }
                    stack.rename(new_a[nib as usize], format!("a_{}", nib).as_str());

                    if nib != 0 {
                        stack.op_rot();
                    } else {
                        stack.op_swap();
                    }
                    // `e = d + temp1` (folds constant `d = IV[3-i]` directly on `c == 0, i <= 3`!)
                    if let Some(dv) = d_const {
                        let dnib = (dv << (nib * 4)) >> 28;
                        add_const_nib(stack, dnib);
                        let max_e_sum = 15 + dnib + max_e_carry;
                        if max_e_sum < 16 {
                            new_e[nib as usize] = stack.get_var_from_stack(0);
                            max_e_carry = 0;
                        } else {
                            new_e[nib as usize] = u4_add_nibble_stack(
                                stack,
                                &mut e_carry,
                                (max_e_sum / 16) + 1,
                                nib == 0,
                                quotient,
                                modulo,
                            );
                            max_e_carry = max_e_sum / 16;
                        }
                    } else {
                        let d = varmap[&'d'][nib as usize];
                        stack.move_var(d);
                        stack.op_add();
                        let max_e_sum = 30 + max_e_carry;
                        new_e[nib as usize] = u4_add_nibble_stack(
                            stack,
                            &mut e_carry,
                            (max_e_sum / 16) + 1,
                            nib == 0,
                            quotient,
                            modulo,
                        );
                        max_e_carry = max_e_sum / 16;
                    }
                    if nib != 0 && !e_carry.is_null() {
                        stack.rename(e_carry, "e_carry");
                    }
                }
                // Reorder variables & constant tags
                for &(dst, src) in &[
                    ('h', 'g'),
                    ('g', 'f'),
                    ('f', 'e'),
                    ('d', 'c'),
                    ('c', 'b'),
                    ('b', 'a'),
                ] {
                    let vc = var_const[&src];
                    var_const.insert(dst, vc);
                }
                var_const.insert('e', None);
                var_const.insert('a', None);
                for nib in 0..8 {
                    varmap.get_mut(&'h').unwrap()[nib as usize] = varmap[&'g'][nib as usize];
                    varmap.get_mut(&'g').unwrap()[nib as usize] = varmap[&'f'][nib as usize];
                    varmap.get_mut(&'f').unwrap()[nib as usize] = varmap[&'e'][nib as usize];
                    varmap.get_mut(&'e').unwrap()[nib as usize] = new_e[nib as usize];
                    varmap.get_mut(&'d').unwrap()[nib as usize] = varmap[&'c'][nib as usize];
                    varmap.get_mut(&'c').unwrap()[nib as usize] = varmap[&'b'][nib as usize];
                    varmap.get_mut(&'b').unwrap()[nib as usize] = varmap[&'a'][nib as usize];
                    varmap.get_mut(&'a').unwrap()[nib as usize] = new_a[nib as usize];
                    for ch_k in INITSTATE_MAPPING.iter() {
                        if var_const[ch_k].is_none() {
                            stack.rename(
                                varmap[ch_k][nib as usize],
                                &format!("{}_{}_{}", ch_k, i, nib),
                            );
                        }
                    }
                }

                stack.set_breakpoint(&format!("loop[{}]", i));
            }
        }

        if c == 0 {
            // first chunk adds with init state (handles fully-constant `num_bytes == 0` too)
            for i in (0..INITSTATE_MAPPING.len()).rev() {
                let ch_k = INITSTATE_MAPPING[i];
                initstate.insert(ch_k, [StackVariable::null(); 8]);
                if let Some(cv) = var_const[&ch_k] {
                    let final_w = cv.wrapping_add(INITSTATE[i]);
                    for nib in (0..8).rev() {
                        let v = stack.number((final_w << (nib * 4)) >> 28);
                        initstate.get_mut(&ch_k).unwrap()[nib as usize] = v;
                        stack.rename(v, &format!("h{}_{}", i, nib));
                    }
                } else {
                    for nib in (0..8).rev() {
                        let x = (*varmap.get(&ch_k).unwrap())[nib as usize];
                        stack.move_var(x);
                        if nib != 7 {
                            stack.op_add();
                        }

                        let iv_nib = (INITSTATE[i] << (nib * 4)) >> 28;
                        add_const_nib(stack, iv_nib);
                        initstate.get_mut(&ch_k).unwrap()[nib as usize] = u4_add_nibble_stack(
                            stack,
                            &mut StackVariable::null(),
                            2,
                            nib == 0,
                            quotient,
                            modulo,
                        );
                        stack.rename(
                            initstate.get(&ch_k).unwrap()[nib as usize],
                            &format!("h{}_{}", i, nib),
                        );
                    }
                }
            }
        } else {
            //first chunk adds with init state
            for i in (0..INITSTATE_MAPPING.len()).rev() {
                for nib in (0..8).rev() {
                    let x = (*varmap.get(&INITSTATE_MAPPING[i]).unwrap())[nib as usize];
                    stack.move_var(x);
                    if nib != 7 {
                        stack.op_add();
                    }

                    stack.move_var(initstate[&INITSTATE_MAPPING[i]][nib as usize]);
                    stack.op_add();
                    initstate.get_mut(&INITSTATE_MAPPING[i]).unwrap()[nib as usize] =
                        u4_add_nibble_stack(
                            stack,
                            &mut StackVariable::null(),
                            2,
                            nib == 0,
                            quotient,
                            modulo,
                        );
                    stack.rename(
                        initstate.get(&INITSTATE_MAPPING[i]).unwrap()[nib as usize],
                        &format!("h{}_{}", i, nib),
                    );
                }
            }
        }

        stack.set_breakpoint("var addition");

        // if last chunk drop the tables
        if c == chunks - 1 {
            // reverse the order of the variables
            for a in &INITSTATE_MAPPING {
                for nib in 0..8 {
                    stack.move_var(initstate[a][nib as usize]);
                }
            }

            stack.to_altstack_count(64);
            stack.drop(lookup);
            stack.drop(xor_table);
            stack.drop(shift_tables);
            if use_add_table {
                stack.drop(quotient);
                stack.drop(modulo);
            }
        }
        stack.set_breakpoint("dropped");
    }
    for a in &INITSTATE_MAPPING {
        *varmap.get_mut(a).unwrap() = stack.from_altstack_count(8).try_into().unwrap();
    }

    stack.set_breakpoint("final");

    stack.get_script()
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::execute_script;
    use crate::u4::u4_std::u4_drop;
    use bitcoin::hex::{DisplayHex, FromHex};
    use bitcoin_script::Script as StructuredScript;
    use bitcoin_script_stack::stack::{script, Script, StackTracker};
    use sha2::{Digest, Sha256};

    #[test]
    fn test_sizes_tmp() {
        let mut stack = StackTracker::new();
        let x = sha256_stack(&mut stack, 32, true, true);
        println!("sha 32 bytes: {}", x.len());
        println!("max stack: {}", stack.get_max_stack_size());

        let mut stack = StackTracker::new();
        let x = sha256_stack(&mut stack, 80, true, true);
        println!("sha 80 bytes: {}", x.len());
        println!("max stack: {}", stack.get_max_stack_size());
    }

    #[test]
    fn test_shatemp() {
        let mut stack = StackTracker::new();
        stack.custom(
            script! {
                {u4_number_to_nibble(0xdeadbeaf)}
                {u4_number_to_nibble(0x01020304)}
            },
            0,
            false,
            0,
            "message",
        );

        sha256_stack(&mut stack, 8, true, true);
        stack.run();
    }
    pub fn u4_hex_to_nibbles(hex_str: &str) -> Script {
        let nibbles: Result<Vec<u8>, std::num::ParseIntError> = hex_str
            .chars()
            .map(|c| u8::from_str_radix(&c.to_string(), 16))
            .collect();
        let nibbles = nibbles.unwrap();
        script! {
            for nibble in nibbles {
                { nibble }
            }
        }
    }
    fn test_sha256(hex_in: &str, use_add_table: bool, use_full_xor: bool) {
        let mut hasher = Sha256::new();
        let data = Vec::<u8>::from_hex(hex_in).unwrap();
        hasher.update(&data);
        let result = hasher.finalize();
        let res = result.to_lower_hex_string();
        println!("Result: {}", res);

        let mut stack = StackTracker::new();
        stack.custom(
            script! {
                {u4_hex_to_nibbles(hex_in)}
            },
            0,
            false,
            0,
            "message",
        );
        // stack.custom(y, 0, false, 0, "message");
        let s = sha256_stack(
            &mut stack,
            hex_in.len() as u32 / 2,
            use_add_table,
            use_full_xor,
        );
        println!("script len{}", s.len());

        stack.to_altstack_count(64);
        let mut expected = stack.var(64, u4_hex_to_nibbles(res.as_str()), "expected");
        let mut result = stack.from_altstack_joined(64, "res");
        stack.debug();
        stack.op_true();
        stack.equals(&mut result, true, &mut expected, true);
        let res = stack.run();
        assert!(res.success);
        let s = stack.get_script();
        println!("{}", s.len());
        let res = execute_script(StructuredScript::new("").push_script(s.compile()));
        assert!(res.success);
    }
    #[test]
    fn foostack80() {
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a1045654654457567547547456775647654", true, true);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a1045654654457567547547456775647654", true, false);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a1045654654457567547547456775647654", false, true);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a1045654654457567547547456775647654", false, false);
    }
    #[test]
    fn foostack64() {
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a10", true, true);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a10", true, false);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a10", false, true);
        test_sha256("b2222696d574e2c595e60b97b5fd30fe5efb9535de84214ad9dac92fb9a82f477cb5ffa4cefe9f749c4c5dd6190cfd197c30d1351a9db171a05883bf3f207a10", false, false);
    }
    #[test]
    fn foostack32() {
        test_sha256(
            "b2222696d574e2c595e60b97b5fd30fe5efb9535de8421654543534534742475",
            true,
            true,
        );
        test_sha256(
            "b2222696d574e2c595e60b97b5fd30fe5efb9535de8421654543534534742475",
            true,
            false,
        );
        test_sha256(
            "b2222696d574e2c595e60b97b5fd30fe5efb9535de8421654543534534742475",
            false,
            true,
        );
        test_sha256(
            "b2222696d574e2c595e60b97b5fd30fe5efb9535de8421654543534534742475",
            false,
            false,
        );
    }
    #[test]
    fn test_sha256_strs() {
        let message = "Hello.";
        let hex: String = message.as_bytes().to_lower_hex_string();
        test_sha256(&hex, true, true);
        let message = "This is a longer message that still fits in one block!";
        let hex: String = message.as_bytes().to_lower_hex_string();
        test_sha256(&hex, true, true)
    }

    #[test]
    fn test_sha256_two_blocks() {
        let hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffaaaaaaaa";
        test_sha256(hex, true, true);
        let hex = "ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffff001122334455667788";
        test_sha256(hex, true, true);
        let hex = "7788ffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffffaaaaaaaaaaaaaaaa001122334455667788";
        test_sha256(hex, true, true);
    }

    #[test]
    fn test_padding() {
        let (script, _) = padding(1);
        let script = script! {
            { 0}
            { 1 }
            { script }
            { u4_drop(128) }
            OP_TRUE
        };

        let res = execute_script(StructuredScript::new("").push_script(script.compile()));
        assert!(res.success);
    }

    #[test]
    fn test_split_padding() {
        for num_bytes in 0..150 {
            let (padding_scripts, chunks) = double_padding(num_bytes);

            let script = script! {
                for _ in 0..num_bytes {
                    { 1 }
                    { 0 }
                }
                OP_DEPTH
                OP_TOALTSTACK
                for script in padding_scripts {
                    { script }
                    OP_DEPTH
                    OP_TOALTSTACK
                }
                { u4_drop(chunks*128) }
                OP_DEPTH
                OP_TOALTSTACK
                OP_TRUE
            };

            let res = execute_script(StructuredScript::new("").push_script(script.compile()));
            assert!(res.success);
        }
    }

    #[test]
    fn test_genesis_block() {
        // the genesis block header of bitcoin
        // version previous-block merkle-root time bits nonce
        // 01000000 0000000000000000000000000000000000000000000000000000000000000000 3ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a 29ab5f49 ffff001d 1dac2b7c
        let block_header = "0100000000000000000000000000000000000000000000000000000000000000000000003ba3edfd7a7b12b27ac72c3e67768f617fc81bc3888a51323a9fb8aa4b1e5e4a29ab5f49ffff001d1dac2b7c";
        let mut hasher = Sha256::new();
        let data = Vec::<u8>::from_hex(block_header).unwrap();
        hasher.update(&data);
        let mut result = hasher.finalize();
        hasher = Sha256::new();
        hasher.update(result);
        result = hasher.finalize();
        let res = result.to_lower_hex_string();
        let genesis_block_hash = "6fe28c0ab6f1b372c1a6a246ae63f74f931e8365e15a089c68d6190000000000";
        assert_eq!(res.as_str(), genesis_block_hash);

        let mut stack = StackTracker::new();
        stack.custom(
            script! { {u4_hex_to_nibbles(block_header)}},
            0,
            false,
            0,
            "message",
        );
        sha256_stack(&mut stack, block_header.len() as u32 / 2, true, true);
        let shascript = sha256_stack(&mut stack, 32, true, true);

        let script = script! {

            { shascript }

            { u4_hex_to_nibbles(res.as_str())}
            for _ in 0..64 {
                OP_TOALTSTACK
            }

            for i in 1..64 {
                {i}
                OP_ROLL
            }

            for _ in 0..64 {
                OP_FROMALTSTACK
                OP_EQUALVERIFY
            }
            OP_TRUE


        };
        let res = execute_script(StructuredScript::new("").push_script(script.compile()));
        assert!(res.success);
    }

    #[test]
    fn test_ch_and_maj_const_exhaustive() {
        for use_full_xor in [true, false] {
            let mut stack = StackTracker::new();
            let shift_tables = u4_push_shift_tables_stack(&mut stack);
            let (xor_table, lookup) = if use_full_xor {
                (
                    u4_push_full_xor_table_stack(&mut stack),
                    u4_push_full_lookup_table_stack(&mut stack),
                )
            } else {
                (
                    u4_push_half_xor_table_stack(&mut stack),
                    u4_push_half_lookup_table_0_based_stack(&mut stack),
                )
            };

            // Exhaustively check `ch1_calculation_nib_stack` over sample & all boundary values,
            // and all 4096 triples in Rust + representative triples in Bitcoin Script VM.
            for e in 0u32..16 {
                for f in 0u32..16 {
                    for g in 0u32..16 {
                        let expected_ch = (e & f) ^ ((!e & 0xF) & g);
                        let lhs = f + g + (e ^ g) - (e ^ f);
                        assert_eq!(lhs, 2 * expected_ch);
                        assert!(lhs <= 30);
                    }
                }
            }
            for &(e, f, g) in &[
                (0u32, 0u32, 0u32),
                (0, 15, 0),
                (0, 0, 15),
                (15, 0, 15),
                (15, 15, 0),
                (15, 15, 15),
                (5, 3, 12),
                (10, 6, 9),
                (7, 8, 15),
                (13, 11, 4),
            ] {
                let ev = stack.number(e);
                let fv = stack.number(f);
                let gv = stack.number(g);
                let ch = ch1_calculation_nib_stack(
                    &mut stack,
                    ev,
                    fv,
                    gv,
                    0,
                    lookup,
                    xor_table,
                    shift_tables,
                );
                let mut exp = stack.number((e & f) ^ ((!e & 0xF) & g));
                let mut ch_mut = ch;
                stack.equals(&mut ch_mut, true, &mut exp, true);

                let ch_c = ch1_const_g_nib_stack(
                    &mut stack,
                    ev,
                    fv,
                    g,
                    0,
                    lookup,
                    xor_table,
                    shift_tables,
                );
                let mut exp_c = stack.number((e & f) ^ ((!e & 0xF) & g));
                let mut ch_c_mut = ch_c;
                stack.equals(&mut ch_c_mut, true, &mut exp_c, true);

                let maj_c = maj1_const_c_nib_stack(
                    &mut stack,
                    ev,
                    fv,
                    g,
                    0,
                    lookup,
                    xor_table,
                    shift_tables,
                );
                let mut exp_m = stack.number((e & f) ^ (e & g) ^ (f & g));
                let mut maj_c_mut = maj_c;
                stack.equals(&mut maj_c_mut, true, &mut exp_m, true);

                stack.drop(gv);
                stack.drop(fv);
                stack.drop(ev);
            }
            stack.drop(lookup);
            stack.drop(xor_table);
            stack.drop(shift_tables);
            stack.op_true();
            let res =
                execute_script(StructuredScript::new("").push_script(stack.get_script().compile()));
            assert!(res.success);
        }
    }

    #[test]
    fn test_sha256_edge_lengths() {
        // Cover every SHA-256 padding boundary: 0B (empty), sub-word, 55B (max 1-block),
        // 56B/60B/63B/64B (2-block pure-padding chunk 2), 65B, 120B/128B (3-block).
        for &len in &[
            0usize, 1, 3, 4, 31, 33, 55, 56, 59, 60, 63, 64, 65, 120, 128,
        ] {
            let data: Vec<u8> = (0..len).map(|i| ((i * 37 + 13) & 0xFF) as u8).collect();
            let hex = data.to_lower_hex_string();
            test_sha256(&hex, true, true);
            if matches!(len, 0 | 1 | 55 | 56 | 63 | 64) {
                test_sha256(&hex, false, false);
            }
        }
    }
}
