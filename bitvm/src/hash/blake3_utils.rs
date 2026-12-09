use crate::u4::{u4_add_stack::*, u4_logic_stack::*, u4_shift_stack::*};
pub use bitcoin_script::builder::StructuredScript as Script;
use bitcoin_script_stack::stack::{StackTracker, StackVariable};
use std::collections::HashMap;

// Blake3 paper: https://github.com/BLAKE3-team/BLAKE3-specs/blob/master/blake3.pdf
// Reference Implementation: https://github.com/BLAKE3-team/BLAKE3/blob/master/reference_impl/reference_impl.rs
// Each u32 is represented as 8 u4's (MSB nibble 0 .. LSB nibble 7), function and variable names generally follow the reference implementation

/// Starting constants, same notation as the papers
const IV: [u32; 8] = [
    0x6A09E667, 0xBB67AE85, 0x3C6EF372, 0xA54FF53A, 0x510E527F, 0x9B05688C, 0x1F83D9AB, 0x5BE0CD19,
];

/// Permutation order for the message words after each blake3 round, from Table 2 in the paper
const MSG_PERMUTATION: [u8; 16] = [2, 6, 3, 10, 7, 0, 4, 13, 1, 11, 12, 5, 9, 14, 15, 8];

/// A 32-bit BLAKE3 word that is either a runtime stack variable (8 u4 nibbles)
/// or a known compile-time constant (folded away with zero stack pushes).
#[derive(Clone, Copy, Debug)]
pub(crate) enum WordVal {
    Var(StackVariable),
    Const(u32),
}

#[inline]
fn nibble_be(v: u32, idx: u8) -> u32 {
    (v >> (28 - 4 * idx)) & 0xF
}

/// For BLAKE3, modulo, quotient, shift, and xor tables are used.
#[derive(Clone, Debug, Copy)]
pub(crate) struct TablesVars {
    modulo: StackVariable,
    quotient: StackVariable,
    shift_tables: StackVariable,
    xor_table: StackVariable,
    depth_lookup: StackVariable,
    use_full_tables: bool,
}

impl TablesVars {
    pub(crate) fn new(stack: &mut StackTracker, use_full_tables: bool) -> Self {
        let depth_lookup = if !use_full_tables {
            u4_push_from_depth_half_lookup(stack, -18)
        } else {
            u4_push_from_depth_full_lookup(stack, -17)
        };
        let xor_table = if !use_full_tables {
            u4_push_half_xor_table_stack(stack)
        } else {
            u4_push_full_xor_table_stack(stack)
        };
        let shift_tables = u4_push_shift_for_blake(stack);
        let modulo = u4_push_modulo_for_blake(stack);
        let quotient = u4_push_quotient_for_blake(stack);
        TablesVars {
            modulo,
            quotient,
            shift_tables,
            xor_table,
            depth_lookup,
            use_full_tables,
        }
    }

    pub(crate) fn drop(&self, stack: &mut StackTracker) {
        stack.drop(self.quotient);
        stack.drop(self.modulo);
        stack.drop(self.shift_tables);
        stack.drop(self.xor_table);
        stack.drop(self.depth_lookup);
    }
}

/// XORs a runtime nibble (moved or copied from `v`) with a compile-time constant nibble `k` (0..=15).
fn xor_nibble_with_const(
    stack: &mut StackTracker,
    var: &mut StackVariable,
    nibble_idx: u8,
    consume: bool,
    k: u32,
    tables: &TablesVars,
) -> StackVariable {
    let mut push_var = |s: &mut StackTracker| {
        if consume {
            s.move_var_sub_n(var, nibble_idx as u32)
        } else {
            s.copy_var_sub_n(*var, nibble_idx as u32)
        }
    };
    match k {
        0 => push_var(stack),
        15 => {
            stack.number(15);
            push_var(stack);
            stack.op_sub()
        }
        _ if tables.use_full_tables => {
            push_var(stack);
            stack.get_value_from_table(tables.xor_table, Some(16 * k))
        }
        _ => {
            stack.op_depth();
            stack.op_dup();
            stack.number(k);
            push_var(stack);
            stack.op_2dup();
            stack.op_min();
            stack.to_altstack();
            stack.op_max();
            stack.op_sub();
            stack.op_1sub();
            stack.op_pick();
            stack.op_add();
            stack.from_altstack();
            stack.op_sub();
            stack.op_pick()
        }
    }
}

/// Calculates bitwise XOR of two runtime nibbles: consumes `nibble_x` of `x` and copies `nibble_y` of `y`.
fn xor_2_nibbles(
    stack: &mut StackTracker,
    x: &mut StackVariable,
    y: StackVariable,
    nibble_x: u8,
    nibble_y: u8,
    use_full_tables: bool,
) -> StackVariable {
    if !use_full_tables {
        stack.op_depth();
        stack.op_dup();
        stack.copy_var_sub_n(y, nibble_y as u32);
        stack.move_var_sub_n(x, nibble_x as u32);
        stack.op_2dup();
        stack.op_min();
        stack.to_altstack();
        stack.op_max();
        stack.op_sub();
        stack.op_1sub();
        stack.op_pick();
        stack.op_add();
        stack.from_altstack();
        stack.op_sub();
        stack.op_pick()
    } else {
        stack.op_depth();
        stack.op_dup();
        stack.copy_var_sub_n(y, nibble_y as u32);
        stack.op_sub();
        stack.op_pick();
        stack.op_add();
        stack.move_var_sub_n(x, nibble_x as u32);
        stack.op_add();
        stack.op_pick()
    }
}

/// Calculates bitwise XOR of two runtime nibbles, consuming nibble 0 of BOTH `x` and `y`.
fn xor_2_nibbles_consume_both(
    stack: &mut StackTracker,
    x: &mut StackVariable,
    y: &mut StackVariable,
    use_full_tables: bool,
) -> StackVariable {
    if !use_full_tables {
        stack.op_depth();
        stack.op_1sub();
        stack.op_dup();
        stack.move_var_sub_n(y, 0);
        stack.move_var_sub_n(x, 0);
        stack.op_2dup();
        stack.op_min();
        stack.to_altstack();
        stack.op_max();
        stack.op_sub();
        stack.op_1sub();
        stack.op_pick();
        stack.op_add();
        stack.from_altstack();
        stack.op_sub();
        stack.op_pick()
    } else {
        stack.op_depth();
        stack.op_1sub();
        stack.op_dup();
        stack.move_var_sub_n(y, 0);
        stack.op_sub();
        stack.op_pick();
        stack.op_add();
        stack.move_var_sub_n(x, 0);
        stack.op_add();
        stack.op_pick()
    }
}

/// Calculates `(x ^ y).rotate_right(rotation)` where `rotation` is a multiple of 4.
/// Consumes `x` and leaves `y` on the stack.
fn xor_and_rotate_right_by_multiple_of_4(
    stack: &mut StackTracker,
    var_map: &mut HashMap<u8, WordVal>,
    x_idx: u8,
    y_idx: u8,
    rotation: u8,
    tables: &TablesVars,
) -> WordVal {
    let pos_shift = 8 - rotation / 4;
    let y_val = var_map[&y_idx];
    let x_val = var_map[&x_idx];

    match (x_val, y_val) {
        (WordVal::Const(cx), WordVal::Const(cy)) => {
            WordVal::Const((cx ^ cy).rotate_right(rotation as u32))
        }
        (WordVal::Const(cx), WordVal::Var(mut vy)) => {
            for i in pos_shift..(pos_shift + 8) {
                let n = i % 8;
                let k = nibble_be(cx, n);
                xor_nibble_with_const(stack, &mut vy, n, false, k, tables);
            }
            WordVal::Var(stack.join_count(&mut stack.get_var_from_stack(7), 7))
        }
        (WordVal::Var(_), WordVal::Const(cy)) => {
            let WordVal::Var(vx) = var_map.get_mut(&x_idx).unwrap() else {
                unreachable!()
            };
            for i in pos_shift..(pos_shift + 8) {
                let n = i % 8;
                let z = if i < 8 { pos_shift } else { 0 };
                let k = nibble_be(cy, n);
                xor_nibble_with_const(stack, vx, z, true, k, tables);
            }
            WordVal::Var(stack.join_count(&mut stack.get_var_from_stack(7), 7))
        }
        (WordVal::Var(_), WordVal::Var(vy)) => {
            let WordVal::Var(vx) = var_map.get_mut(&x_idx).unwrap() else {
                unreachable!()
            };
            for i in pos_shift..(pos_shift + 8) {
                let n = i % 8;
                let z = if i < 8 { pos_shift } else { 0 };
                xor_2_nibbles(stack, vx, vy, z, n, tables.use_full_tables);
            }
            WordVal::Var(stack.join_count(&mut stack.get_var_from_stack(7), 7))
        }
    }
}

/// Calculates `(x ^ y).rotate_right(7)`. Consumes `x` and leaves `y` on the stack.
fn xor_and_rotate_right_by_7(
    stack: &mut StackTracker,
    var_map: &mut HashMap<u8, WordVal>,
    x_idx: u8,
    y_idx: u8,
    tables: &TablesVars,
) -> WordVal {
    // z = x ^ y = z0 z1 z2 z3 z4 z5 z6 z7
    // w = rrot7(z) = ((z6, z7) >> 3), ((z7, z0) >> 3), ..., ((z5, z6) >> 3)
    let y_val = var_map[&y_idx];
    let x_val = var_map[&x_idx];

    match (x_val, y_val) {
        (WordVal::Const(cx), WordVal::Const(cy)) => WordVal::Const((cx ^ cy).rotate_right(7)),
        (WordVal::Const(cx), WordVal::Var(mut vy)) => {
            let z6 = xor_nibble_with_const(stack, &mut vy, 6, false, nibble_be(cx, 6), tables);
            stack.rename(z6, "z6");
            stack.copy_var(z6);
            stack.to_altstack();

            let z7 = xor_nibble_with_const(stack, &mut vy, 7, false, nibble_be(cx, 7), tables);
            stack.rename(z7, "z7");
            stack.copy_var(z7);
            stack.to_altstack();

            let mut w0 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w0, "w0");

            for i in 0..6 {
                stack.from_altstack();
                let r0 = xor_nibble_with_const(stack, &mut vy, i, false, nibble_be(cx, i), tables);
                stack.rename(r0, &format!("z{}", i));
                stack.copy_var(r0);
                stack.to_altstack();
                let w1 = u4_2_nib_shift_blake(stack, tables.shift_tables);
                stack.rename(w1, &format!("w{}", i + 1));
            }

            stack.from_altstack();
            stack.from_altstack();
            let w7 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w7, "w7");

            WordVal::Var(stack.join_count(&mut w0, 7))
        }
        (WordVal::Var(_), WordVal::Const(cy)) => {
            let WordVal::Var(vx) = var_map.get_mut(&x_idx).unwrap() else {
                unreachable!()
            };
            let z6 = xor_nibble_with_const(stack, vx, 6, true, nibble_be(cy, 6), tables);
            stack.rename(z6, "z6");
            stack.copy_var(z6);
            stack.to_altstack();

            let z7 = xor_nibble_with_const(stack, vx, 6, true, nibble_be(cy, 7), tables);
            stack.rename(z7, "z7");
            stack.copy_var(z7);
            stack.to_altstack();

            let mut w0 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w0, "w0");

            for i in 0..6 {
                stack.from_altstack();
                let r0 = xor_nibble_with_const(stack, vx, 0, true, nibble_be(cy, i), tables);
                stack.rename(r0, &format!("z{}", i));
                stack.copy_var(r0);
                stack.to_altstack();
                let w1 = u4_2_nib_shift_blake(stack, tables.shift_tables);
                stack.rename(w1, &format!("w{}", i + 1));
            }

            stack.from_altstack();
            stack.from_altstack();
            let w7 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w7, "w7");

            WordVal::Var(stack.join_count(&mut w0, 7))
        }
        (WordVal::Var(_), WordVal::Var(vy)) => {
            let WordVal::Var(vx) = var_map.get_mut(&x_idx).unwrap() else {
                unreachable!()
            };
            let z6 = xor_2_nibbles(stack, vx, vy, 6, 6, tables.use_full_tables);
            stack.rename(z6, "z6");
            stack.copy_var(z6);
            stack.to_altstack();

            let z7 = xor_2_nibbles(stack, vx, vy, 6, 7, tables.use_full_tables);
            stack.rename(z7, "z7");
            stack.copy_var(z7);
            stack.to_altstack();

            let mut w0 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w0, "w0");

            for i in 0..6 {
                stack.from_altstack();
                let r0 = xor_2_nibbles(stack, vx, vy, 0, i, tables.use_full_tables);
                stack.rename(r0, &format!("z{}", i));
                stack.copy_var(r0);
                stack.to_altstack();
                let w1 = u4_2_nib_shift_blake(stack, tables.shift_tables);
                stack.rename(w1, &format!("w{}", i + 1));
            }

            stack.from_altstack();
            stack.from_altstack();
            let w7 = u4_2_nib_shift_blake(stack, tables.shift_tables);
            stack.rename(w7, "w7");

            WordVal::Var(stack.join_count(&mut w0, 7))
        }
    }
}

/// Adds runtime variables (`to_copy` copied, `to_move` consumed) plus an optional compile-time
/// constant `const_val`, folding constants and using 2-byte `OP_16 OP_GREATERTHANOREQUAL`
/// carry extraction whenever `max_sum <= 31`.
fn u4_add_words(
    stack: &mut StackTracker,
    to_copy: Vec<StackVariable>,
    mut to_move: Vec<&mut StackVariable>,
    const_val: u32,
    tables: &TablesVars,
    name: &str,
) -> WordVal {
    let num_vars = to_copy.len() + to_move.len();
    if num_vars == 0 {
        return WordVal::Const(const_val);
    }
    if num_vars == 1 && const_val == 0 {
        if let Some(vm) = to_move.into_iter().next() {
            stack.rename(*vm, name);
            return WordVal::Var(*vm);
        }
        let vc = to_copy[0];
        let copied = stack.copy_var(vc);
        stack.rename(copied, name);
        return WordVal::Var(copied);
    }

    let nibble_count = 8u32;
    let mut max_carry: u32 = 0;

    for i in (0..nibble_count).rev() {
        let c_nib = nibble_be(const_val, i as u8);

        if num_vars == 1 && c_nib == 0 && max_carry == 0 {
            if let Some(x) = to_copy.first() {
                stack.copy_var_sub_n(*x, i);
            } else {
                stack.move_var_sub_n(to_move[0], i);
            }
            stack.to_altstack();
            continue;
        }

        for x in to_copy.iter() {
            stack.copy_var_sub_n(*x, i);
        }
        for x in to_move.iter_mut() {
            stack.move_var_sub_n(x, i);
        }
        for _ in 0..(num_vars - 1) {
            stack.op_add();
        }

        if c_nib == 1 {
            stack.op_1add();
        } else if c_nib > 1 {
            stack.number(c_nib);
            stack.op_add();
        }

        if max_carry > 0 {
            stack.op_add();
        }

        let max_sum = 15 * (num_vars as u32) + c_nib + max_carry;
        if max_sum < 16 {
            stack.to_altstack();
            max_carry = 0;
        } else {
            if i > 0 {
                stack.op_dup();
            }
            let modulo = stack.get_value_from_table(tables.modulo, None);
            stack.rename(modulo, &format!("modulo[{}]", i));
            stack.to_altstack();

            if i > 0 {
                if max_sum <= 31 {
                    stack.number(16);
                    let carry = stack.op_greaterthanorequal();
                    stack.rename(carry, "carry");
                    max_carry = 1;
                } else {
                    let carry = stack.get_value_from_table(tables.quotient, None);
                    stack.rename(carry, "carry");
                    max_carry = max_sum / 16;
                }
            }
        }
    }

    WordVal::Var(stack.from_altstack_joined(8, name))
}

/// Adds `state[dst] = state[dst] + state[src] (+ m_val)` with compile-time constant folding.
#[allow(clippy::too_many_arguments)]
fn add_into_state(
    stack: &mut StackTracker,
    var_map: &mut HashMap<u8, WordVal>,
    dst: u8,
    src: u8,
    m_opt: Option<(WordVal, bool)>,
    tables: &TablesVars,
) {
    let dst_val = var_map[&dst];
    let src_val = var_map[&src];
    let mut const_sum: u32 = 0;
    let mut to_copy: Vec<StackVariable> = Vec::with_capacity(2);
    let mut m_move_slot: Option<StackVariable> = None;

    match src_val {
        WordVal::Const(c) => const_sum = const_sum.wrapping_add(c),
        WordVal::Var(v) => to_copy.push(v),
    }
    if let Some((mv, consume)) = m_opt {
        match mv {
            WordVal::Const(c) => const_sum = const_sum.wrapping_add(c),
            WordVal::Var(v) => {
                if consume {
                    m_move_slot = Some(v);
                } else {
                    to_copy.push(v);
                }
            }
        }
    }

    let name = format!("state_{}", dst);
    let res = match dst_val {
        WordVal::Const(c) => {
            const_sum = const_sum.wrapping_add(c);
            let mut to_move: Vec<&mut StackVariable> = Vec::with_capacity(1);
            if let Some(ref mut mv) = m_move_slot {
                to_move.push(mv);
            }
            u4_add_words(stack, to_copy, to_move, const_sum, tables, &name)
        }
        WordVal::Var(mut va) => {
            let mut to_move: Vec<&mut StackVariable> = Vec::with_capacity(2);
            to_move.push(&mut va);
            if let Some(ref mut mv) = m_move_slot {
                to_move.push(mv);
            }
            u4_add_words(stack, to_copy, to_move, const_sum, tables, &name)
        }
    };
    var_map.insert(dst, res);
}

/// Applies the BLAKE3 quarter-round `G` function.
#[allow(clippy::too_many_arguments)]
fn g(
    stack: &mut StackTracker,
    var_map: &mut HashMap<u8, WordVal>,
    a: u8,
    b: u8,
    c: u8,
    d: u8,
    m_two_i: WordVal,
    m_two_i_plus_one: WordVal,
    tables: &TablesVars,
    last_round: bool,
) {
    // a = a + b + mx
    add_into_state(stack, var_map, a, b, Some((m_two_i, last_round)), tables);

    // d = (d ^ a) >>> 16
    let ret = xor_and_rotate_right_by_multiple_of_4(stack, var_map, d, a, 16, tables);
    var_map.insert(d, ret);

    // c = c + d
    add_into_state(stack, var_map, c, d, None, tables);

    // b = (b ^ c) >>> 12
    let ret = xor_and_rotate_right_by_multiple_of_4(stack, var_map, b, c, 12, tables);
    var_map.insert(b, ret);

    // a = a + b + my
    add_into_state(
        stack,
        var_map,
        a,
        b,
        Some((m_two_i_plus_one, last_round)),
        tables,
    );

    // d = (d ^ a) >>> 8
    let ret = xor_and_rotate_right_by_multiple_of_4(stack, var_map, d, a, 8, tables);
    if let WordVal::Var(v) = ret {
        stack.rename(v, &format!("state_{}", d));
    }
    var_map.insert(d, ret);

    // c = c + d
    add_into_state(stack, var_map, c, d, None, tables);

    // b = (b ^ c) >>> 7
    let ret = xor_and_rotate_right_by_7(stack, var_map, b, c, tables);
    if let WordVal::Var(v) = ret {
        stack.rename(v, &format!("state_{}", b));
    }
    var_map.insert(b, ret);
}

/// Applies the 8 G functions for one BLAKE3 round.
fn round(
    stack: &mut StackTracker,
    state_var_map: &mut HashMap<u8, WordVal>,
    message_var_map: &HashMap<u8, WordVal>,
    tables: &TablesVars,
    last_round: bool,
) {
    g(
        stack,
        state_var_map,
        0,
        4,
        8,
        12,
        message_var_map[&0],
        message_var_map[&1],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        1,
        5,
        9,
        13,
        message_var_map[&2],
        message_var_map[&3],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        2,
        6,
        10,
        14,
        message_var_map[&4],
        message_var_map[&5],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        3,
        7,
        11,
        15,
        message_var_map[&6],
        message_var_map[&7],
        tables,
        last_round,
    );

    g(
        stack,
        state_var_map,
        0,
        5,
        10,
        15,
        message_var_map[&8],
        message_var_map[&9],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        1,
        6,
        11,
        12,
        message_var_map[&10],
        message_var_map[&11],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        2,
        7,
        8,
        13,
        message_var_map[&12],
        message_var_map[&13],
        tables,
        last_round,
    );
    g(
        stack,
        state_var_map,
        3,
        4,
        9,
        14,
        message_var_map[&14],
        message_var_map[&15],
        tables,
        last_round,
    );
}

/// Permutes the message words after each round.
fn permutate(message_var_map: &HashMap<u8, WordVal>) -> HashMap<u8, WordVal> {
    let mut ret = HashMap::new();
    for i in 0..16_u8 {
        ret.insert(i, message_var_map[&MSG_PERMUTATION[i as usize]]);
    }
    ret
}

/// Initializes the internal BLAKE3 state, keeping compile-time known IV/counter/len/flags words
/// as `WordVal::Const` so they are folded directly into Round 0 without stack pushes.
fn init_state(
    stack: &mut StackTracker,
    chaining: bool,
    counter: u32,
    block_len: u32,
    flags: u32,
) -> HashMap<u8, WordVal> {
    let mut state_map = HashMap::with_capacity(16);

    if chaining {
        for i in 0..8_u8 {
            let v = stack.from_altstack_joined(8, &format!("prev-hash[{}]", i));
            stack.rename(v, &format!("state_{}", i));
            state_map.insert(i, WordVal::Var(v));
        }
    } else {
        for (i, &c) in IV.iter().enumerate() {
            state_map.insert(i as u8, WordVal::Const(c));
        }
    }
    for (i, &c) in IV[0..4].iter().enumerate() {
        state_map.insert((i + 8) as u8, WordVal::Const(c));
    }
    state_map.insert(12, WordVal::Const(counter));
    state_map.insert(13, WordVal::Const(0));
    state_map.insert(14, WordVal::Const(block_len));
    state_map.insert(15, WordVal::Const(flags));

    state_map
}

/// Applies the BLAKE3 compression function to the given 512-bit message, consumes all
/// message and state variables, and leaves the 8 output words on the altstack.
#[allow(clippy::too_many_arguments)]
pub(crate) fn compress(
    stack: &mut StackTracker,
    chaining: bool,
    counter: u32,
    block_len: u32,
    flags: u32,
    mut message: HashMap<u8, WordVal>,
    tables: &TablesVars,
    final_rounds: u8,
    last_round: bool,
) {
    assert_eq!(final_rounds, 8);

    let mut state = init_state(stack, chaining, counter, block_len, flags);

    for _ in 0..6 {
        round(stack, &mut state, &message, tables, false);
        message = permutate(&message);
    }
    round(stack, &mut state, &message, tables, true); // Last iteration consumes runtime message words

    // Feed-forward output XOR: consume BOTH state[i] and state[i + 8] on the fly
    // (eliminating the trailing 64-nibble drop of state[8..15]).
    for i in (0..final_rounds).rev() {
        let s1 = state.remove(&i).unwrap();
        let s2 = state.remove(&(i + 8)).unwrap();
        match (s1, s2) {
            (WordVal::Var(mut v1), WordVal::Var(mut v2)) => {
                for n in 0..8 {
                    xor_2_nibbles_consume_both(stack, &mut v1, &mut v2, tables.use_full_tables);
                    if last_round && n % 2 == 1 {
                        stack.to_altstack();
                        stack.to_altstack();
                    }
                }
            }
            (WordVal::Var(mut v1), WordVal::Const(c2)) => {
                for n in 0..8_u8 {
                    xor_nibble_with_const(stack, &mut v1, 0, true, nibble_be(c2, n), tables);
                    if last_round && n % 2 == 1 {
                        stack.to_altstack();
                        stack.to_altstack();
                    }
                }
            }
            (WordVal::Const(c1), WordVal::Var(mut v2)) => {
                for n in 0..8_u8 {
                    xor_nibble_with_const(stack, &mut v2, 0, true, nibble_be(c1, n), tables);
                    if last_round && n % 2 == 1 {
                        stack.to_altstack();
                        stack.to_altstack();
                    }
                }
            }
            (WordVal::Const(c1), WordVal::Const(c2)) => {
                let x = c1 ^ c2;
                for n in 0..8_u8 {
                    stack.number(nibble_be(x, n));
                    if last_round && n % 2 == 1 {
                        stack.to_altstack();
                        stack.to_altstack();
                    }
                }
            }
        }
        if !last_round {
            for _ in 0..8 {
                stack.to_altstack();
            }
        }
    }
}

pub(crate) fn get_flags_for_block(i: u32, num_blocks: u32) -> u32 {
    if num_blocks == 1 {
        return 0b00001011;
    }
    if i == 0 {
        return 0b00000001;
    }
    if i == num_blocks - 1 {
        return 0b00001010;
    }
    0
}

#[cfg(test)]
mod tests {
    use super::*;
    pub use bitcoin_script::script;
    use bitcoin_script_stack::{script_util::verify_n, stack::StackTracker};
    use std::collections::HashMap;

    #[test]
    fn test_rrot7() {
        let mut stack = StackTracker::new();
        let tables = TablesVars::new(&mut stack, true);

        let ret = [stack.number_u32(0xdeadbeaf), stack.number_u32(0x01020304)];

        let mut var_map: HashMap<u8, WordVal> = HashMap::new();
        var_map.insert(0, WordVal::Var(ret[0]));
        var_map.insert(1, WordVal::Var(ret[1]));

        xor_and_rotate_right_by_7(&mut stack, &mut var_map, 0, 1, &tables);

        stack.number_u32(0x57bf5f7b);

        stack.custom(script! { {verify_n(8)}}, 2, false, 0, "verify");

        stack.drop(ret[1]);

        tables.drop(&mut stack);

        stack.op_true();

        assert!(stack.run().success);
    }

    #[test]
    fn test_g() {
        let mut stack = StackTracker::new();

        let tables = TablesVars::new(&mut stack, true);

        let mut ret = Vec::new();
        for i in 0..6 {
            ret.push(stack.number_u32(i));
        }

        let mut var_map: HashMap<u8, WordVal> = HashMap::new();
        var_map.insert(0, WordVal::Var(ret[0]));
        var_map.insert(1, WordVal::Var(ret[1]));
        var_map.insert(2, WordVal::Var(ret[2]));
        var_map.insert(3, WordVal::Var(ret[3]));

        let start = stack.get_script().len();
        g(
            &mut stack,
            &mut var_map,
            0,
            1,
            2,
            3,
            WordVal::Var(ret[4]),
            WordVal::Var(ret[5]),
            &tables,
            false,
        );
        let end = stack.get_script().len();
        println!("G size: {}", end - start);

        stack.number_u32(0xc4d46c6c); //b
        stack.custom(script! { {verify_n(8)}}, 2, false, 0, "verify");

        stack.number_u32(0x6a063602); //c
        stack.custom(script! { {verify_n(8)}}, 2, false, 0, "verify");

        stack.number_u32(0x6a003600); //d
        stack.custom(script! { {verify_n(8)}}, 2, false, 0, "verify");

        stack.number_u32(0x0030006a); //a
        stack.custom(script! { {verify_n(8)}}, 2, false, 0, "verify");

        stack.drop(ret[5]);
        stack.drop(ret[4]);
        tables.drop(&mut stack);

        stack.op_true();

        assert!(stack.run().success);
    }

    #[test]
    fn test_round() {
        let mut stack = StackTracker::new();

        let tables = TablesVars::new(&mut stack, true);

        let mut var_map: HashMap<u8, WordVal> = HashMap::new();
        let mut msg_map: HashMap<u8, WordVal> = HashMap::new();
        for i in 0..16 {
            var_map.insert(i, WordVal::Var(stack.number_u32(i as u32)));
            msg_map.insert(i, WordVal::Var(stack.number_u32(i as u32)));
        }

        let start = stack.get_script().len();
        round(&mut stack, &mut var_map, &msg_map, &tables, false);
        let end = stack.get_script().len();
        println!("Round size: {}", end - start);
    }
}
