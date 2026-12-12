#!/usr/bin/env python3
"""Generic Z3 SMT arithmetic invariant verification examples.

Demonstrates how symbolic satisfiability surfaces concrete counterexamples (SAT)
on buggy integer division / vault rounding formulas, and proves fixed guards (UNSAT).

Requires: pip install z3-solver
"""

from z3 import If, Int, Solver, sat, unsat


def prove_fee_floor_invariant() -> None:
    amount = Int("amount_cents")
    bps = Int("fee_bps")

    # 1. Known-buggy control: integer floor division without minimum fee guard.
    s_bug = Solver()
    s_bug.add(amount >= 1, amount <= 10_000_000, bps == 150)
    buggy_fee = (amount * bps) / 10_000
    s_bug.add(buggy_fee < 1)
    assert s_bug.check() == sat, "expected buggy fee formula to yield a counterexample"
    print("Fee-floor BUG counterexample (SAT):", s_bug.model())

    # 2. Fixed formula: ceiling division + explicit 1-cent minimum floor.
    s_fix = Solver()
    s_fix.add(amount >= 1, amount <= 10_000_000, bps == 150)
    ceil_fee = (amount * bps + 9_999) / 10_000
    safe_fee = If(ceil_fee < 1, 1, ceil_fee)
    s_fix.add(safe_fee < 1)
    assert s_fix.check() == unsat, "fixed fee formula must never violate 1-cent floor"
    print("Fee-floor FIX verified: UNSAT (0 counterexamples across [1, 10_000_000])")


def prove_vault_rounding_conservation() -> None:
    reserves = Int("reserves")
    total_shares = Int("total_shares")
    deposit = Int("deposit")

    # 1. Known-buggy control: rounding UP shares minted on deposit enables value extraction.
    s_bug = Solver()
    s_bug.add(reserves >= 1, reserves <= 1_000_000)
    s_bug.add(total_shares >= 1, total_shares <= 1_000_000)
    s_bug.add(deposit >= 1, deposit <= 1_000_000)
    minted_up = (deposit * total_shares + reserves - 1) / reserves
    redeemed_from_up = (minted_up * (reserves + deposit)) / (total_shares + minted_up)
    s_bug.add(redeemed_from_up > deposit)
    assert s_bug.check() == sat, "expected round-up mint to allow extraction"
    print("Vault round-up BUG counterexample (SAT):", s_bug.model())

    # 2. Fixed formula: round AGAINST the caller (floor on deposit mint, floor on withdraw).
    s_fix = Solver()
    s_fix.add(reserves >= 1, reserves <= 1_000_000)
    s_fix.add(total_shares >= 1, total_shares <= 1_000_000)
    s_fix.add(deposit >= 1, deposit <= 1_000_000)
    minted_down = (deposit * total_shares) / reserves
    redeemed_from_down = If(
        total_shares + minted_down > 0,
        (minted_down * (reserves + deposit)) / (total_shares + minted_down),
        0,
    )
    s_fix.add(redeemed_from_down > deposit)
    assert s_fix.check() == unsat, "round-against-caller vault must conserve reserves"
    print("Vault round-against-caller FIX verified: UNSAT (reserves conserved)")


if __name__ == "__main__":
    prove_fee_floor_invariant()
    prove_vault_rounding_conservation()
