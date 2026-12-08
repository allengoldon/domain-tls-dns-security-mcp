"""Unit tests for integer micro-USD Pay-Per-Event billing ledger."""

from __future__ import annotations

import math
import unittest

from src.billing import (
    EVENT_ACTOR_START,
    EVENT_BRIEF_GENERATED,
    EVENT_DOMAIN_AUDITED,
    BillingLedger,
    normalize_budget_micro_usd,
)


class TestBillingLedger(unittest.TestCase):
    def test_infinite_and_nan_budget_handled_without_overflow(self) -> None:
        self.assertIsNone(normalize_budget_micro_usd(None))
        self.assertIsNone(normalize_budget_micro_usd(float("inf")))
        self.assertIsNone(normalize_budget_micro_usd(float("-inf")))
        self.assertIsNone(normalize_budget_micro_usd(float("nan")))

        ledger = BillingLedger(max_budget_usd=float("inf"))
        self.assertTrue(ledger.is_unlimited)
        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))
        self.assertTrue(ledger.charge(EVENT_DOMAIN_AUDITED, 100))
        self.assertFalse(ledger.budget_stopped)
        self.assertEqual(ledger.total_micro_usd, 605_000)
        self.assertAlmostEqual(ledger.total_usd, 0.605, places=6)

    def test_negative_budget_raises(self) -> None:
        with self.assertRaises(ValueError):
            normalize_budget_micro_usd(-0.01)

    def test_finite_budget_soft_stop_and_exact_micro_usd(self) -> None:
        recorded = []
        ledger = BillingLedger(
            max_budget_usd=0.02,  # 20,000 micro-USD
            charge_callback=lambda ev, cnt: recorded.append((ev, cnt)),
        )
        self.assertFalse(ledger.is_unlimited)
        self.assertEqual(ledger.budget_micro_usd, 20_000)

        self.assertTrue(ledger.charge(EVENT_ACTOR_START, 1))       # 5,000
        self.assertEqual(ledger.max_affordable_units(EVENT_DOMAIN_AUDITED), 2)
        self.assertTrue(ledger.charge(EVENT_DOMAIN_AUDITED, 2))    # +12,000 = 17,000
        self.assertFalse(ledger.can_afford(EVENT_DOMAIN_AUDITED, 1))  # 17k + 6k > 20k
        self.assertFalse(ledger.charge(EVENT_DOMAIN_AUDITED, 1))
        self.assertTrue(ledger.budget_stopped)
        self.assertEqual(ledger.total_micro_usd, 17_000)
        self.assertEqual(ledger.remaining_micro_usd(), 3_000)

        # Brief ($0.005) also exceeds remaining $0.003
        self.assertFalse(ledger.can_afford(EVENT_BRIEF_GENERATED, 1))
        self.assertEqual(
            recorded,
            [(EVENT_ACTOR_START, 1), (EVENT_DOMAIN_AUDITED, 2)],
        )

        summary = ledger.to_dict()
        self.assertEqual(summary["total_usd"], 0.017)
        self.assertEqual(summary["budget_cap_usd"], 0.02)
        self.assertEqual(summary["remaining_usd"], 0.003)
        self.assertTrue(summary["budget_stopped"])
        self.assertFalse(math.isnan(summary["total_usd"]))


if __name__ == "__main__":
    unittest.main()
