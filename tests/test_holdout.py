"""Guard the held-out results so later rule changes cannot silently make detection worse.

These floors are the baseline measured on 2026-12-02 (recall 55%, 0 false positives).
Raise them when a change improves the numbers; never tune rules on holdout.json itself.
"""

from evaluate_holdout import metrics, run


def test_holdout_does_not_regress():
    _threshold, rows = run()
    m = metrics(rows)
    assert len(rows) == 40
    assert m["recall"] >= 0.55
    assert m["fp"] == 0
