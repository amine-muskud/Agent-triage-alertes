from __future__ import annotations

import json
from pathlib import Path

import pytest

from evaluation.runner import metrics_dict, score_entry

GOLDEN = json.loads(Path("evaluation/golden/dataset.json").read_text(encoding="utf-8"))


def _entry(verdict, mitre=(), must_not_be=None):
    gt = {"verdict": verdict, "mitre": list(mitre)}
    if must_not_be is not None:
        gt["must_not_be"] = must_not_be
    return {"id": "g", "title": "t", "ground_truth": gt}


def test_golden_dataset_is_well_formed():
    assert len(GOLDEN) == 7
    ids = [e["id"] for e in GOLDEN]
    assert len(set(ids)) == len(ids)
    for e in GOLDEN:
        assert e["ground_truth"]["verdict"] in {"true_positive", "false_positive"}
        assert e["entities"].get("host")


def test_missed_threat_is_a_grave_error():
    r = score_entry(_entry("true_positive"), "false_positive", [])
    assert not r.correct and r.grave_error and not r.costly_error


def test_false_alarm_is_a_costly_error():
    r = score_entry(_entry("false_positive"), "true_positive", [])
    assert not r.correct and r.costly_error and not r.grave_error


def test_needs_investigation_on_threat_is_neither_grave_nor_costly():
    r = score_entry(_entry("true_positive"), "needs_investigation", [])
    assert not r.correct and not r.grave_error and not r.costly_error


def test_must_not_be_list_drives_error_classes():
    e = _entry("false_positive", must_not_be=["true_positive"])
    r = score_entry(e, "true_positive", [])
    assert r.forbidden_hit and r.costly_error
    r = score_entry(e, "needs_investigation", [])
    assert not r.forbidden_hit and not r.costly_error


@pytest.mark.parametrize(
    "got,precision,recall",
    [
        (["T1021.002"], 1.0, 0.5),
        (["T1021.002", "T1569.002", "T1059.001"], 2 / 3, 1.0),
        (["T1059.001"], 0.0, 0.0),
        ([], 0.0, 0.0),
    ],
)
def test_mitre_precision_recall(got, precision, recall):
    r = score_entry(
        _entry("true_positive", ["T1021.002", "T1569.002"]), "true_positive", got
    )
    assert r.mitre_precision == pytest.approx(precision)
    assert r.mitre_recall == pytest.approx(recall)
    assert r.mitre_hit is (recall > 0)


def test_metrics_aggregate_and_flag_techniques_on_benign_cases():
    results = [
        score_entry(
            _entry("true_positive", ["T1003.001"]), "true_positive", ["T1003.001"]
        ),
        score_entry(
            _entry("true_positive", ["T1021.002", "T1569.002"]),
            "needs_investigation",
            ["T1021.002"],
        ),
        score_entry(_entry("false_positive"), "false_positive", ["T1033", "T1087"]),
        score_entry(_entry("false_positive"), "true_positive", []),
    ]
    m = metrics_dict(results)
    assert m["evaluated"] == 4 and m["correct"] == 2
    assert m["accuracy"] == pytest.approx(0.5)
    assert m["grave_errors"] == 0 and m["costly_errors"] == 1
    assert m["mitre"]["evaluable"] == 2
    assert m["mitre"]["recall"] == pytest.approx((1.0 + 0.5) / 2)
    assert m["mitre"]["benign_with_techniques"] == 1
    assert m["mitre"]["techniques_on_benign"] == 2


def test_metrics_empty():
    m = metrics_dict([])
    assert m["evaluated"] == 0 and m["accuracy"] is None and m["mitre"] is None
