"""Keep the README's benchmark numbers honest: fail if detection drops or false positives appear."""

from benchmarks.run import evaluate


def test_default_seed_matches_readme():
    r = evaluate()
    assert (r["caught"], r["secrets"], r["kinds"]) == (680, 680, 34), r["missed_kinds"]
    assert (r["false_positives"], r["normal_texts"]) == (0, 300), r["false_positive_samples"]


def test_other_seeds():
    for seed in (1, 7, 99, 12345):
        r = evaluate(seed)
        assert r["detection_rate"] >= 0.995, (seed, r["missed_kinds"])
        assert r["false_positives"] <= 1, (seed, r["false_positive_samples"])
