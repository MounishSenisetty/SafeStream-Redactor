from benchmarks.annotation_kit import agree, from_labelstudio, kappa, split, token_labels


def rec(i, text, spans, source="s1"):
    return {
        "id": i,
        "source": source,
        "lang": "hi",
        "text": text,
        "spans": [{"start": s, "end": e, "type": t} for s, e, t in spans],
    }


def test_token_labels_majority_cover():
    t = "call Priya Sharma now"
    assert token_labels(t, [{"start": 5, "end": 17, "type": "person"}]) == [
        "O",
        "person",
        "person",
        "O",
    ]
    assert token_labels(t, [{"start": 5, "end": 6, "type": "person"}]) == ["O", "O", "O", "O"]


def test_kappa_known_values():
    assert kappa([("a", "a"), ("b", "b")]) == 1.0
    # classic 2x2: po=0.7, pe=0.5 -> 0.4
    pairs = [("y", "y")] * 20 + [("y", "n")] * 5 + [("n", "y")] * 10 + [("n", "n")] * 15
    assert abs(kappa(pairs) - 0.4) < 1e-9


def test_agree_reports_disagreements():
    t = "Ravi ka number 98765 43210 hai"
    a = {"1": rec("1", t, [(0, 4, "person"), (15, 26, "phone")])}
    b = {"1": rec("1", t, [(15, 26, "phone")])}
    r = agree(a, b)
    assert r["spans"] == {"a": 2, "b": 1, "identical": 1}
    assert r["disagreements"] == [
        {"id": "1", "start": 0, "end": 4, "type": "person", "only": "a", "text": "Ravi"}
    ]
    assert r["kappa"] < 1 and r["kappa_95ci"][0] <= r["kappa"] <= r["kappa_95ci"][1]
    assert agree(a, a)["kappa"] == 1.0


def test_split_is_source_disjoint():
    recs = [rec(str(i), f"t{i}", [], source=f"src{i % 6}") for i in range(60)]
    m = split(recs)
    assert not set(m["dev"]["sources"]) & set(m["test"]["sources"])
    assert len(m["dev"]["records"]) == len(m["test"]["records"]) == 30


def test_from_labelstudio():
    task = {
        "id": 7,
        "data": {"id": "x", "source": "s", "lang": "te", "text": "ప్రియ"},
        "annotations": [
            {"result": [{"type": "labels", "value": {"start": 0, "end": 5, "labels": ["person"]}}]}
        ],
    }
    assert from_labelstudio([task])[0]["spans"] == [{"start": 0, "end": 5, "type": "person"}]
