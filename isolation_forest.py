"""Small deterministic Isolation Forest implementation for the SOC prototype.

Uses only Python's standard library. Labels are not used during fitting.
"""
from __future__ import annotations
import math
import random
from functools import lru_cache
from typing import Sequence


@lru_cache(maxsize=None)
def _c(size: int) -> float:
    if size <= 1:
        return 0.0
    if size == 2:
        return 1.0
    # Harmonic number approximation for the average unsuccessful BST path.
    h = math.log(size - 1) + 0.5772156649 + 1 / (2 * (size - 1))
    return 2 * h - 2 * (size - 1) / size


def _build(rows: list[list[float]], depth: int, limit: int, rng: random.Random):
    n = len(rows)
    if n <= 1 or depth >= limit:
        return (n,)
    features = [j for j in range(len(rows[0])) if min(r[j] for r in rows) < max(r[j] for r in rows)]
    if not features:
        return (n,)
    feature = rng.choice(features)
    low = min(r[feature] for r in rows)
    high = max(r[feature] for r in rows)
    split = rng.uniform(low, high)
    left = [r for r in rows if r[feature] < split]
    right = [r for r in rows if r[feature] >= split]
    if not left or not right:
        return (n,)
    return (feature, split, _build(left, depth + 1, limit, rng), _build(right, depth + 1, limit, rng))


def _path(tree, row: Sequence[float], depth: int = 0) -> float:
    if len(tree) == 1:
        return depth + _c(tree[0])
    feature, split, left, right = tree
    return _path(left if row[feature] < split else right, row, depth + 1)


def fit_forest(matrix: list[list[float]], *, trees: int = 40, sample_size: int = 128, seed: int = 42):
    """Fit trees on the supplied reference matrix."""
    if len(matrix) < 2 or trees < 1 or sample_size < 2:
        raise ValueError("Need at least two reference rows, two samples and one tree")
    rng = random.Random(seed)
    sample_size = min(sample_size, len(matrix))
    depth_limit = math.ceil(math.log2(max(sample_size, 2)))
    forest = []
    for _ in range(trees):
        sample = rng.sample(matrix, sample_size) if len(matrix) > sample_size else list(matrix)
        forest.append(_build(sample, 0, depth_limit, rng))
    return forest, _c(sample_size)


def score_forest(model, matrix: list[list[float]]) -> list[float]:
    forest, normalizer = model
    scores = []
    for row in matrix:
        mean_path = sum(_path(tree, row) for tree in forest) / len(forest)
        scores.append(2 ** (-mean_path / normalizer))
    return scores


def fit_scores(matrix: list[list[float]], *, trees: int = 40, sample_size: int = 128, seed: int = 42) -> list[float]:
    """Score the capture against itself for the original dashboard."""
    if len(matrix) < 2:
        return [1.0] * len(matrix)
    model = fit_forest(matrix, trees=trees, sample_size=sample_size, seed=seed)
    return score_forest(model, matrix)
