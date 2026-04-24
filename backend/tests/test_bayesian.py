from __future__ import annotations

from app.services.risk_engine import BayesianCalibrator, BayesianState


def test_bayesian_update_decreases_mean_when_failures_observed() -> None:
    prior = BayesianCalibrator.build_prior(base_probability=0.8, strength=10)
    updated = BayesianCalibrator.update(prior, successes=0.0, failures=6.0)

    assert updated.mean < prior.mean


def test_bayesian_update_increases_mean_when_successes_observed() -> None:
    prior = BayesianState(alpha=2.0, beta=5.0)
    updated = BayesianCalibrator.update(prior, successes=8.0, failures=0.0)

    assert updated.mean > prior.mean
    assert 0.0 < updated.mean < 1.0
