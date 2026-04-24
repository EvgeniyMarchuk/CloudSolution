from __future__ import annotations

from app.services.risk_engine import DefenseInput, LogicalProbabilisticEngine


def test_b_polynomial_matches_structural_probability() -> None:
    engine = LogicalProbabilisticEngine()
    structure = {
        'type': 'AND',
        'children': [
            {'type': 'OR', 'children': [{'defense': 'a'}, {'defense': 'b'}]},
            {'type': 'OR', 'children': [{'defense': 'c'}, {'defense': 'd'}]},
        ],
    }
    probabilities = {'a': 0.75, 'b': 0.55, 'c': 0.62, 'd': 0.48}
    variables = ['a', 'b', 'c', 'd']

    coeffs = engine.b_polynomial_coefficients(structure, variables)
    via_poly = engine.evaluate_b_polynomial(coeffs, variables, probabilities)
    via_structural = engine.structural_probability(structure, probabilities)

    assert abs(via_poly - via_structural) < 1e-8


def test_reachability_and_reserve_margin() -> None:
    engine = LogicalProbabilisticEngine()
    structure = {
        'type': 'AND',
        'children': [
            {'type': 'OR', 'children': [{'defense': 'a'}, {'defense': 'b'}]},
            {'type': 'OR', 'children': [{'defense': 'c'}, {'defense': 'd'}]},
        ],
    }
    defenses = [
        DefenseInput(code='a', name='A', probability=0.9),
        DefenseInput(code='b', name='B', probability=0.8),
        DefenseInput(code='c', name='C', probability=0.7),
        DefenseInput(code='d', name='D', probability=0.75),
    ]

    result = engine.compute(structure, defenses, acceptable_attack_probability=0.2, expected_damage=1000.0)

    assert result['protection_probability'] > 0.8
    assert result['attack_probability'] < 0.2
    assert result['reserve_margin'] >= 0
    assert result['status_color'] in {'green', 'yellow'}
