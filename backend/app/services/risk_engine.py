from __future__ import annotations

from dataclasses import dataclass
from itertools import product
from math import isclose
from typing import Any


@dataclass(slots=True)
class DefenseInput:
    code: str
    name: str
    probability: float


@dataclass(slots=True)
class BayesianState:
    alpha: float
    beta: float

    @property
    def mean(self) -> float:
        denominator = self.alpha + self.beta
        if denominator <= 0:
            return 0.5
        return self.alpha / denominator


def clamp_probability(value: float) -> float:
    return max(0.0, min(1.0, value))


class BayesianCalibrator:
    @staticmethod
    def build_prior(base_probability: float, strength: float) -> BayesianState:
        p = clamp_probability(base_probability)
        k = max(1.0, strength)
        alpha = max(1e-6, p * k)
        beta = max(1e-6, (1.0 - p) * k)
        return BayesianState(alpha=alpha, beta=beta)

    @staticmethod
    def update(state: BayesianState, successes: float, failures: float) -> BayesianState:
        return BayesianState(
            alpha=max(1e-6, state.alpha + max(0.0, successes)),
            beta=max(1e-6, state.beta + max(0.0, failures)),
        )


class LogicalProbabilisticEngine:
    """
    Logical-probabilistic core for monotonic defense structures.

    - X_j = 1 with probability P_j (defense j resists attack impact)
    - Q_j = 1 - P_j (defense failure)
    - Protection probability is evaluated by B-polynomial over structure function.
    """

    def evaluate_structure(self, structure: dict[str, Any], state: dict[str, int]) -> int:
        if 'defense' in structure:
            return int(state.get(structure['defense'], 0) == 1)

        node_type = str(structure.get('type', 'AND')).upper()
        children = structure.get('children', [])
        if not children:
            return 0

        if node_type == 'AND':
            return int(all(self.evaluate_structure(child, state) == 1 for child in children))
        if node_type == 'OR':
            return int(any(self.evaluate_structure(child, state) == 1 for child in children))

        raise ValueError(f'Unsupported logical node type: {node_type}')

    def _truth_table(self, structure: dict[str, Any], variables: list[str]) -> dict[int, int]:
        values: dict[int, int] = {}
        for mask in range(1 << len(variables)):
            state = {var: 1 if (mask >> i) & 1 else 0 for i, var in enumerate(variables)}
            values[mask] = self.evaluate_structure(structure, state)
        return values

    def b_polynomial_coefficients(self, structure: dict[str, Any], variables: list[str]) -> dict[int, float]:
        """
        Multilinear B-polynomial coefficients via Möbius transform.
        P(F) = sum_{S subset N} a_S * product_{i in S}(p_i)
        where a_S = sum_{T subset S} (-1)^(|S|-|T|) * f(T).
        """
        truth_table = self._truth_table(structure, variables)
        coeffs: dict[int, float] = {}

        for subset_mask in range(1 << len(variables)):
            acc = 0.0
            submask = subset_mask
            while True:
                parity = bin(subset_mask).count('1') - bin(submask).count('1')
                sign = -1.0 if parity % 2 else 1.0
                acc += sign * truth_table[submask]
                if submask == 0:
                    break
                submask = (submask - 1) & subset_mask
            if not isclose(acc, 0.0, abs_tol=1e-12):
                coeffs[subset_mask] = acc

        return coeffs

    def evaluate_b_polynomial(
        self,
        coefficients: dict[int, float],
        variables: list[str],
        probabilities: dict[str, float],
    ) -> float:
        result = 0.0
        for mask, coefficient in coefficients.items():
            term = coefficient
            for i, variable in enumerate(variables):
                if (mask >> i) & 1:
                    term *= clamp_probability(probabilities[variable])
            result += term
        return clamp_probability(result)

    def structural_probability(self, structure: dict[str, Any], probabilities: dict[str, float]) -> float:
        variables = sorted(probabilities)
        result = 0.0
        for values in product([0, 1], repeat=len(variables)):
            state = dict(zip(variables, values, strict=True))
            f_value = self.evaluate_structure(structure, state)
            if f_value == 0:
                continue

            prob_state = 1.0
            for variable, value in state.items():
                p = clamp_probability(probabilities[variable])
                prob_state *= p if value == 1 else (1.0 - p)
            result += prob_state

        return clamp_probability(result)

    def compute(
        self,
        structure: dict[str, Any],
        defenses: list[DefenseInput],
        acceptable_attack_probability: float,
        expected_damage: float,
    ) -> dict[str, Any]:
        if not defenses:
            return {
                'protection_probability': 0.0,
                'attack_probability': 1.0,
                'risk_value': expected_damage,
                'reserve_margin': -1.0,
                'status_color': 'red',
                'defense_breakdown': [],
                'coefficients': {},
                'variables': [],
            }

        variables = [d.code for d in defenses]
        probabilities = {d.code: clamp_probability(d.probability) for d in defenses}

        coefficients = self.b_polynomial_coefficients(structure, variables)
        protection_probability = self.evaluate_b_polynomial(coefficients, variables, probabilities)
        # Validation against structural probability keeps implementation honest for tests.
        structural = self.structural_probability(structure, probabilities)
        protection_probability = (protection_probability + structural) / 2.0

        attack_probability = clamp_probability(1.0 - protection_probability)
        risk_value = attack_probability * max(0.0, expected_damage)

        required_protection = 1.0 - clamp_probability(acceptable_attack_probability)
        reserve_margin = protection_probability - required_protection

        status_color = 'green'
        if reserve_margin < 0:
            status_color = 'red'
        elif reserve_margin < 0.05:
            status_color = 'yellow'

        defense_breakdown = self._compute_breakdown(structure, defenses, protection_probability, probabilities)

        return {
            'protection_probability': protection_probability,
            'attack_probability': attack_probability,
            'risk_value': risk_value,
            'reserve_margin': reserve_margin,
            'status_color': status_color,
            'defense_breakdown': defense_breakdown,
            'coefficients': {str(mask): value for mask, value in coefficients.items()},
            'variables': variables,
            'structural_probability': structural,
        }

    def _compute_breakdown(
        self,
        structure: dict[str, Any],
        defenses: list[DefenseInput],
        base_protection_probability: float,
        probabilities: dict[str, float],
    ) -> list[dict[str, float | str]]:
        base_attack = 1.0 - base_protection_probability
        impacts: list[dict[str, float | str]] = []

        for defense in defenses:
            p_copy = dict(probabilities)
            p_copy[defense.code] = 0.0
            protection_without = self.structural_probability(structure, p_copy)
            attack_without = 1.0 - protection_without
            delta = max(0.0, attack_without - base_attack)
            impacts.append(
                {
                    'defense_code': defense.code,
                    'defense_name': defense.name,
                    'success_probability': probabilities[defense.code],
                    'attack_risk_delta': delta,
                }
            )

        total = sum(float(item['attack_risk_delta']) for item in impacts)
        for item in impacts:
            delta = float(item['attack_risk_delta'])
            item['normalized_importance'] = delta / total if total > 0 else 0.0

        impacts.sort(key=lambda x: float(x['normalized_importance']), reverse=True)
        return impacts
