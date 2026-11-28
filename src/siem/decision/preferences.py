"""Expert group budgets and deterministic allocation within each group."""
from math import isfinite

from .metric_values import _registry


GROUPS = {'sources': 'Источники', 'infrastructure': 'Инфраструктура', 'features': 'Функции',
          'operations': 'Эксплуатация', 'cost': 'Стоимость'}
PROFILES = {
    'balanced': ('Сбалансированный', (30, 20, 22, 13, 15)),
    'premium': ('Максимум возможностей', (30, 23, 32, 15, 0)),
    'economy': ('Экономичный', (30, 15, 10, 10, 35)),
    'technical': ('Технический максимум', (35, 35, 20, 10, 0)),
}
VERSION = 'preferences/1.0'
CORE = {'coverage': 'sources', 'sizing': 'infrastructure', 'retention_fit': 'infrastructure',
        'deployment_fit': 'infrastructure', 'reports': 'features', 'rules': 'features',
        'gossopka_fit': 'operations', 'adoption': 'operations', 'budget': 'cost'}


def criterion_groups(extra):
    groups = CORE.copy()
    for key in extra:
        spec = _registry().get(key)
        if not spec or spec['label'] != extra[key]['label'] or spec['type'] != 'boolean' and 'target' not in extra[key]:
            continue
        row = int(key.removeprefix('xlsx_'))
        groups[key] = ('operations' if 228 <= row or 69 <= row <= 79 else
                       'infrastructure' if 20 <= row <= 67 else 'features')
    return groups


def profile_weights(profile, extra, available=None):
    if not isinstance(profile, dict) or profile.get('version') != VERSION or profile.get('id') not in PROFILES:
        raise ValueError('Неизвестный профиль предпочтений или его версия')
    groups = criterion_groups(extra)
    budgets = dict(zip(GROUPS, PROFILES[profile['id']][1]))
    priorities = dict.fromkeys(groups, 1)
    for key, settings in [('groups', budgets), ('criteria', priorities)]:
        overrides = profile.get(key, {})
        if not isinstance(overrides, dict) or set(overrides) - settings.keys():
            raise ValueError('Профиль содержит неизвестные группы или критерии')
        if any(type(v) not in (float, int) or not isfinite(v) or not 0 <= v <= 100 for v in overrides.values()):
            raise ValueError('Вес должен быть числом от 0 до 100')
        settings.update(overrides)
    active = set(groups) if available is None else set(available)
    totals = {g: sum(priorities[k] for k in groups if groups[k] == g and k in active) for g in budgets}
    return {k: budgets[g] * priorities[k] / totals[g] if k in active and totals[g] else 0
            for k, g in groups.items()}
