"""Deterministic research ranking over a questionnaire projection."""
from hashlib import sha256
import json
from math import dist, isfinite
import re

from .sizing import estimate_integrator_eps
from .pricing import REFERENCE_UNITS, estimate_price, inventory_units
from .criteria import DEFAULT_EXTRA_WEIGHTS, binary_value, workbook_criteria
from .preferences import profile_weights
from .metric_values import interpret_registered


POLICY = 'selection/7.0'
DEFAULT_WEIGHTS = {'coverage': 50, 'sizing': 18, 'reports': 4, 'rules': 0, 'adoption': 0, 'budget': 20,
                   'deployment_fit': 8, 'gossopka_fit': 8, 'retention_fit': 8}
METHODS = ('weighted_sum', 'topsis', 'vikor')
CRITERIA = {
    'coverage': 'Зачтённые обязательные источники / все обязательные источники',
    'sizing': '1 — найден профиль нагрузки; 0,5 — нагрузка или профиль подтверждены частично',
    'reports': '1 — готовые отчёты указаны; 0 — указано их отсутствие',
    'rules': 'Число правил корреляции / 1000, максимум 1',
    'adoption': 'Число внедрений / 500, максимум 1',
    'budget': '1 − цена для проверки / бюджет, минимум 0',
    'deployment_fit': '1 — доступно; 0,5 — условно; 0 — отсутствует или не подтверждено',
    'gossopka_fit': '1 — заявлено без отдельного модуля; 0,5 — есть условие; 0 — отсутствует или не подтверждено',
    'retention_fit': '1 — профиль подтверждает срок; 0 — опубликованный срок меньше требуемого',
}


def _digest(value):
    return sha256(json.dumps(value, sort_keys=True, ensure_ascii=False,
                             separators=(',', ':'), allow_nan=False).encode()).hexdigest()


def _utility(value=None, *, basis, refs=()):
    return {'value': value, 'basis': basis, 'evidence': list(refs)}


def _binary(record):
    answer = (record or {}).get('raw', '').strip().casefold()
    return {'да': True, 'нет': False}.get(answer)


def _option_score(record, *, gossopka=False, typed_key=None):
    if typed_key:
        observation = interpret_registered(typed_key, record)
        if observation['state'] == 'known':
            return (1, 'declared') if observation['value'] else (0, 'absent')
        if observation['state'] == 'qualified' and re.match(r'^\s*(да|частично)\b', record['raw'], re.I):
            return 0.5, 'conditional'
        return None, 'not_confirmed'
    answer = ' '.join((record or {}).get('raw', '').casefold().split())
    if answer == 'да' or gossopka and 'бесплатный модуль' in answer:
        return 1, 'declared'
    if answer.startswith('нет') or 'saas нет' in answer:
        return 0, 'absent'
    if re.match(r'^(да\b|частично\b)', answer):
        return 0.5, 'conditional'
    return 0, 'not_confirmed'


def _certificate_number(record):
    text = (record or {}).get('raw', '')
    match = re.search(r'сертификат\s+фстэк\s+рос[сc]ии\s*№\s*(\d+)', text, re.I)
    return match.group(1) if match else None


def _count_metric(record, target, published=()):
    values = set()
    for m in published:
        value = m['value']['value']
        if isinstance(value, dict):
            value = value.get('lower')
        if value is not None:
            values.add(value)
    if len(values) == 1:
        count = values.pop()
        return {**_utility(min(1, count / target), basis='vendor_count',
                           refs=sorted({e for m in published for e in m['evidence_refs']})), 'input': count}
    if published:
        return _utility(basis='conflicting_vendor_counts')
    raw = (record or {}).get('raw', '').strip().casefold()
    match = re.fullmatch(r'(?:около\s+)?(\d+(?:\s\d{3})*)(?:\.0+)?\s*\+?', raw)
    if match:
        count = int(re.sub(r'\s+', '', match[1]))
        return {**_utility(min(1, count / target), basis='spreadsheet_count', refs=[record['locator']]),
                'input': record['raw']}
    return _utility(basis='count_unknown_or_mixed_scope', refs=[record['locator']] if record else ())


def _sizing(profiles, target, fallback, retention=None):
    if target is not None:
        matching = []
        for profile in profiles:
            workload = profile['workload']
            measure = workload.get('eps') or {}
            limits = measure.get('value') or {}
            if not isinstance(limits, dict) or measure.get('unit') != 'EPS':
                continue
            if profile.get('conditions') or not profile.get('nodes'):
                continue
            low, high = limits.get('lower'), limits.get('upper')
            if low is None and high is None:
                continue
            if limits.get('kind') == 'exact' and target != (low if low is not None else high):
                continue
            bounds = limits.get('bounds') or {}
            if low is not None and (target < low or target == low and bounds.get('lower_inclusive') is False):
                continue
            if high is not None and (target > high or target == high and bounds.get('upper_inclusive') is False):
                continue
            matching.append(profile)
        if matching:
            refs = [p['profile_id'] for p in matching]
            if retention is not None:
                days = [v['value'] for p in matching for v in [p['workload'].get('retention') or {}]
                        if v.get('unit') == 'days' and isinstance(v.get('value'), (int, float))]
                return _utility(int(max(days) >= retention) if days else None,
                                basis='published_retention' if days else 'retention_unknown', refs=refs)
            return _utility(1, basis='published_workload_match', refs=refs)
    if retention is not None:
        return _utility(basis='retention_unknown')
    refs = [fallback['locator']] if fallback else []
    if target == 10000 and fallback and not any(
            phrase in fallback['raw'].casefold()
            for phrase in ('сведения отсутствуют', 'информация отсутствует')):
        return _utility(0.5, basis='spreadsheet_reference_at_10000_eps', refs=refs)
    return _utility(basis='no_matching_etl_profile', refs=refs)


def _scores(vector, weights):
    weighted = [w * value for w, value in zip(weights, vector)]
    good = dist(weighted, weights)
    bad = dist(weighted, (0,) * len(weights))
    regret = [w - value for w, value in zip(weights, weighted)]
    return (sum(weighted), bad / (good + bad),
            1 - (sum(regret) + max(regret) / max(weights)) / 2)


def _ranks(scores):
    levels = sorted(set(scores.values()), reverse=True)
    return {key: 1 + levels.index(value) for key, value in scores.items()}


def _order(rows, weights):
    values = {key: tuple(round(x, 10) for x in _scores(
        [cells[c]['value'] or 0 for c in weights], tuple(weights.values()))) for key, cells in rows.items()}
    places = [_ranks({key: score[i] for key, score in values.items()}) for i in range(len(METHODS))]
    return {key: {'rank_sum': sum(p[key] for p in places),
                  'methods': {m: {'score': values[key][i], 'rank': places[i][key]}
                              for i, m in enumerate(METHODS)}} for key in values}


def rank_siems(scenario, projection, bundle, requirements, workbook=None, weights=None):
    if not isinstance(requirements, dict) or requirements.get('kii', 'unknown') not in ('yes', 'no', 'unknown'):
        raise ValueError('Требования должны быть объектом с КИИ yes, no или unknown')
    for name in ('gossopka_required', 'on_premise_required', 'use_historical_quotes', 'ha_required', 'multitenancy_required'):
        if not isinstance(requirements.get(name, False), bool):
            raise ValueError(f'{name} должен быть логическим значением')
    workbook = workbook or {}
    profiles = {}
    for profile in bundle['profiles']:
        profiles.setdefault(profile['siem_product_ref'], []).append(profile)
    budget = requirements.get('budget_mrub')
    retention = requirements.get('retention_days')
    event_bytes = requirements.get('event_bytes', 1000)
    deployment_preference = requirements.get('deployment_preference', 'any')
    if deployment_preference not in ('any', 'on_premise', 'saas'):
        raise ValueError('Неизвестный вариант размещения')
    explicit_eps = requirements.get('target_eps')
    coverage_floor = requirements.get('minimum_coverage_percent', 50)
    if type(coverage_floor) not in (int, float) or not 0 <= coverage_floor <= 100:
        raise ValueError('Минимальное покрытие должно быть от 0 до 100%')
    for name, value in (('budget_mrub', budget), ('retention_days', retention), ('target_eps', explicit_eps),
                        ('event_bytes', event_bytes),
                        ('licensed_vcpu', requirements.get('licensed_vcpu')),
                        ('reference_vcpu', requirements.get('reference_vcpu'))):
        if value is not None and (isinstance(value, bool) or not isinstance(value, (int, float))
                                  or not isfinite(value) or value <= 0):
            raise ValueError(f'{name} должен быть положительным конечным числом')
    eps_model = estimate_integrator_eps(scenario)
    eps = explicit_eps or eps_model['planning_eps_with_25pct_reserve']
    average_eps = explicit_eps or (eps_model['totals']['working_eps'] if eps_model['rows'] else None)
    storage_tb = (average_eps * event_bytes * retention * 86400 / 10**12
                  if average_eps is not None and retention and event_bytes else None)
    units = inventory_units(scenario)
    profile = requirements.get('weight_profile')
    extra = workbook_criteria(workbook, typed=profile is not None)
    if profile is not None:
        if weights is not None:
            raise ValueError('Одновременно заданы профиль и плоские веса')
        weights = {**dict.fromkeys(DEFAULT_WEIGHTS.keys() | extra.keys(), 0), **profile_weights(profile, extra)}
    missing_policy = requirements.get('missing_policy', 'legacy')
    if missing_policy not in {'legacy', 'common/1.0'}:
        raise ValueError('Неизвестная политика пропусков')
    option_rows = {'on_premise':'xlsx_22', 'saas':'xlsx_23', 'gossopka':'xlsx_12'} if profile or missing_policy != 'legacy' else {}
    raw_weights = {**DEFAULT_WEIGHTS, **{c: w for c, w in DEFAULT_EXTRA_WEIGHTS.items() if c in extra},
                   **(weights or {})}
    if set(raw_weights) - (DEFAULT_WEIGHTS.keys() | extra.keys()) or any(
            not isinstance(w, (int, float)) or not isfinite(w) or w < 0 for w in raw_weights.values()):
        raise ValueError('Недопустимые веса критериев')
    quotes = requirements.get('quotes_mrub', {})
    valid_ids = {vendor['siem_id'] for vendor in projection['vendors']}
    if not isinstance(quotes, dict) or any(
            key not in valid_ids or isinstance(price, bool) or not isinstance(price, (float, int))
            or not isfinite(price) or price <= 0 for key, price in quotes.items()):
        raise ValueError('КП должны содержать идентификаторы SIEM и положительные суммы в млн ₽')
    results = []
    eligible = {}
    catalog_with_sources = {claim['siem_product_ref'] for claim in bundle['claims']
                            if claim['capability'] in ('collect', 'normalize')}
    by_product = {p['id']: p.get('extensions', []) for p in bundle.get('products', [])}
    for vendor in sorted(projection['vendors'], key=lambda v: v['siem_id']):
        key = vendor['siem_id']
        raw = workbook.get('comparison', {}).get(key, {})
        total, covered = vendor['required_total'], vendor['required_counted']
        refs = sorted({e['claim_ref'] for m in vendor['source_matches']
                       if m['counted_for_coverage'] and m['requirement'] != 'desired' for e in m['evidence']})
        reports = raw.get('reports')
        report_flag = _binary(reports)
        published = by_product.get(vendor['siem_product_ref'], ())
        checks = {}
        if requirements.get('multitenancy_required'):
            record = workbook.get('matrix', {}).get('xlsx_25', {}).get('values', {}).get(key)
            value, state = _option_score(record, typed_key='xlsx_25')
            checks['multitenancy'] = {
                'status': 'fail' if state == 'absent' else 'pass' if value == 1 else 'review',
                'evidence': record,
            }
        for name in ('gossopka', 'on_premise'):
            if requirements.get(f'{name}_required'):
                record = raw.get(name)
                value, state = _option_score(record, gossopka=name == 'gossopka', typed_key=option_rows.get(name))
                checks[name] = {'status': 'fail' if state == 'absent' else 'pass' if value == 1 else 'review',
                                'evidence': record}
        if requirements.get('kii') == 'yes':
            certificate = raw.get('certificate')
            number = _certificate_number(certificate)
            checks['kii'] = {'status': 'pass' if number else 'fail', 'evidence': certificate, 'number': number}
        if budget is not None:
            checks['budget'] = {'status': 'review', 'evidence': None}
        criteria = {
            'coverage': _utility(covered / total if total and vendor['siem_product_ref'] in catalog_with_sources else None,
                                 basis='questionnaire_coverage', refs=refs),
            'sizing': _sizing(profiles.get(vendor['siem_product_ref'], []), eps, raw.get('hardware_at_10000_eps')),
            'reports': (_utility(int(report_flag), basis='spreadsheet',
                                 refs=[reports['locator']]) if report_flag is not None else _utility(basis='unknown')),
            'rules': _count_metric(raw.get('correlation_rules_count'), 1000,
                                   [m for m in published if m['key'] == 'published_correlation_rules_count']),
            'adoption': _count_metric(raw.get('deployments_count'), 500),
        }
        criteria['retention_fit'] = (_sizing(profiles.get(vendor['siem_product_ref'], []), eps, None, retention)
                                     if retention else _utility(basis='not_requested'))
        if requirements.get('ha_required', scenario['deployment'].get('high_availability') is True):
            ha_profiles = [p for p in profiles.get(vendor['siem_product_ref'], [])
                           if (p.get('deployment_scenario') or {}).get('id') == 'scenario:kubernetes_high_availability']
            fit = _sizing(ha_profiles, eps, None, retention)
            platform = scenario['deployment'].get('orchestrator')
            applicable = fit['value'] == 1 and str(platform).casefold() == 'kubernetes'
            checks['ha'] = {'status': 'review',
                            'evidence': fit['evidence'] if applicable else [p['profile_id'] for p in ha_profiles],
                            'basis': 'ha_resources_unchecked' if applicable else 'ha_applicability_unknown'}
        for criterion, field, enabled in (
            ('deployment_fit', deployment_preference, deployment_preference != 'any'),
            ('gossopka_fit', 'gossopka', requirements.get('kii') == 'yes' or requirements.get('gossopka_required')),
        ):
            record = raw.get(field) if enabled else None
            value, basis = _option_score(record, gossopka=field == 'gossopka', typed_key=option_rows.get(field)) if enabled else (None, 'not_requested')
            criteria[criterion] = {**_utility(value, basis=basis, refs=[record['locator']] if record else ()),
                                   'input': record['raw'] if record else None}
        coverage_value = criteria['coverage']['value']
        if coverage_floor > 0 and (coverage_value is None or coverage_value * 100 < coverage_floor):
            checks['coverage'] = {'status': 'fail' if coverage_value is not None else 'review',
                                  'evidence': None, 'minimum': coverage_floor, 'value': coverage_value}
        current_price = quotes.get(key)
        model_price = estimate_price(key, workbook.get('price_anchors', {}).get(key, {}), eps, average_eps,
                                     units, REFERENCE_UNITS, scenario, requirements)
        estimate = current_price or model_price['amount_mrub']
        price_basis = ('entered_quote' if current_price
                       else 'modeled_license' if model_price['amount_mrub'] is not None else 'unknown')
        budget_price = estimate
        if price_basis == 'modeled_license' and model_price['unpriced_modules']:
            budget_price = None
        price_refs = [a['locator'] for a in model_price['anchors'].values()] if price_basis == 'modeled_license' else []
        if budget is not None and budget_price:
            checks['budget'] = {'status': 'fail' if budget_price > budget else 'pass' if current_price else 'review',
                                'evidence': None, 'basis': price_basis}
            if price_basis == 'modeled_license':
                checks['budget']['range_exceeds_budget'] = model_price['upper_mrub'] > budget
        criteria['budget'] = _utility(max(0, 1 - budget_price / budget) if budget and budget_price else None,
                                      basis=price_basis, refs=price_refs)
        inputs = {'coverage': f'{covered}/{total}' if criteria['coverage']['value'] is not None else None,
                  'sizing': eps, 'reports': reports['raw'] if reports else None, 'budget': budget_price,
                  'retention_fit': retention}
        for criterion, raw_input in inputs.items():
            criteria[criterion]['input'] = raw_input
        for criterion in sorted(raw_weights.keys() & extra.keys()):
            definition = extra[criterion]
            cell = workbook['matrix'][criterion]['values'].get(key)
            if 'target' in definition:
                utility = _count_metric(cell, definition['target'])
            elif profile is not None:
                observation = interpret_registered(criterion, cell)
                value = int(observation['value']) if observation['state'] == 'known' else None
                utility = _utility(value, basis='workbook_' + observation['state'], refs=[cell['locator']] if cell else ())
            else:
                utility = _utility(binary_value(cell), basis='workbook_boolean' if cell else 'unknown',
                                   refs=[cell['locator']] if cell else ())
            criteria[criterion] = {**utility, 'input': cell['raw'] if cell else None}
        if ('coverage' not in checks and not any(check['status'] == 'fail' for check in checks.values())
                and (not budget or budget_price)):
            eligible[key] = criteria
        compression = raw.get('storage_compression')
        ratio = re.fullmatch(r'[xх×]\s*(\d+(?:[.,]\d+)?)', (compression or {}).get('raw', '').strip(), re.I)
        factor = float(ratio[1].replace(',', '.')) if ratio else None
        storage = {'raw_tb': storage_tb, 'compression_evidence': compression,
                   'compressed_tb': storage_tb / factor if storage_tb is not None and factor and factor >= 1 else None}
        results.append({'id': key, 'name': vendor['siem_name'], 'covered': covered, 'total': total,
                        'criteria': criteria, 'checks': checks, 'workbook_evidence': raw,
                        'storage': storage,
                        'etl_metrics': list(published),
                        'estimate_mrub': estimate, 'price_basis': price_basis,
                        'model_price': model_price, 'budget_price_mrub': budget_price,
                        'budget_margin_mrub': budget - budget_price if budget and budget_price else None,
                        'version_checks': sum(m['counted_for_coverage'] and m['version_review_required']
                                              for m in vendor['source_matches']),
                        'unmatched': [m['manufacturer_model'] for m in vendor['source_matches']
                                      if not m['counted_for_coverage'] and m['requirement'] != 'desired']})
    active = {key: w for key, w in raw_weights.items() if w > 0
              and any(item['criteria'][key]['value'] is not None for item in results)}
    if missing_policy == 'common/1.0' and eligible:
        active = {k: w for k, w in active.items() if all(cells[k]['value'] is not None for cells in eligible.values())}
    if profile is not None:
        active = {k: w for k, w in profile_weights(profile, extra, active).items() if w > 0}
    if not active:
        raise ValueError('Нет критериев с положительным весом и доступными данными')
    technical = sum(w for c, w in active.items() if c != 'budget')
    budget_share = min(1, active['budget'] / 100) if 'budget' in active and technical else float('budget' in active)
    if profile is None:
        normal = {c: budget_share if c == 'budget' else (1 - budget_share) * w / technical
                  for c, w in active.items()}
    else:
        total = sum(active.values())
        normal = {k: w / total for k, w in active.items()}
    normal = {c: w for c, w in normal.items() if w > 0}
    eligible = {key: cells for key, cells in eligible.items()
                if any(cells[c]['value'] is not None for c in active)
                and any(cells[c]['value'] is not None for c in ('coverage', 'sizing', 'reports', 'rules'))}
    ranks = _order(eligible, normal)
    overall = _ranks({key: -r['rank_sum'] for key, r in ranks.items()})
    technical_weights = {c: w for c, w in active.items() if c != 'budget'}
    technical_ranks = {}
    if technical_weights:
        total_weight = sum(technical_weights.values())
        technical_weights = {c: w / total_weight for c, w in technical_weights.items()}
        technical_rows = {item['id']: item['criteria'] for item in results
                          if any(item['criteria'][c]['value'] is not None for c in technical_weights)}
        technical_ranks = _ranks({k: -r['rank_sum'] for k, r in _order(technical_rows, technical_weights).items()})
    sensitivity = {}
    for criterion in normal:
        perturbed = {k: w * (2 if k == criterion else 1) for k, w in normal.items()}
        perturbed = {k: w / sum(perturbed.values()) for k, w in perturbed.items()}
        sensitivity[criterion] = _ranks({k: -r['rank_sum'] for k, r in _order(eligible, perturbed).items()})
    for item in results:
        key = item['id']
        item['rank'] = overall.get(key)
        item['technical_rank'] = technical_ranks.get(key)
        item['methods'] = ranks[key]['methods'] if key in ranks else {}
        item['sensitivity'] = {c: s[key] for c, s in sensitivity.items() if key in s}
        item['known_weight'] = sum(w for c, w in normal.items() if item['criteria'][c]['value'] is not None)
        for criterion, cell in item['criteria'].items():
            cell['weight'] = normal.get(criterion, 0)
            cell['points'] = 100 * cell['weight'] * (cell['value'] or 0)
        item['ranking_status'] = ('ranked' if key in ranks else 'excluded'
                                  if any(c['status'] == 'fail' for c in item['checks'].values())
                                  else 'unpriced' if budget and not item['budget_price_mrub']
                                  else 'insufficient_data')
    policy = 'selection/grouped/1.0' if profile is not None else POLICY
    if missing_policy != 'legacy':
        policy += '+common/1.0'
    return {'policy': policy, 'projection_policy': projection['policy_version'],
            'catalog_digest': projection['dataset_digest'],
            'input_digest': _digest([scenario, requirements, workbook, normal]),
            'target_eps': eps, 'average_eps_for_licensing': average_eps, 'inventory_units': units,
            'storage_estimate_tb_raw': storage_tb,
            'minimum_coverage_percent': coverage_floor, 'eps_basis': 'entered' if explicit_eps else 'estimated',
            'requirements': requirements, 'weights': normal,
            'criterion_rules': {**CRITERIA, **{c: extra[c]['formula'] for c in raw_weights if c in extra}},
            'criterion_labels': {c: extra[c]['label'] for c in raw_weights if c in extra},
            'vendors': sorted(results, key=lambda item: (item['rank'] is None, item['rank'] or 0, item['id']))}
