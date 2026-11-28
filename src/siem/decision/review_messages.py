"""Translate the existing admission checks into actions for the questionnaire owner."""


def review_messages(vendor):
    issues = []
    for key, check in vendor['checks'].items():
        if check['status'] == 'pass':
            continue
        if key == 'budget':
            if check['status'] == 'fail':
                reason, action = 'over_budget', 'Цена превышает бюджет. Пересмотрите состав поставки или лимит.'
            elif vendor['budget_price_mrub'] is None:
                reason, action = 'quote_missing', 'Запросите цену полной поставки, включая необходимые модули.'
            elif check.get('range_exceeds_budget'):
                reason, action = 'price_range', 'Верхняя граница расчёта выше бюджета. Уточните цену поставки.'
            else:
                reason, action = 'estimated_price', 'Расчётная цена укладывается в бюджет. Подтвердите её коммерческим предложением.'
        elif key == 'coverage':
            reason = 'coverage_floor' if check['status'] == 'fail' else 'coverage_unknown'
            action = (f"Покрытие ниже заданного порога {check['minimum']:g}%." if reason == 'coverage_floor'
                      else 'Проверьте каталог источников и наличие обязательных строк в опроснике.')
        elif key == 'kii':
            reason, action = 'certificate_missing', 'Для допуска по условию КИИ требуется подтверждённый номер сертификата.'
        elif key == 'ha':
            reason = check['basis']
            action = ('Найден профиль HA для нагрузки. Сверьте состав узлов, CPU, память и диски.'
                      if reason == 'ha_resources_unchecked' else
                      'Уточните аппаратный профиль HA для заданной нагрузки, платформы и срока хранения.')
        else:
            reason = f"{key}_{check['status']}"
            label = {'gossopka': 'ГосСОПКА', 'multitenancy': 'мультитенантности'}.get(key, 'локального размещения')
            action = (f'Требование {label} не выполнено.' if check['status'] == 'fail'
                      else f'Уточните условия {label} для выбранной поставки.')
        category = ('mismatch' if check['status'] == 'fail' and reason != 'certificate_missing' else
                    'estimate' if reason in {'estimated_price', 'price_range'} else 'insufficient_evidence')
        blocking = check['status'] == 'fail' or reason in {'quote_missing', 'coverage_unknown'}
        issues.append({'code': reason, 'requirement': key, 'category': category,
                       'severity': 'blocking' if blocking else 'review',
                       'status': check['status'], 'evidence': check.get('evidence'), 'action': action})
    return issues
