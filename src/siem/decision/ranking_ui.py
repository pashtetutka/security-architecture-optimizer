"""Streamlit controls and charts for the research ranking."""
import json
from io import BytesIO
from pathlib import Path
from zipfile import BadZipFile
from xml.etree.ElementTree import ParseError

import altair as alt
import pandas as pd
import streamlit as st

from .ranking import DEFAULT_WEIGHTS, METHODS, rank_siems
from .comparison import comparison_rows
from .criteria import DEFAULT_EXTRA_WEIGHTS, workbook_criteria
from .workbook import read_workbook
from .preferences import GROUPS, PROFILES, VERSION, criterion_groups
from .review_messages import review_messages


LABELS = {'coverage': 'Источники', 'sizing': 'Профиль нагрузки',
          'reports': 'Готовые отчёты', 'budget': 'Бюджет',
          'rules': 'Готовые правила', 'adoption': 'Внедрения',
          'weighted_sum': 'Взвешенная сумма', 'topsis': 'TOPSIS',
          'vikor': 'VIKOR', 'gossopka': 'ГосСОПКА',
          'on_premise': 'Локальная установка', 'kii': 'Сертификат ФСТЭК',
          'multitenancy': 'Мультитенантность',
          'deployment_fit': 'Способ размещения', 'gossopka_fit': 'Готовность ГосСОПКА',
          'retention_fit': 'Подтверждённый срок хранения'}
PRICE_LABELS = {'entered_quote': 'Введённое КП', 'modeled_license': 'Расчёт по модели лицензии',
                'unknown': 'Цена неизвестна'}


def _nullable_input(label, value, *, step, key, placeholder='Если известно', help=None):
    numeric = type(step)
    return st.number_input(label, value=numeric(value) if value else None, min_value=numeric(0),
                           step=step, key=key, placeholder=placeholder, help=help) or None


def ranking_panel(root: Path, scenario: dict, projection: dict, bundle: dict, workspace_key=None):
    st.header('Выбор SIEM')
    identifier = scenario['scenario_id']
    key = f"selection-{workspace_key or identifier}"
    defaults = json.loads((root / 'data/examples/selection_requirements.json').read_text(encoding='utf8'))
    defaults = {} if (workspace_key or '').startswith('import-') else defaults.get(identifier, {})
    saved = st.session_state.get(f'{key}-saved', {})
    defaults = {**defaults, **saved.get('requirements', {})}
    workbook_path = root / 'SIEManal.xlsx'
    workbook = {}
    if workbook_path.is_file():
        try:
            workbook = read_workbook(workbook_path)
        except (ValueError, KeyError, StopIteration, OSError, BadZipFile, ParseError) as exc:
            st.warning(f'Сравнительная книга не прочитана ({exc}). Расчёт использует каталог ETL.')
    if not workbook:
        uploaded_book = st.file_uploader('Книга SIEManal.xlsx для расчёта цен', type=['xlsx'], key=f'{key}-workbook')
        if uploaded_book is not None:
            try:
                workbook = read_workbook(BytesIO(uploaded_book.getvalue()))
            except (ValueError, KeyError, StopIteration, OSError, BadZipFile, ParseError) as exc:
                st.warning(f'Сравнительная книга не прочитана ({exc}).')
    with st.expander('Требования организации', expanded=True):
        col1, col2, col3 = st.columns(3)
        with col1:
            budgets = _nullable_input('Бюджет, млн ₽', defaults.get('budget_mrub'),
                                      step=0.5, key=f'{key}-budget', placeholder='Если есть лимит',
                                      help='Например, 0,5 означает 500 000 ₽. С этим лимитом сравниваются расчётные цены или введённые коммерческие предложения.')
            kii_options = {'unknown': 'Не определено', 'yes': 'Да', 'no': 'Нет'}
            kii = st.selectbox('Объект КИИ в контуре внедрения', list(kii_options),
                               index=list(kii_options).index(defaults.get('kii', 'unknown')),
                               format_func=kii_options.get, key=f'{key}-kii',
                               help='Для ответа «Да» требуется номер сертификата ФСТЭК в сравнительном справочнике.')
            multitenancy = st.checkbox('Нужна мультитенантность', defaults.get('multitenancy_required', False),
                                       key=f'{key}-multitenancy',
                                       help='Отметьте, если в одной SIEM нужны изолированные контуры с отдельным доступом к данным, например для компаний холдинга.')
        with col2:
            target = _nullable_input('Событий в секунду (EPS)', defaults.get('target_eps'), step=100, key=f'{key}-eps',
                                     placeholder='Оценить по источникам', help='Если известна целевая нагрузка, укажите её. Иначе приложение оценит нагрузку по введённым типам и количеству источников.')
            days = _nullable_input('Срок хранения журналов, дней', defaults.get('retention_days'),
                                   step=1, key=f'{key}-retention', help='Сколько дней события должны оставаться доступными. Вместе с нагрузкой и средним размером события используется для оценки объёма хранения.')
            event_bytes = (st.number_input('Средний размер события, байт', min_value=1, value=defaults.get('event_bytes', 1000),
                                           step=100, key=f'{key}-event-bytes') if days else 1000)
        with col3:
            gossopka = st.checkbox('Требуется ГосСОПКА', defaults.get('gossopka_required', False), key=f'{key}-gos')
            modes = {'any': 'Любой', 'on_premise': 'Локально, на своей инфраструктуре', 'saas': 'Облачный сервис (SaaS)'}
            preferred = defaults.get('deployment_preference', 'on_premise' if defaults.get('on_premise_required') else 'any')
            placement = st.selectbox('Предпочтительный способ размещения', list(modes),
                                     index=list(modes).index(preferred), format_func=modes.get,
                                     key=f'{key}-placement')
            coverage_floor = st.slider('Минимальное покрытие источников, %', 0, 100, defaults.get('minimum_coverage_percent', 50),
                                       key=f'{key}-coverage-floor',
                                       help='Варианты ниже порога отображаются в таблице без места.')
            ha_required = st.checkbox('Требуется отказоустойчивое развёртывание (HA)',
                                      defaults.get('ha_required', scenario['deployment'].get('high_availability') is True),
                                      key=f'{key}-ha', help='Отметьте, если SIEM должна продолжать работу при отказе узла. При оценке учитываются сведения об отказоустойчивом развёртывании.')
    with st.expander('Заменить расчётную цену своим КП'):
        st.caption('Заполните только те цены, на которые у вас есть коммерческое предложение. Укажите сумму в млн ₽ за сравнимую поставку. Пустое поле оставляет автоматическую оценку.')
        price_cols = st.columns(3)
        quotes = {}
        for i, vendor in enumerate(projection['vendors']):
            with price_cols[i % len(price_cols)]:
                price = _nullable_input(vendor['siem_name'], defaults.get('quotes_mrub', {}).get(vendor['siem_id']), step=0.1,
                                        key=f"{key}-price-{vendor['siem_id']}")
                if price is not None:
                    quotes[vendor['siem_id']] = price
        licensed_vcpu = reference_vcpu = None
        if 'p09' not in quotes and st.checkbox('Уточнить виртуальную лицензию UserGate', bool(defaults.get('licensed_vcpu') or defaults.get('reference_vcpu')), key=f'{key}-usergate-license'):
            st.caption('Для пересчёта нужны оба числа. Если их нет, можно указать готовую цену UserGate выше.')
            licensed_vcpu = _nullable_input('Ядра ВМ для этой установки', defaults.get('licensed_vcpu'), step=1, key=f'{key}-vcpu')
            reference_vcpu = _nullable_input('Ядра ВМ в исходном КП', defaults.get('reference_vcpu'), step=1, key=f'{key}-ref-vcpu')
    use_budget = budgets is not None and bool(quotes or workbook.get('price_anchors'))
    profiles = {'legacy': 'Действующая методика', **{k: v[0] for k, v in PROFILES.items()}}
    prior = defaults.get('weight_profile') or {}
    mode = st.selectbox('Профиль предпочтений', list(profiles), index=list(profiles).index(prior.get('id', 'legacy')),
                        format_func=profiles.get, key=f'{key}-profile')
    extra = workbook_criteria(workbook, typed=mode != 'legacy')
    labels = {**LABELS, **{c: definition['label'] for c, definition in extra.items()}}
    if mode == prior.get('id'):
        missing = set(prior.get('criteria', {})) - criterion_groups(extra).keys()
    elif mode == 'legacy':
        missing = set(saved.get('weights') or {}) - (DEFAULT_WEIGHTS.keys() | extra.keys())
    else:
        missing = set()
    if missing:
        st.error('В текущей книге отсутствуют сохранённые критерии: ' + ', '.join(sorted(missing))
                 + '. Загрузите исходную книгу или выберите другой профиль.')
        st.download_button('Сохранить анкету с исходными весами', json.dumps({
            'schema_version':'questionnaire/1.0', 'scenario':scenario,'settings':saved},
            ensure_ascii=False, indent=2), file_name=f'{identifier}_questionnaire.json', mime='application/json')
        return
    profile = None
    weights = None
    common = st.checkbox('Сравнивать только по критериям, известным для всех допущенных SIEM',
                         defaults.get('missing_policy') == 'common/1.0', key=f'{key}-common')
    if not common:
        st.caption('Пропуск даёт нулевой вклад. При неполной документации балл может оказаться ниже. Доля критериев с данными показывает, какая часть веса подтверждена.')
    if mode != 'legacy':
        profile = _profile_editor(mode, extra, labels, key, prior)
    else:
        with st.expander('Веса критериев'):
            cols = st.columns(3)
            saved_weights = saved.get('weights') or {}
            weights = {name: cols[i % len(cols)].slider(LABELS[name], 0, 100, saved_weights.get(name, weight), key=f'{key}-w-{name}')
                       for i, (name, weight) in enumerate(DEFAULT_WEIGHTS.items()) if name != 'budget' or use_budget}
            if extra:
                defaults_extra = [c for c in DEFAULT_EXTRA_WEIGHTS if c in extra]
                selected_criteria = st.multiselect('Дополнительные критерии из сравнительной матрицы', list(extra),
                                                   default=([k for k in extra if saved_weights.get(k, 0)] if saved_weights else defaults_extra), format_func=labels.get,
                                                   key=f'{key}-extra')
                weights.update({c: 0 for c in defaults_extra})
                for i, criterion in enumerate(selected_criteria):
                    weights[criterion] = cols[i % len(cols)].slider(labels[criterion], 0, 25, saved_weights.get(criterion, 1),
                                                                 key=f'{key}-w-{criterion}')
    requirements = {'budget_mrub': budgets, 'kii': kii, 'target_eps': target, 'retention_days': days,
                    'gossopka_required': gossopka, 'deployment_preference': placement, 'event_bytes': event_bytes,
                    'minimum_coverage_percent': coverage_floor, 'licensed_vcpu': licensed_vcpu,
                    'reference_vcpu': reference_vcpu, 'quotes_mrub': quotes}
    if profile:
        requirements['weight_profile'] = profile
    if common:
        requirements['missing_policy'] = 'common/1.0'
    if ha_required or scenario['deployment'].get('high_availability') is True:
        requirements['ha_required'] = ha_required
    if multitenancy:
        requirements['multitenancy_required'] = True
    settings = {'requirements': requirements, 'weights': weights}
    st.session_state[f'{key}-saved'] = settings
    portable = {k: v for k, v in scenario.items() if not k.startswith('_')}
    st.download_button('Сохранить опросник и параметры оценки', json.dumps({
        'schema_version': 'questionnaire/1.0', 'scenario': portable, 'settings': settings},
        ensure_ascii=False, indent=2), file_name=f'{identifier}_questionnaire.json', mime='application/json')
    try:
        result = rank_siems(scenario, projection, bundle, requirements, workbook, weights)
    except ValueError as exc:
        st.error(str(exc))
        return
    ranked = [v for v in result['vendors'] if v['rank'] is not None]
    c1, c2, c3 = st.columns(3)
    leaders = [v for v in ranked if v['rank'] == 1]
    c1.metric('Лидер по текущим данным', leaders[0]['name'] if len(leaders) == 1
              else f'1-е место делят {len(leaders)} SIEM' if leaders else 'Нет кандидатов')
    c2.metric('Нагрузка' if target else 'Оценка с резервом', f"{result['target_eps']:,.0f} EPS"
              if result['target_eps'] is not None else 'Неизвестно')
    c3.metric('Бюджет', f'{budgets:g} млн ₽' if budgets else 'Не задан',
              f'{sum(v["budget_price_mrub"] is not None for v in result["vendors"])} КП для сверки' if budgets else None,
              delta_color='off')
    if budgets and not use_budget:
        st.info('Для прогноза нужны тарифные ориентиры из SIEManal.xlsx или введённое КП.')
    if budgets and use_budget and not ranked:
        st.warning('При текущих условиях и имеющихся данных нет кандидатов для рекомендации.')
    if kii == 'unknown':
        st.info('Уточните статус КИИ, чтобы применить фильтр по сертификату ФСТЭК.')
    if result['storage_estimate_tb_raw'] is not None:
        st.caption(f'За {days:g} дней при {result["average_eps_for_licensing"]:g} EPS и {event_bytes:g} байт на событие '
                   f'получится около {result["storage_estimate_tb_raw"]:.2f} ТБ сырых событий. '
                   'Сжатие, индексы и реплики рассчитываются при подборе хранилища.')
    if leaders:
        lead = leaders[0]
        st.caption(f'{lead["name"]} покрывает {lead["covered"]} из {lead["total"]} обязательных позиций. '
                   f'У {lead["version_checks"]} зачтённых позиций есть вопросы к версии.')
        if lead['unmatched']:
            st.caption('Уточнить по источникам: ' + ', '.join(lead['unmatched'][:4])
                       + (f' и ещё {len(lead["unmatched"]) - 4}' if len(lead['unmatched']) > 4 else ''))
        places = list(lead['sensitivity'].values())
        st.caption(f'При удвоении веса одного из критериев место {lead["name"]} — от {min(places)} до {max(places)}.')
    st.dataframe(pd.DataFrame([{
        'Место': v['rank'], 'SIEM': v['name'],
        'Техническое место': v['technical_rank'],
        'Источники': f"{v['covered']}/{v['total']}" if v['criteria']['coverage']['value'] is not None else 'Нет данных',
        'Баллы из 100': round(100 * v['methods']['weighted_sum']['score'], 1) if v['rank'] else None,
        'Доля критериев с данными': f'{v["known_weight"]:.0%}',
        'Предварительное КП, млн ₽': v['budget_price_mrub'],
        'Источник цены': PRICE_LABELS[v['price_basis']],
        'Запас бюджета, млн ₽': round(v['budget_margin_mrub'], 2) if v['budget_margin_mrub'] is not None else None,
        'Условия': ' '.join(issue['action'] for issue in review_messages(v)) or (
            'Недостаточно технических данных' if v['rank'] is None else 'Условия допуска выполнены'),
    } for v in result['vendors']]), hide_index=True)
    actions = {}
    for vendor in result['vendors']:
        for issue in review_messages(vendor):
            actions.setdefault((issue['severity'], issue['action']), []).append(vendor['name'])
    if actions:
        with st.expander('Что нужно уточнить для выбора'):
            st.dataframe([{'Влияние': 'Исключает из рейтинга' if severity == 'blocking' else 'Требует уточнения',
                           'Действие': action, 'SIEM': ', '.join(names)} for (severity, action), names in sorted(actions.items())],
                         hide_index=True)
    st.caption('Техническое место сравнивает доступные технические данные независимо от цены и порогов допуска.')
    with st.expander('Предварительные КП по вендорам'):
        st.caption('Ниже показаны автоматически рассчитанные цены. Ручное КП заменяет расчёт для выбранной SIEM.')
        anchors = sum('quote' in entry for entry in workbook.get('price_anchors', {}).values())
        if anchors:
            st.caption(f'Исходные цены прочитаны из SIEManal.xlsx для {anchors} SIEM.')
        else:
            st.warning(f'Исходные цены не загружены. Ожидаемый файл: {workbook_path}')
        st.dataframe(pd.DataFrame([{
            'SIEM': v['name'], 'Предварительное КП, млн ₽': (
                f'{v["budget_price_mrub"]:.2f}' if v['budget_price_mrub'] is not None else 'Нет оценки'),
            'Источник цены': PRICE_LABELS[v['price_basis']],
            'Нижняя оценка, млн ₽': v['model_price'].get('lower_mrub'),
            'Верхняя оценка, млн ₽': v['model_price'].get('upper_mrub'),
            'Основание': v['model_price']['scope'],
            'Что требуется уточнить': (('Нужна цена отдельного модуля ГосСОПКА'
                                        if v['model_price'].get('unpriced_modules')
                                        else v['model_price'].get('unavailable_reason'))
                                       if v['budget_price_mrub'] is None else None),
        } for v in result['vendors']]), hide_index=True)
    if ranked:
        scores, budget_tab, criteria, methods, sensitivity, data = st.tabs([
            'Разбор оценки', 'Сравнение цен', 'Матрица критериев', 'Сравнение методов',
            'Чувствительность', 'Доказательства',
        ])
        order = [v['name'] for v in ranked]
        with scores:
            st.caption('Строки отсортированы по взвешенной сумме. Цвет показывает вклад критерия. '
                       'Общее место по трём методам показано в таблице выше.')
            weighted_order = [vendor['name'] for vendor in sorted(
                ranked, key=lambda vendor: (-vendor['methods']['weighted_sum']['score'], vendor['id']))]
            frame = pd.DataFrame([{'SIEM': v['name'], 'Критерий': labels[c],
                                   'Баллы': 100 * w * (v['criteria'][c]['value'] or 0)}
                                  for v in ranked for c, w in result['weights'].items()])
            if profile:
                assignment = criterion_groups(extra)
                by_label = {labels[c]: GROUPS[g] for c,g in assignment.items()}
                frame['Критерий'] = frame['Критерий'].map(by_label)
                frame = frame.groupby(['SIEM', 'Критерий'], as_index=False)['Баллы'].sum()
            st.altair_chart(alt.Chart(frame).mark_bar(cornerRadiusEnd=3).encode(
                y=alt.Y('SIEM:N', sort=weighted_order, title=None, axis=alt.Axis(labelOverlap=False)),
                x=alt.X('Баллы:Q', title='Взвешенная сумма, баллы из 100', scale=alt.Scale(domain=[0, 100])),
                color=alt.Color('Критерий:N', scale=alt.Scale(scheme='tableau20')),
                tooltip=['SIEM', 'Критерий', alt.Tooltip('Баллы:Q',format='.2f')]).properties(height=max(180, 29 * len(order))))
            unmatched = [matches[0]['manufacturer_model'] for matches in
                         zip(*(v['source_matches'] for v in projection['vendors']))
                         if matches[0]['requirement'] != 'desired'
                         and not any(m['counted_for_coverage'] for m in matches)]
            if unmatched:
                st.info('В текущем каталоге ни одна SIEM не закрывает следующие строки: ' + ', '.join(unmatched))
        with budget_tab:
            _budget_chart(result['vendors'], budgets)
        with criteria:
            st.caption('100 — критерий выполнен по текущим данным. Серый цвет показывает, где сведений нет.')
            visible = result['weights'].keys()
            if profile:
                sections = {key: extra[key]['group'] if key in extra else 'Основные критерии' for key in visible}
                section = st.selectbox('Раздел критериев', sorted(set(sections.values()), key=lambda s: (s!='Основные критерии',s)),
                                       key=f'{key}-heat-section')
                visible = {c for c, group in sections.items() if group == section}
            frame = pd.DataFrame([{'SIEM': v['name'], 'Критерий': labels[c],
                                   'Оценка': round(100 * cells['value']) if cells['value'] is not None else -1,
                                   'Значение': f'{cells["value"]:.0%}' if cells['value'] is not None else 'Нет данных'}
                                  for v in ranked for c, cells in v['criteria'].items()
                                  if c in visible])
            base = alt.Chart(frame).encode(x=alt.X('Критерий:N', title=None),
                                           y=alt.Y('SIEM:N', sort=order, title=None,
                                                   axis=alt.Axis(labelOverlap=False)))
            chart = base.mark_rect(stroke='white', strokeWidth=1).encode(color=alt.condition(
                alt.datum['Оценка'] < 0, alt.value('#dce3e8'),
                alt.Color('Оценка:Q', scale=alt.Scale(domain=[0, 100], range=['#eef6f5', '#77bcb4']))),
                tooltip=['SIEM', 'Критерий', 'Значение'])
            st.altair_chart(chart + base.mark_text(color='#19303e').encode(text='Значение:N'))
        with methods:
            frame = pd.DataFrame([{'SIEM': v['name'], 'Метод': LABELS[m], 'Место': v['methods'][m]['rank']}
                                  for v in ranked for m in METHODS])
            _heatmap(frame, 'Метод', order)
        with sensitivity:
            st.caption('Столбец показывает место при удвоении веса указанного критерия. Остальные веса сохраняют пропорции.')
            sensitivity_keys = result['weights'].keys()
            if profile:
                section = st.selectbox('Раздел для проверки чувствительности', sorted(set(sections.values())),
                                       key=f'{key}-sensitivity-section')
                sensitivity_keys = {c for c, group in sections.items() if group == section}
            frame = pd.DataFrame([{'SIEM': v['name'], 'Вес ×2': labels[c], 'Место': rank}
                                  for v in ranked for c, rank in v['sensitivity'].items() if c in sensitivity_keys])
            _heatmap(frame, 'Вес ×2', order)
        with data:
            choice = st.selectbox('SIEM', order, key=f'{key}-evidence')
            vendor = next(v for v in ranked if v['name'] == choice)
            st.json({k: v for k, v in vendor.items() if k in ('criteria', 'checks', 'workbook_evidence')}, expanded=1)
    else:
        _budget_chart(result['vendors'], budgets)
    _expanded_analysis(result, key, labels)
    _comparison_panel(workbook, bundle, projection, result, key)
    st.download_button('Скачать расчёт JSON', json.dumps(result, ensure_ascii=False, indent=2),
                       file_name=f'{identifier}_ranking.json', mime='application/json', key=f'{key}-download')


def _profile_editor(mode, extra, labels, key, prior):
    prefix = f'{key}-profile-{mode}'
    base = dict(zip(GROUPS, PROFILES[mode][1]))
    stored = prior if prior.get('id') == mode else {}
    profile = {'version': VERSION, 'id': mode, 'groups': {}, 'criteria': {}}
    with st.expander('Настроить группы и отдельные критерии'):
        st.caption('Экспертные веса групп задают их долю в оценке. Внутри группы доступные критерии делят её вес пропорционально приоритетам. Ноль отключает пункт.')
        if st.button('Сбросить веса профиля', key=f'{prefix}-reset'):
            for widget in list(st.session_state):
                if widget.startswith(f'{prefix}-weight-') or widget.startswith(f'{prefix}-table-'):
                    del st.session_state[widget]
            stored = {}
        groups = criterion_groups(extra)
        for group, title in GROUPS.items():
            value = st.number_input(title, 0, 100, int(stored.get('groups', {}).get(group, base[group])),
                                    key=f'{prefix}-weight-{group}')
            if value != base[group]:
                profile['groups'][group] = value
        rows = [{'ID': k, 'Группа': GROUPS[g], 'Критерий': labels[k],
                 'Приоритет': stored.get('criteria', {}).get(k, 1)} for k, g in groups.items()]
        # Keep the editor input stable while its own edit delta is active.
        source_key = f'{prefix}-table-input'
        if source_key not in st.session_state:
            st.session_state[source_key] = rows
        table = st.data_editor(pd.DataFrame(st.session_state[source_key]), hide_index=True,
                               disabled=['ID', 'Группа', 'Критерий'], key=f'{prefix}-table-editor',
                               column_config={'Приоритет': st.column_config.NumberColumn(min_value=0, max_value=100, step=1, required=True)})
        profile['criteria'] = {r['ID']: int(r['Приоритет']) for r in table.to_dict('records') if r['Приоритет'] != 1}
        if profile['groups'] or profile['criteria']:
            st.caption('Пользовательская настройка профиля')
    return profile


def _budget_chart(vendors, budget):
    rows = [{'SIEM': v['name'], 'Цена': v['budget_price_mrub'],
             'Источник цены': PRICE_LABELS[v['price_basis']],
             'Запас': v['budget_margin_mrub']} for v in vendors if v['budget_price_mrub'] is not None]
    if not rows:
        st.info('График появится, когда будет доступна расчётная цена или введённое КП.')
        return
    frame = pd.DataFrame(rows)
    frame['Сумма'] = frame['Цена'].map(lambda price: f'{price:.2f}'.replace('.', ','))
    frame['Статус'] = frame['Цена'].map(
        lambda price: 'В пределах бюджета' if budget is not None and price <= budget else 'Выше бюджета')
    ceiling = max(frame['Цена'].max(), budget or 0)
    x = alt.X('Цена:Q', title='Стоимость, млн ₽', scale=alt.Scale(domain=[0, ceiling * 1.17]),
              axis=alt.Axis(grid=True, tickCount=6))
    base = alt.Chart(frame).encode(
        y=alt.Y('SIEM:N', sort=alt.SortField('Цена'), title=None,
                axis=alt.Axis(labelLimit=220, labelOverlap=False)),
        x=x,
        tooltip=['SIEM', alt.Tooltip('Цена:Q', title='Цена, млн ₽', format='.2f'), 'Источник цены']
        + ([alt.Tooltip('Запас:Q', title='Запас бюджета, млн ₽', format='.2f')] if budget is not None else []),
    )
    color = alt.value('#487f9d') if budget is None else alt.Color(
        'Статус:N', title=None, legend=alt.Legend(orient='top'),
        scale=alt.Scale(domain=['В пределах бюджета', 'Выше бюджета'], range=['#148477', '#bd6949']))
    chart = base.mark_bar(size=16, cornerRadiusEnd=4).encode(color=color)
    if budget is not None:
        chart += alt.Chart(pd.DataFrame({'Цена': [budget]})).mark_rule(
            color='#6b7480', strokeDash=[4, 4], strokeWidth=2
        ).encode(x=x, tooltip=[alt.Tooltip('Цена:Q', title='Бюджет, млн ₽', format='.2f')])
        st.caption(f'Пунктир — бюджет {budget:g} млн ₽.')
    chart += base.mark_text(align='left', dx=7, fontSize=12).encode(text='Сумма:N')
    st.altair_chart(chart.properties(height=max(130, 29 * len(rows))).configure_view(stroke=None))


def _expanded_analysis(result, key, labels):
    with st.expander('Расширенный анализ · матрица и формулы'):
        st.caption('Вклад в взвешенную сумму = 100 × нормированная оценка × доля веса. Итоговое место объединяет три метода.')
        rows = pd.DataFrame([{
            'SIEM': v['name'], 'Критерий': labels[c], 'Исходное значение': str(cell['input'])
            if cell.get('input') is not None else 'Нет данных',
            'Нормированная оценка': cell['value'], 'Вес, %': 100 * cell['weight'],
            'Вклад, баллы': cell['points'], 'Формула': result['criterion_rules'][c],
            'Источник': ' · '.join(cell['evidence']),
        } for v in result['vendors'] for c, cell in v['criteria'].items()])
        st.dataframe(rows.pivot(index='SIEM', columns='Критерий', values='Вклад, баллы').round(2))
        names = {v['name']: v for v in result['vendors']}
        name = st.selectbox('Разобрать расчёт по SIEM', list(names), key=f'{key}-expanded-vendor')
        st.dataframe(rows[rows['SIEM'] == name].drop(columns='SIEM'), hide_index=True)
        vendor = names[name]
        storage = vendor['storage']
        if storage['compressed_tb'] is not None:
            record = storage['compression_evidence']
            st.caption(f'По ориентиру сжатия {record["raw"]} из {record["locator"]} '
                       f'объём событий составит около {storage["compressed_tb"]:.2f} ТБ. '
                       'Индексы, реплики и резерв диска считаются отдельно.')
        if vendor['methods']:
            st.dataframe(pd.DataFrame([{'Метод': LABELS[m], 'Оценка': r['score'], 'Место': r['rank']}
                                        for m, r in vendor['methods'].items()]), hide_index=True)
        model = vendor['model_price']
        st.caption(model['scope'])
        if model['source']:
            st.link_button('Основание модели лицензирования', model['source'])
        if model['amount_mrub'] is not None:
            st.caption(f'Лицензионный объём: {model["input_units"]:g}, исходный: {model["reference_units"]:g}. '
                       f'Оценка {model["amount_mrub"]:g} млн ₽, диапазон '
                       f'{model["lower_mrub"]:g}–{model["upper_mrub"]:g} млн ₽. '
                       f'Историческое КП: {model["reference_quote_mrub"]:g} млн ₽.')
            if model.get('extrapolated') or model.get('unpriced_modules'):
                st.warning('Оценка требует уточнения из-за экстраполяции или отдельного модуля.')
        else:
            st.caption(model['unavailable_reason'] + '.')
        reference = [{'Показатель': m['key'], 'Значение': m['value']['raw'],
                      'Основание': 'ETL: ' + ' · '.join(m['evidence_refs'])}
                     for m in vendor['etl_metrics'] if m['type'] == 'quantity']
        reference.extend({'Показатель': field, 'Значение': cell['raw'], 'Основание': cell['locator']}
                         for field, cell in vendor['workbook_evidence'].items())
        if reference:
            st.subheader('Дополнительные данные по вендору')
            st.dataframe(pd.DataFrame(reference), hide_index=True)
        st.download_button('Скачать матрицу критериев CSV', rows.to_csv(index=False, sep=';').encode('utf-8-sig'),
                           file_name='siem_criteria.csv', mime='text/csv', key=f'{key}-matrix-csv')


def _comparison_panel(workbook, bundle, projection, result, key):
    with st.expander('Полная сравнительная матрица SIEM'):
        rows = pd.DataFrame(comparison_rows(workbook, bundle, projection, result))
        st.caption(f'{rows["ID"].nunique()} показателей по {len(result["vendors"])} SIEM. Пустая ячейка означает отсутствие сведений.')
        sections = rows['Раздел'].drop_duplicates().tolist()
        section = st.selectbox('Раздел матрицы', sections, key=f'{key}-matrix-section')
        query = st.text_input('Поиск показателя по всем разделам', key=f'{key}-matrix-search').strip()
        subset = rows[rows['Показатель'].str.contains(query, case=False, regex=False)] if query else rows[rows['Раздел'] == section]
        if subset.empty:
            st.info('Показатели не найдены.')
        else:
            table = subset.pivot(index=['Раздел', 'Показатель', 'ID'], columns='SIEM', values='Значение')
            table = table.reindex(columns=[v['name'] for v in result['vendors']])
            st.dataframe(table.droplevel('ID'))
            if 'Тип' in subset and subset['Тип'].notna().any():
                if st.checkbox('Показать трактовку значений и координаты в книге', key=f'{key}-matrix-details'):
                    details = subset.dropna(subset=['Тип']).drop(columns=['Раздел']).astype('string')
                    details['Статус значения'] = details['Статус значения'].replace({
                        'known':'Определено', 'qualified':'Действует при условии',
                        'unknown':'Нет однозначного значения', 'not_applicable':'Неприменимо'})
                    details['Причина'] = details['Причина'].replace({
                        'missing':'Нет сведений', 'requires_interpretation':'Требуется разбор исходного текста',
                        'unregistered_metric':'Новый показатель', 'see_source_conditions':'См. условие в исходной ячейке',
                        'ambiguous_marker':'Обозначение неоднозначно'}) if 'Причина' in details else None
                    st.dataframe(details, hide_index=True)
        st.download_button('Скачать всю сравнительную матрицу CSV',
                           rows.to_csv(index=False, sep=';').encode('utf-8-sig'),
                           file_name='siem_full_comparison.csv', mime='text/csv', key=f'{key}-full-csv')


def _heatmap(frame, x, order):
    base = alt.Chart(frame).encode(x=alt.X(f'{x}:N', title=None),
                                   y=alt.Y('SIEM:N', sort=order, title=None,
                                           axis=alt.Axis(labelOverlap=False)))
    chart = base.mark_rect().encode(color=alt.Color('Место:Q', scale=alt.Scale(scheme='tealblues', reverse=True)))
    st.altair_chart(chart + base.mark_text(color='#151d25').encode(text='Место:Q'))
