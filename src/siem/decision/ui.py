"""Streamlit view for organization inventories and published ETL evidence."""
from __future__ import annotations

import json
import os
import re
from hashlib import sha256
from pathlib import Path

import pandas as pd
import streamlit as st

from .contract_assessment import MODEL_POLICY_VERSION, project_legacy_coverage
from .scenarios import REQUIREMENTS, load_scenario, summarize_scenario
from .questionnaire import FIELDS, SOURCE_ROLES, blank_scenario, load_questionnaire, update_inventory
from .ranking_ui import ranking_panel
from .sizing import estimate_integrator_eps
from siem.domain.identity import load_default_dictionary
from siem.etl.bundle import load_bundle

MATCH_LABELS = {
    'published': 'Название в каталоге',
    'partial': 'Засчитано с частичной поддержкой',
    'relation_match': 'Засчитано по связанному источнику или журналу',
    'version_candidate': 'Засчитано; в документации другая версия',
    'component_candidate': 'Перечислена часть продуктов',
    'family_candidate': 'Указано только семейство',
    'not_found': 'Нет записи в текущей выгрузке',
}
IDENTITY_LABELS = {
    'resolved': 'Распознан',
    'ambiguous': 'Неоднозначное название',
    'unresolved': 'Название отсутствует в словаре',
}
CAPABILITY_LABELS = {
    'collect': 'Сбор',
    'normalize': 'Нормализация',
    'respond': 'Реагирование',
}
VERSION_LABELS = {
    'match': 'совпадает', 'mismatch': 'отличается',
    'unknown': 'требует проверки',
}
CAPACITY_LABELS = {
    'unknown_total_eps': 'Общий EPS неизвестен',
    'eps_profile_found_needs_architecture_review': 'Диапазон EPS найден; архитектуру проверить',
    'no_applicable_published_eps_profile': 'Применимый диапазон EPS не найден',
    'modeled_eps_profile_requires_review': 'Диапазон найден по инженерной оценке',
    'no_published_profile_for_modeled_eps': 'Профиль под инженерную оценку не найден',
}


@st.cache_data(show_spinner=False)
def _project_bundle(selected: dict, dataset_digest: str, policy_version: str, _bundle: dict):
    return project_legacy_coverage(selected, _bundle, load_default_dictionary(), policy_version)


@st.cache_data(show_spinner=False, max_entries=4)
def _load_preview_catalog(root: Path, files_key: tuple) -> dict:
    return load_bundle(root)


def _load_current_catalog(path: Path) -> dict:
    root = path.resolve()
    manifest = root / 'manifest.json'
    if not manifest.is_file():
        return load_bundle(root)
    manifest_bytes = manifest.read_bytes()
    payloads = json.loads(manifest_bytes)
    if not isinstance(payloads, dict) or not isinstance(payloads.get('payloads'), list):
        return load_bundle(root)
    files_key = []
    for record in payloads['payloads']:
        if not isinstance(record, dict) or not isinstance(record.get('path'), str):
            return load_bundle(root)
        path = (root / record['path']).resolve()
        if not path.is_relative_to(root):
            return load_bundle(root)
        try:
            info = path.stat()
        except FileNotFoundError:
            return load_bundle(root)
        files_key.append((path, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_ino))
    return _load_preview_catalog(root, (manifest_bytes, tuple(files_key)))


def _collection_details(row: dict, claims: dict, routes: dict, products: dict) -> str:
    details = []
    labels = {item['claim_ref']: item['source_name'] for item in row['evidence']}
    for claim_ref, label in labels.items():
        claim = claims[claim_ref]
        channels = claim['scope']['event_channels']
        route_steps = [routes[ref]['steps'] for ref in claim['route_refs']]
        for steps in route_steps or [()]:
            transports = dict.fromkeys(
                step['transport'] for step in steps
                if step['transport'] not in (None, 'unspecified_published_route')
            )
            intermediaries = dict.fromkeys(products[step['actor_ref']]
                                          for step in steps if step['role'] == 'intermediary')
            if not (channels or transports or intermediaries):
                continue
            detail = (f"{label} — каналы: {', '.join(channels) or 'не указаны'}, "
                      f"способ сбора: {', '.join(transports) or 'не указан'}")
            if intermediaries:
                detail += f" через {', '.join(intermediaries)}"
            details.append(detail)
    return ' · '.join(dict.fromkeys(details)) or 'Нет сведений'


def _bundle_preview(selected: dict, path: Path, root: Path, workspace_key=None) -> bool:
    try:
        bundle = _load_current_catalog(path)
        if bundle['status'] == 'no_data':
            st.warning('В bundle нет извлечённых фактов для предварительной оценки.')
            return False
        result = _project_bundle(selected, bundle['manifest']['content_digest'],
                                 MODEL_POLICY_VERSION, bundle)
    except (OSError, ValueError, KeyError) as exc:
        st.error(f'Не удалось загрузить bundle: {exc}')
        return False
    ranking_panel(root, selected, result, bundle, workspace_key)
    with st.expander('Опросник и детали сопоставления'):
        _assessment_details(selected, result, bundle)
    return True


def _assessment_details(selected: dict, result: dict, bundle: dict) -> None:
    summary = summarize_scenario(selected)
    model = estimate_integrator_eps(selected)
    with st.expander('Нагрузка и оценка EPS'):
        st.json({'known_eps_lower_bound': summary['known_eps_lower_bound'],
                 'unknown_eps_sources': summary['unknown_eps_sources'],
                 'integrator_eps_model': model})
    result['integrator_eps_model'] = model
    _inventory(selected)
    vendors = {row['siem_name']: row for row in result['vendors']}
    vendors_with_sources = {claim['siem_product_ref'] for claim in bundle['claims']
                            if claim['capability'] in ('collect', 'normalize')}
    st.dataframe(pd.DataFrame([
        {'SIEM': name, 'Засчитано': (
            f"{row['required_counted']}/{row['required_total']}"
            if row['siem_product_ref'] in vendors_with_sources else 'Нет данных'
        )}
        for name, row in vendors.items()
    ]), hide_index=True)
    vendor = vendors[st.selectbox('Из чего складывается результат', list(vendors))]
    if vendor['siem_product_ref'] not in vendors_with_sources:
        st.warning('В этом прогоне нет данных об источниках для выбранной SIEM. '
                   'Проверьте статусы документов в отчёте ETL.')
    claims = {claim['claim_id']: claim for claim in result['claims']}
    routes = {route['route_id']: route for route in result['routes']}
    products = {product['id']: product['display_name'] for product in bundle['products']}
    st.dataframe(pd.DataFrame([{
        'Источник': row['manufacturer_model'],
        'Статус': MATCH_LABELS.get(row['status'], row['status']),
        'Распознавание состава': ' · '.join(
            f"{component['name']}: {IDENTITY_LABELS[component['identity_status']]}"
            for component in row['component_assessments']),
        'Засчитано': row['counted_for_coverage'],
        'Частичная поддержка': row['partial_support'],
        'Возможность по данным ETL': ' · '.join(dict.fromkeys(
            CAPABILITY_LABELS.get(ev['capability'], ev['capability'])
            for ev in row['evidence'])) or 'Нет сведений',
        'Версия в опроснике': row['requested_version'],
        'Название в документации': ' · '.join(dict.fromkeys(
            ev['source_name'] for ev in row['evidence'])),
        'Версии в документации': ' · '.join(dict.fromkeys(
            ev['source_version'] for ev in row['evidence'] if ev['source_version'])),
        'Версия требует уточнения': bool(row['version_review_required'] and any(
            item['requested_version'] for item in row['component_assessments'])),
        'Версия и область по утверждениям': ' · '.join(dict.fromkeys(
            f"{item['product']} ({item['requested_version']}) / "
            f"{item['published_version'] or 'версия не указана'}: "
            f"{VERSION_LABELS[item['version_status']]}"
            + (', частичная поддержка' if item['extent'] == 'subset' else '')
            for item in row['claim_applicability'] if item['requested_version'])),
        'Проверить поток': row['collection_scope_review_required'],
        'Противоречие в документации': bool(row['diagnostics']),
        'Каналы и способы сбора': _collection_details(row, claims, routes, products),
        'Ограничения': '; '.join(row['support_limitations']),
        'Документы': ' · '.join(dict.fromkeys(ev['url'] for ev in row['evidence'])),
    } for row in vendor['source_matches']]), hide_index=True)
    st.subheader('Покрытие по строкам опросника')
    st.dataframe(pd.DataFrame([
        {'№': index + 1, 'Источник': source['manufacturer_model'],
         'Засчитано в SIEM': ' · '.join(
             row['siem_name'] for row in result['vendors']
             if row['source_matches'][index]['counted_for_coverage']),
        'Уточнить поток или указанную версию': ' · '.join(
             row['siem_name'] for row in result['vendors']
             if row['source_matches'][index]['counted_for_coverage']
             and (row['source_matches'][index]['collection_scope_review_required']
                  or (row['source_matches'][index]['version_review_required'] and any(
                      component['requested_version'] for component in row['source_matches'][index]['component_assessments']))))}
        for index, source in enumerate(selected['event_sources'])
    ]), hide_index=True)
    st.download_button('Скачать предварительный ответ JSON',
                       json.dumps(result, ensure_ascii=False, indent=2),
                       file_name=f"{selected['scenario_id']}_assessment.json",
                       mime='application/json')


def _catalog_path(root: Path) -> Path | None:
    if configured_path := os.environ.get('SIEM_CATALOG_BUNDLE'):
        return Path(configured_path)
    latest = max((root / 'results/runs').glob('*/catalog/manifest.json'), default=None)
    return latest.parent if latest else None


def catalog_page(root: Path) -> None:
    st.header('Справочник ETL')
    path = _catalog_path(root)
    if path is None:
        st.info('Соберите каталог ETL по инструкции в README.')
        return
    try:
        bundle = _load_current_catalog(path)
    except (OSError, ValueError, KeyError) as exc:
        st.error(f'Каталог не прочитан ({exc})')
        return
    products = {p['id']: p['display_name'] for p in bundle['products']}
    catalog_siems = {p['id']: p['display_name'] for p in bundle['products'] if 'siem' in p['class_ids']}
    a, b, c = st.columns(3)
    a.metric('Документы', len(bundle['documents']))
    b.metric('Аппаратные профили', len(bundle['profiles']))
    c.metric('Системные требования', len(bundle['requirements']))
    st.caption(f"Выгрузка {path.parent.name} · {bundle['manifest']['content_digest']}")
    product = st.selectbox('Документация по SIEM', sorted(catalog_siems), format_func=catalog_siems.get)
    resolutions = {r['resolution_id']: r for r in bundle['resolutions']}
    evidence = {e['evidence_id']: e for e in bundle['evidence']}
    documents = {d['document_id']: d for d in bundle['documents']}
    source_rows = []
    document_refs = set()
    for claim in bundle['claims']:
        if claim['siem_product_ref'] != product or claim['capability'] not in ('collect', 'normalize'):
            continue
        scope = claim['scope']
        refs = {evidence[e]['document_ref'] for e in claim['evidence_refs']}
        document_refs.update(refs)
        source_rows.append({'Источник': resolutions[claim['subject_resolution_ref']]['raw_name'],
                            'Возможность': CAPABILITY_LABELS[claim['capability']],
                            'Версия': scope['source_version']['raw'] or 'Не указана',
                            'Ограничения': ' · '.join(scope['limitations']),
                            'Документы': ' · '.join(sorted({documents[r]['resolved_url'] for r in refs}))})
    profiles = [p for p in bundle['profiles'] if p['siem_product_ref'] == product]
    requirements = [r for r in bundle['requirements'] if r['siem_product_ref'] == product]
    metrics = next(p.get('extensions', []) for p in bundle['products'] if p['id'] == product)
    document_refs.update(evidence[e]['document_ref'] for item in profiles + requirements for e in item['evidence_refs'])
    document_refs.update(evidence[e]['document_ref'] for item in metrics for e in item['evidence_refs'])
    sources_tab, hardware_tab, metrics_tab, documents_tab = st.tabs([
        'Источники', 'Развёртывание', 'Количественные показатели', 'Документы',
    ])
    with sources_tab:
        if source_rows:
            st.dataframe(pd.DataFrame(source_rows).drop_duplicates(), hide_index=True)
        else:
            st.info('В этой выгрузке нет сведений об источниках этой SIEM.')
    with hardware_tab:
        if profiles or requirements:
            profile_refs = {p['profile_id'] for p in profiles}
            if any(issue['target_ref'] in profile_refs
                   and issue['code'] == 'published_node_count_conflicts_with_listed_roles'
                   for issue in bundle['diagnostics']):
                st.warning('В документации число серверов расходится с перечнем ролей.')
            st.json({'profiles': profiles, 'requirements': requirements}, expanded=1)
        else:
            st.info('В этой выгрузке нет аппаратных профилей и требований этой SIEM.')
    with metrics_tab:
        quantities = [metric for metric in metrics if metric['type'] == 'quantity']
        if quantities:
            st.dataframe(pd.DataFrame([{
                'Опубликованное значение': item['value']['raw'],
                'Единица': item['unit'],
                'Документы': ' · '.join(sorted({
                    documents[evidence[ref]['document_ref']]['resolved_url'] for ref in item['evidence_refs']
                })),
            } for item in quantities]), hide_index=True)
        else:
            st.info('В этой выгрузке пока нет извлечённых сводных показателей этой SIEM.')
    with documents_tab:
        if document_refs:
            st.dataframe(pd.DataFrame([{'URL': d['resolved_url'], 'Получение': d['acquisition_method'],
                                       'Получен': d.get('retrieved_at')} for d in
                                      (documents[ref] for ref in sorted(document_refs))]), hide_index=True)
        else:
            st.info('В этой выгрузке нет документов с извлечёнными данными по выбранной SIEM.')


def _inventory_error(error):
    message = str(error)
    match = re.fullmatch(r'event_sources\[(\d+)\](?:\.(\w+))?: (.*)', message)
    if not match:
        return message
    index, field, details = match.groups()
    labels = {'raw_name': 'Продукт', 'kind': 'Роль источника', 'source_type': 'Тип источника',
              'asset_class': 'Класс', 'quantity': 'Количество', 'version': 'Версия',
              'requirement': 'Обязательность', 'eps_status': 'Статус EPS', 'eps_basis': 'Основание EPS'}
    if details == 'peak EPS не может быть ниже average EPS':
        details = 'пиковый EPS должен быть не ниже среднего'
    label = f' «{labels[field]}»' if field in labels else ''
    return f'Источник №{int(index) + 1}{label} — {details}.'


def organizations_page(root: Path) -> None:
    mode = st.radio('Опросник организации', ['Готовый пример', 'Создать', 'Импорт JSON'], horizontal=True)
    settings = {}
    if mode == 'Готовый пример':
        paths = sorted((root / 'data/scenarios').glob('*.json')) + sorted((root / 'data/examples/organizations').glob('*.json'))
        scenarios = [load_scenario(path) for path in paths]
        by_name = {item['name']: item for item in scenarios}
        selected = by_name[st.selectbox('Организация', list(by_name))]
        key = selected['scenario_id']
    elif mode == 'Создать':
        selected = blank_scenario()
        key = 'new-questionnaire'
    else:
        uploaded = st.file_uploader('Загрузите сохранённый опросник', type=['json'])
        if uploaded is None:
            return
        try:
            data = uploaded.getvalue()
            selected, settings = load_questionnaire(data)
            key = 'import-' + sha256(data).hexdigest()
        except (KeyError, TypeError, ValueError) as exc:
            st.error(f'Опросник не прочитан. {_inventory_error(exc)}')
            return
    if f'selection-{key}-saved' not in st.session_state:
        st.session_state[f'selection-{key}-saved'] = settings
    draft = st.session_state.get(f'draft-{key}', selected)
    if mode == 'Готовый пример':
        st.caption(f"Строк в опроснике — {len(draft['event_sources'])}. {selected['assumptions'][0].rstrip('.')}.")
    _edit_inventory(draft, key, expanded=mode == 'Создать')
    if not draft['event_sources']:
        st.info('После добавления первого источника появятся требования организации и предварительный расчёт.')
        return
    path = _catalog_path(root)
    if path is not None and _bundle_preview(draft, path, root, key):
        return
    st.download_button('Сохранить опросник', json.dumps({'schema_version':'questionnaire/1.0',
                       'scenario':draft, 'settings':st.session_state[f'selection-{key}-saved']},
                       ensure_ascii=False, indent=2), file_name='questionnaire.json', mime='application/json')
    if path is None:
        st.info('Каталог пока не собран. Выполните сетевой сбор и сборку каталога по README.')


@st.fragment
def _edit_inventory(draft, key, *, expanded):
    with st.expander('Опросник организации и источники', expanded=expanded):
        revision = st.session_state.get(f'revision-{key}', 0)
        size = draft['organization_size']
        prefix = f'inventory-{key}-{revision}'
        rows = draft['event_sources']
        roles = {k: v[0] for k, v in SOURCE_ROLES.items()}
        for row in rows:
            roles.setdefault(row['kind'], row['source_type'])
        advanced = st.checkbox('Технические поля источников', key=f'inventory-advanced-{key}')
        with st.form(prefix+'-form', enter_to_submit=False):
            name = st.text_input('Название организации *', draft['name'])
            st.markdown('**Источники событий**')
            st.caption('Добавляйте источники в пустой строке внизу. Для удаления выделите строку слева и нажмите значок корзины. Версию и количество можно пропустить.')
            visible = ('raw_name','kind','version','quantity')
            extra = ('requirement','asset_group_id','log_stream','eps_status','eps_per_unit_avg','eps_per_unit_peak','eps_basis','manufacturer_model')
            columns = (*visible,*extra,'_row')
            frame = pd.DataFrame([{**{k:row.get(k) for k in columns}, '_row':i} for i,row in enumerate(rows)], columns=columns)
            for col in columns:
                dtype = 'Int64' if col in ('quantity','_row') else 'Float64' if col in ('eps_per_unit_avg','eps_per_unit_peak') else 'string'
                frame[col] = frame[col].astype(dtype)
            config = {
                'raw_name': st.column_config.TextColumn('Продукт *', help='Например, Континент-4 или Кибер Бэкап'),
                'kind': st.column_config.SelectboxColumn('Тип источника',options=sorted(roles, key=roles.get),format_func=roles.get,
                            help='Выберите функцию продукта. Если в справочнике указан единственный тип, его можно оставить пустым.'),
                'version':'Версия', 'quantity':st.column_config.NumberColumn('Количество',min_value=1,step=1),
                'requirement':st.column_config.SelectboxColumn('Обязательность',options=sorted(REQUIREMENTS)),
                'asset_group_id':'Группа устройств', 'log_stream':'Поток журнала',
                'eps_status':st.column_config.SelectboxColumn('Статус EPS',options=['unknown','estimated','measured']),
                'eps_per_unit_avg':'Средний EPS/шт.', 'eps_per_unit_peak':'Пиковый EPS/шт.',
                'eps_basis':'Основание оценки EPS','manufacturer_model':'Модель / описание','_row':None,
            }
            edited = st.data_editor(frame, column_order=(*visible,*extra) if advanced else visible,
                                    column_config=config, num_rows='dynamic',
                                    hide_index=False, disabled=['_row'], key=prefix+'-rows')
            apply = st.form_submit_button('Сохранить анкету и пересчитать',type='primary')
        if apply:
            try:
                edits = edited.astype(object).where(edited.notna(), None).to_dict('records')
                records = []
                for record in edits:
                    ref = record['_row']
                    original = rows[int(ref)] if ref is not None else {}
                    if ref is None and not any(record[k] is not None for k in columns):
                        continue
                    records.append({**{k: original.get(k) for k in FIELDS}, **record})
                if not records:
                    raise ValueError('Добавьте хотя бы один источник в таблицу.')
                updated = update_inventory(draft, name, size['class'], size.get('employees'),
                                           draft['deployment'].get('sites', size.get('sites')), records, load_default_dictionary())
            except (ValueError, TypeError) as exc:
                st.error(_inventory_error(exc))
                return
            st.session_state[f'draft-{key}'] = updated
            st.session_state[f'revision-{key}'] = revision + 1
            st.rerun()


def _inventory(selected: dict) -> None:
    st.subheader('Состав организации')
    st.dataframe(pd.DataFrame([{
        'Тип': row['source_type'], 'Производитель / модель': row['manufacturer_model'],
        'Версия': row['version'], 'Количество': row['quantity'],
        'Класс': row['asset_class'], 'Продукт': row['raw_name'],
        'Состав': ', '.join(item['name'] for item in row.get('products', [])),
        'Условие состава': ('Любой' if row.get('products_match') == 'any' else 'Все') if row.get('products') else None,
        'Группа устройства': row.get('asset_group_id'),
        'Поток журнала': row.get('log_stream'),
        'Требование': row['requirement'],
        'Примечание': row.get('inventory_note'),
        'Средний EPS/шт.': row.get('eps_per_unit_avg'),
        'Пиковый EPS/шт.': row.get('eps_per_unit_peak'), 'Основание': row['eps_basis'],
    } for row in selected['event_sources']]), hide_index=True, width='stretch')
    with st.expander('Условия размещения, ресурсы и допущения'):
        st.json({'deployment': selected['deployment'], 'capacity': selected['capacity'],
                 'selection_constraints': selected['selection_constraints'],
                 'assumptions': selected['assumptions']})
