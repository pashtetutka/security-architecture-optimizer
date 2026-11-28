"""Interpret workbook observations for presentation independently of scoring policy."""
import json
import re
import unicodedata
from functools import lru_cache
from importlib.resources import files


def _key(value):
    return ' '.join(unicodedata.normalize('NFKC', value).casefold().split())


@lru_cache(maxsize=1)
def _registry():
    return json.loads(files(__package__).joinpath('workbook_metrics.json').read_text('utf8'))


@lru_cache(maxsize=1)
def _metric_ids():
    return {_key(spec['label']): key for key, spec in _registry().items()}


def metric_id(label):
    return _metric_ids().get(_key(label))


VOCABULARIES = {
    'deployment': ('всё в одном', 'распределённая', 'распределённая горизонтально / вертикально'),
    'channels': ('электронная почта', 'телефон', 'портал', 'service desk', 'портал техподдержки',
                 'telegram', 'max', 'мессенджеры', 'веб-портал'),
    'databases': ('elasticsearch', 'logspace', 'clickhouse', 'opensearch', 'postgresql'),
    'hypervisors': ('vmware esxi', 'vmware vsphere', 'microsoft hyper-v', 'kvm', 'zvirt', 'proxmox ve'),
    'operating_systems': ('ubuntu', 'astra linux', 'debian', 'рeд ос', 'ред ос', 'alt linux', 'sberlinux',
                          'rhel', 'centos', 'oracle linux', 'альт сп', 'мосос'),
    'console': ('веб-консоль', 'отдельное приложение'),
    'price_list': ('открытый', 'закрытый'),
    'sales': ('прямая', 'смешанная', 'партнёрская'),
    'languages': ('русский', 'английский', 'испанский', 'индонезийский'),
    'export_formats': ('pdf', 'xls', 'xlsx', 'csv', 'xml', 'html', 'json', 'doc', 'docx', 'txt'),
    'event_formats': ('text', 'json', 'eventlog', 'xml', 'tabular', 'cef', 'leef', 'csv', 'syslog'),
}


def _quantity(value, unit):
    # Composite sizing, compression, and SLA statements require their scenario.
    if unit == 'ratio':
        ratio = re.fullmatch(r'(до )?[xх×](\d+(?:[.,]\d+)?)', value)
        if ratio:
            return {'value': float(ratio[2].replace(',', '.')), 'qualifier': 'up_to' if ratio[1] else 'exact'}
        return {}
    if unit == 'hours':
        duration = re.fullmatch(r'(?:(от|до) )?(\d+) (мин|минут[аыу]?|час(?:а|ов)?|день|дня|дней)', value)
        if not duration:
            return {}
        prefix, amount, scale = duration.groups()
        factor = 1 / 60 if scale.startswith('мин') else (1 if scale.startswith('час') else 24)
        return {'value': int(amount) * factor, 'qualifier': {None: 'exact', 'до': 'up_to', 'от': 'at_least'}[prefix]}
    if unit == 'Mbit/s':
        return {}
    match = re.fullmatch(r'(?:(около|более|до) )?(\d+(?:[.,]\d+)?)(\+|%| лет| года| год| eps)?', value)
    if not match:
        return {}
    prefix, number, suffix = match.groups()
    if prefix and suffix == '+':
        return {}
    if suffix in {' лет', ' года', ' год'} and unit != 'years' or suffix == ' eps' and unit != 'EPS':
        return {}
    number = float(number.replace(',', '.'))
    if suffix == '%':
        if unit != 'fraction':
            return {}
        number /= 100
    if unit == 'fraction' and number > 1:
        return {}
    if unit not in {'fraction', 'years'} and not number.is_integer():
        return {}
    qualifier = {'около': 'approximate', 'более': 'greater_than', 'до': 'up_to'}.get(prefix, 'exact')
    return {'value': number, 'qualifier': 'at_least' if suffix == '+' else qualifier}


def interpret_metric(metric_id, label, raw):
    spec = _registry().get(metric_id)
    if not spec or _key(spec['label']) != _key(label):
        return {'type': 'unknown', 'state': 'unknown', 'reason': 'unregistered_metric'}
    kind = spec['type']
    result = {'type': kind, 'state': 'unknown'}
    if 'unit' in spec:
        result['unit'] = spec['unit']
    value = _key(raw or '')
    if value in {'', 'нет данных', 'сведения отсутствуют', 'нет сведений', 'не оценено', 'неизвестно'}:
        return {**result, 'reason': 'missing'}
    if value in {'неприменимо', 'не применимо'}:
        return {**result, 'state': 'not_applicable'}
    if value in {'none', 'null', '-', '—', 'n/a'}:
        return {**result, 'reason': 'ambiguous_marker'}
    if kind == 'text':
        return {**result, 'state': 'known', 'value': raw}
    if kind == 'boolean':
        answers = {'да': True, 'нет': False, 'не предусмотрено': False,
                   'используются': True, 'не используются': False}
        if value in answers:
            return {**result, 'state': 'known', 'value': answers[value]}
        if re.match(r'^(?:да|нет|частично)\b', value):
            return {**result, 'state': 'qualified', 'reason': 'see_source_conditions'}
    if kind == 'version' and re.fullmatch(r'\d+(?:\.\d+)+', value):
        if not re.fullmatch(r'\d{5}\.0', value):
            return {**result, 'state': 'known', 'value': value}
    if kind in {'enum', 'multi_enum'}:
        if spec['vocabulary'] == 'hypervisors' and value in {'любой', 'любые', 'без ограничений'}:
            return {**result, 'state': 'known', 'value': ['unrestricted']}
        parts = [_key(part) for part in re.split(r'[,;\n]+', raw) if part.strip()] if kind == 'multi_enum' else [value]
        if all(part in VOCABULARIES[spec['vocabulary']] for part in parts):
            return {**result, 'state': 'known', 'value': sorted(set(parts)) if kind == 'multi_enum' else parts[0]}
    if kind == 'quantity':
        number = _quantity(value, spec['unit'])
        if number:
            return {**result, 'state': 'known', **number}
    return {**result, 'reason': 'requires_interpretation'}


def interpret_registered(metric_id, record):
    spec = _registry().get(metric_id, {})
    return interpret_metric(metric_id, spec.get('label', ''), (record or {}).get('raw'))
